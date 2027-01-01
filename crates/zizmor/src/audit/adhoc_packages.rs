use subfeature::Subfeature;
use tree_sitter::StreamingIterator as _;

use super::{Audit, AuditLoadError, audit_meta};
use crate::audit::AuditError;
use crate::{
    finding::{Confidence, Finding, Severity},
    models::{StepBodyCommon, StepCommon},
    state::AuditState,
    utils,
};

pub(crate) struct AdhocPackages;

impl AdhocPackages {
    /// Strip a single pair of matching outer quotes from a shell argument.
    fn unquote(arg: &str) -> &str {
        arg.strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| arg.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            .unwrap_or(arg)
    }

    /// Whether a supported package-manager option consumes a separate value.
    /// Unknown options are assumed to take no value.
    fn option_takes_value(cmd: &str, option: &str) -> bool {
        match cmd {
            "cargo" => matches!(option, "--config" | "-Z" | "-C" | "--color"),
            "go" => matches!(option, "-C" | "--C"),
            "pnpm" => matches!(option, "-C" | "--dir" | "-F" | "--filter" | "--filter-prod"),
            "yarn" => matches!(option, "--cwd" | "--mutex" | "--cache-folder"),
            _ => false,
        }
    }

    /// Whether an option to `cargo install` or `cargo[-]binstall` consumes a
    /// separate value argument.
    fn cargo_install_option_takes_value(option: &str, is_binstall: bool) -> bool {
        let common = matches!(
            option,
            "--version"
                | "--vers"
                | "--git"
                | "--branch"
                | "--tag"
                | "--rev"
                | "--bin"
                | "--root"
                | "--target"
                | "--target-dir"
                | "--index"
                | "--registry"
                | "--config"
                | "--color"
                | "-Z"
        );
        if common {
            return true;
        }
        if is_binstall {
            matches!(
                option,
                "--install-path"
                    | "--cargo-root"
                    | "--targets"
                    | "--pkg-url"
                    | "--pkg-fmt"
                    | "--bin-dir"
                    | "--strategies"
                    | "--rate-limit"
                    | "--log-level"
                    | "--manifest-path"
                    | "--min-tls-version"
                    | "--root-certificates"
            )
        } else {
            matches!(
                option,
                "--path"
                    | "--example"
                    | "-j"
                    | "--jobs"
                    | "-F"
                    | "--features"
                    | "--profile"
                    | "--message-format"
            )
        }
    }

    /// Determine whether arguments to `cargo install` or `cargo[-]binstall`
    /// install a crate from an external registry or Git source rather than a
    /// local filesystem path.
    fn is_cargo_install_adhoc<'a>(
        mut args: impl Iterator<Item = &'a str>,
        is_binstall: bool,
        mut allow_leading_binstall_subcmd: bool,
    ) -> bool {
        let mut has_crate = false;
        let mut has_git_source = false;
        let mut after_double_dash = false;

        while let Some(raw_arg) = args.next() {
            let arg = Self::unquote(raw_arg);

            if after_double_dash {
                if !arg.is_empty() && !arg.starts_with('-') {
                    has_crate = true;
                }
                continue;
            }

            if arg == "--" {
                after_double_dash = true;
                continue;
            }

            if let Some((opt_name, opt_val)) = arg
                .split_once('=')
                .filter(|(name, _)| name.starts_with('-'))
            {
                if (!is_binstall && opt_name == "--path")
                    || (is_binstall && opt_name == "--manifest-path")
                {
                    return false;
                }
                if opt_name == "--git" && !opt_val.is_empty() {
                    has_git_source = true;
                }
                continue;
            }

            if arg.starts_with('-') {
                match arg {
                    "--list" | "-h" | "--help" | "-V" => return false,
                    "--path" if !is_binstall => return false,
                    "--manifest-path" | "--self-install" if is_binstall => return false,
                    "--git" => {
                        let Some(val) = args.next().map(Self::unquote) else {
                            return false;
                        };
                        if !val.is_empty() && !val.starts_with('-') {
                            has_git_source = true;
                        } else {
                            return false;
                        }
                    }
                    _ => {
                        if Self::cargo_install_option_takes_value(arg, is_binstall)
                            && args.next().is_none()
                        {
                            return false;
                        }
                    }
                }
                continue;
            }

            // `cargo-binstall` accepts an optional leading `binstall` subcommand
            // (`cargo-binstall binstall <crate>`) so it can be invoked both
            // directly and as `cargo binstall`.
            if allow_leading_binstall_subcmd && arg == "binstall" {
                allow_leading_binstall_subcmd = false;
                continue;
            }
            allow_leading_binstall_subcmd = false;

            if !arg.is_empty() {
                has_crate = true;
            }
        }

        has_crate || has_git_source
    }

    /// Whether a `go` build/run option consumes a separate value argument.
    fn go_build_option_takes_value(option: &str, is_run: bool) -> bool {
        let normalized = option
            .strip_prefix("--")
            .or_else(|| option.strip_prefix('-'));
        match normalized {
            Some(
                "C" | "p" | "asmflags" | "buildmode" | "compiler" | "covermode" | "coverpkg"
                | "gccgoflags" | "gcflags" | "installsuffix" | "ldflags" | "mod" | "modfile"
                | "overlay" | "pgo" | "pkgdir" | "tags" | "toolexec",
            ) => true,
            Some("exec") => is_run,
            _ => false,
        }
    }

    /// Whether a `go install` or `go run` package argument specifies an ad-hoc
    /// `<module/cmd>@<version>` query rather than a local path, `.go` file, or
    /// module-governed package.
    fn is_go_adhoc_target(raw_arg: &str) -> bool {
        let arg = Self::unquote(raw_arg);
        if arg.starts_with('-') {
            return false;
        }
        let Some((pkg, version)) = arg.split_once('@') else {
            return false;
        };
        if pkg.is_empty() || version.is_empty() {
            return false;
        }
        !(pkg == "."
            || pkg == ".."
            || pkg.starts_with("./")
            || pkg.starts_with("../")
            || pkg.starts_with(".\\")
            || pkg.starts_with("..\\")
            || pkg.starts_with('/')
            || pkg.ends_with(".go"))
    }

    /// Determine whether arguments to `go install` or `go run` resolve a
    /// package outside of the current module/lockfile context.
    fn is_go_adhoc_install_or_run<'a>(
        subcommand: &str,
        mut args: impl Iterator<Item = &'a str>,
    ) -> bool {
        let is_run = subcommand == "run";

        while let Some(raw_arg) = args.next() {
            let arg = Self::unquote(raw_arg);
            if arg == "--" {
                return if is_run {
                    args.next().is_some_and(Self::is_go_adhoc_target)
                } else {
                    args.any(Self::is_go_adhoc_target)
                };
            }

            if arg.starts_with('-') {
                if !arg.contains('=')
                    && Self::go_build_option_takes_value(arg, is_run)
                    && args.next().is_none()
                {
                    return false;
                }
                continue;
            }

            if is_run {
                // Only the package target itself is resolved by `go run`; any
                // trailing arguments are passed to the compiled program.
                return Self::is_go_adhoc_target(raw_arg);
            }

            if Self::is_go_adhoc_target(raw_arg) {
                return true;
            }
        }

        false
    }

    /// Find the next subcommand after leading options and their known values.
    fn next_subcommand<'a>(cmd: &str, args: &mut impl Iterator<Item = &'a str>) -> Option<&'a str> {
        while let Some(arg) = args.next() {
            if arg == "--" {
                return args.next();
            }
            if !arg.starts_with('-') {
                return Some(arg);
            }
            if !arg.contains('=') && Self::option_takes_value(cmd, arg) {
                args.next()?;
            }
        }
        None
    }

    /// Determine whether the given command and arguments correspond to an
    /// ad-hoc package installation, e.g. `gem install <package>`.
    fn is_adhoc_install_command<'a>(cmd: &'a str, args: impl Iterator<Item = &'a str>) -> bool {
        let mut args = args;
        match cmd {
            // TODO: Add support for `pip install pkg`, etc. later.
            "gem" => {
                // Require at least one non-flag argument after `install` so we
                // don't flag malformed invocations like `gem install`.
                // Looking for `gem install <pkg> ...`, where `install` is the
                // first non-flag argument and at least one package name follows.
                // `gem i` is a documented alias for `gem install`.
                args.any(|arg| arg == "install" || arg == "i")
                    && args.any(|arg| !arg.starts_with('-'))
            }
            "bundle" => {
                // Disallow `bundle add` in CI, as it modifies the lockfile contents.
                args.any(|arg| arg == "add") && args.any(|arg| !arg.starts_with('-'))
            }
            "npm" => {
                // Looking for `npm install <pkg>` where
                // the subcommand is the first non-flag argument.
                let mut args = args.skip_while(|arg| arg.starts_with('-'));
                match args.next() {
                    // `npm install` and its many documented aliases. Without
                    // a package name, the command installs from
                    // package-lock.json, so it's lockfile-aware.
                    Some(
                        "install" | "i" | "in" | "ins" | "inst" | "insta" | "instal" | "isnt"
                        | "isnta" | "isntal" | "isntall" | "add",
                    ) => args.any(|arg| !arg.starts_with('-')),
                    _ => false,
                }
            }
            "yarn" | "pnpm" => {
                let subcommand = match (cmd, Self::next_subcommand(cmd, &mut args)) {
                    // `yarn workspace <name> add <pkg>` installs into a workspace.
                    ("yarn", Some("workspace")) => {
                        args.next();
                        Self::next_subcommand(cmd, &mut args)
                    }
                    // These prefixes also dispatch to the package manager's own commands.
                    ("yarn", Some("global")) | ("pnpm", Some("recursive" | "multi" | "m")) => {
                        Self::next_subcommand(cmd, &mut args)
                    }
                    (_, subcommand) => subcommand,
                };

                // A package name must follow, so a bare `pnpm add` isn't flagged.
                matches!(subcommand, Some("add")) && args.any(|arg| !arg.starts_with('-'))
            }
            "cargo" => {
                let mut args = args.peekable();
                // Skip an optional leading rustup toolchain selector (`+nightly`, `+1.85.0`).
                if args.peek().is_some_and(|arg| {
                    Self::unquote(arg).starts_with('+') && Self::unquote(arg).len() > 1
                }) {
                    args.next();
                }
                match Self::next_subcommand(cmd, &mut args) {
                    Some("install") => Self::is_cargo_install_adhoc(args, false, false),
                    Some("binstall") => Self::is_cargo_install_adhoc(args, true, false),
                    _ => false,
                }
            }
            "cargo-binstall" => Self::is_cargo_install_adhoc(args, true, true),
            "go" => match Self::next_subcommand(cmd, &mut args) {
                Some(sub @ ("install" | "run")) => Self::is_go_adhoc_install_or_run(sub, args),
                _ => false,
            },
            _ => false,
        }
    }

    fn adhoc_install_candidates<'doc>(
        &self,
        run: &'doc str,
        shell: &str,
    ) -> Result<Vec<Subfeature<'doc>>, AuditError> {
        let normalized = utils::normalize_shell(shell);
        let query = match normalized {
            "bash" | "sh" | "zsh" => &utils::BASH_COMMAND_QUERY,
            "pwsh" | "powershell" => &utils::PWSH_COMMAND_QUERY,
            _ => {
                tracing::debug!("unable to analyze 'run:' block: unknown shell '{normalized}'");
                return Ok(vec![]);
            }
        };

        let run = utils::run::ParsedRun::parse(run, shell).map_err(Self::err)?;
        let mut cursor = tree_sitter::QueryCursor::new();
        let matches = run.query(query, &mut cursor);
        let cmd_idx = query
            .capture_index_for_name("cmd")
            .expect("internal error: missing capture index for 'cmd'");
        let args_idx = query
            .capture_index_for_name("args")
            .expect("internal error: missing capture index for 'args'");

        let mut subfeatures = vec![];
        matches.for_each(|mat| {
            let cmd = {
                let cap = mat
                    .captures()
                    .iter()
                    .find(|cap| cap.index == cmd_idx)
                    .expect("internal error: expected capture for cmd");
                run.text(cap.node)
            };

            let args = mat
                .captures()
                .iter()
                .filter(|cap| cap.index == args_idx)
                .map(|cap| run.text(cap.node));

            if Self::is_adhoc_install_command(cmd, args) {
                let span = mat
                    .captures()
                    .iter()
                    .find(|cap| cap.index == query.span_idx)
                    .expect("internal error: expected capture for span");

                subfeatures.push(run.subfeature(span.node));
            }
        });

        Ok(subfeatures)
    }

    fn process_step<'doc>(
        &self,
        step: &impl StepCommon<'doc>,
    ) -> Result<Vec<Finding<'doc>>, AuditError> {
        let mut findings = vec![];

        let Some(StepBodyCommon::Run { run, .. }) = step.body() else {
            return Ok(findings);
        };

        let shell = step.shell().map(|s| s.0).unwrap_or_else(|| {
            tracing::debug!(
                "adhoc-packages: couldn't determine shell for step {loc:#?}; assuming bash",
                loc = step.location()
            );
            "bash"
        });

        for subfeature in self.adhoc_install_candidates(run, shell)? {
            findings.push(
                Self::finding()
                    .severity(Severity::Low)
                    .confidence(Confidence::High)
                    .add_location(step.location().hidden())
                    .add_location(step.location_with_grip())
                    .add_location(
                        step.location()
                            .primary()
                            .with_keys(["run".into()])
                            .subfeature(subfeature)
                            .annotated("installs a package outside of a lockfile"),
                    )
                    .build(step)?,
            );
        }

        Ok(findings)
    }
}

audit_meta!(
    AdhocPackages,
    "adhoc-packages",
    "ad-hoc installation of packages"
);

#[async_trait::async_trait]
impl Audit for AdhocPackages {
    fn new(_state: &AuditState) -> Result<Self, AuditLoadError> {
        Ok(Self)
    }

    async fn audit_step<'doc>(
        &self,
        step: &crate::models::workflow::Step<'doc>,
        _group: &crate::registry::input::InputGroup,
    ) -> Result<Vec<Finding<'doc>>, AuditError> {
        self.process_step(step)
    }

    async fn audit_composite_step<'doc>(
        &self,
        step: &crate::models::action::CompositeStep<'doc>,
        _group: &crate::registry::input::InputGroup,
    ) -> Result<Vec<Finding<'doc>>, AuditError> {
        self.process_step(step)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pwsh_install_candidates() {
        let sut = AdhocPackages::new(&AuditState::default()).unwrap();

        for (case, expected) in [
            // Invocation operators wrap the command name in a different node.
            (". npm install lodash", true),
            // Parameters and their values must remain in source order.
            ("pnpm --filter core add lodash", true),
            ("pnpm --filter add lint lodash", false),
            // Intervening nodes must not hide the package argument.
            ("npm install `\n  --no-fund `\n  lodash", true),
            ("npm install <# package #> lodash", true),
            ("npm install > install.log lodash", true),
            // Redirections aren't package arguments; verbatim text stays in the span.
            ("npm install > lodash", false),
            ("npm install lodash --% > install.log", true),
            // A quoted argument must not be split into a subcommand and package.
            ("npm 'install lodash'", false),
            // Expressions remain arguments, with their original source spans.
            (r#"npm install "${{ env.PACKAGE }}""#, true),
            ("npm install ${{\n env.PACKAGE || '🦀'\n}}", true),
            ("npm ${{ env.COMMAND }} lodash", false),
            // Rust (`cargo` / `cargo-binstall`) and Go (`go install` / `go run`) in pwsh.
            ("cargo install ripgrep", true),
            ("cargo install --path .", false),
            ("cargo binstall cargo-nextest", true),
            ("cargo-binstall -y cargo-nextest", true),
            ("go install golang.org/x/vuln/cmd/govulncheck@latest", true),
            ("go install ./cmd/app", false),
            ("go run mvdan.cc/gofumpt@v0.7.0 .", true),
            ("go run . admin@example.com", false),
        ] {
            // Check command boundaries and byte offsets as well as classification.
            let run = format!("Write-Host '🦀'\n{case}\nWrite-Host done");
            let candidates = sut.adhoc_install_candidates(&run, "pwsh").unwrap();
            if expected {
                assert_eq!(candidates.len(), 1, "{case}");
                let span = candidates[0].locate_within(&run).unwrap();
                assert_eq!(&run[span.as_range()], case, "{case}");
            } else {
                assert!(candidates.is_empty(), "{case}");
            }
        }
    }

    #[test]
    fn test_is_adhoc_install_command() {
        for (args, expected) in &[
            // `gem install` with various argument patterns that should be flagged as ad-hoc installs.
            (&["gem", "install", "rake"][..], true),
            (&["gem", "install", "rails:7.0.0"][..], true),
            (&["gem", "install", "rake", "rspec"][..], true),
            (&["gem", "install", "--no-document", "rake"][..], true),
            (&["gem", "install", "rails", "--no-document"][..], true),
            (&["gem", "install", "rake", "-v", "13.0.6"][..], true),
            (&["gem", "--silent", "install", "rake"][..], true),
            // `gem i` is an alias for `gem install`.
            (&["gem", "i", "rake"][..], true),
            (&["gem", "i", "--no-document", "rake"][..], true),
            // No package, just flags
            (&["gem", "install"][..], false),
            (&["gem", "install", "--help"][..], false),
            (&["gem", "i"][..], false),
            (&["gem", "i", "--help"][..], false),
            // Other gem subcommands
            (&["gem", "build", "foo.gemspec"][..], false),
            (&["gem", "push", "foo-0.1.0.gem"][..], false),
            (&["gem", "env"][..], false),
            // `bundle install` is lockfile-aware, so it should stay false.
            (&["bundle", "install"][..], false),
            // `bundle add` is disallowed, as it modifies the lockfile contents.
            (&["bundle", "add", "rails"][..], true),
            (&["bundle", "add", "rails:8.1.0"][..], true),
            (&["bundle", "add", "rails", "--skip-install"][..], true),
            // `npm install pkg` is also disallowed.
            (&["npm", "install", "lodash"][..], true),
            (&["npm", "install", "oxlint@1.55.0"][..], true),
            (&["npm", "install", "--no-fund", "oxlint@1.55.0"][..], true),
            (&["npm", "install", "oxlint@^1.55.0"][..], true),
            // `npm install` aliases — `i`/`add` are common; `isnt` etc. are
            // documented typo-tolerant aliases.
            (&["npm", "i", "lodash"][..], true),
            (&["npm", "add", "lodash"][..], true),
            (&["npm", "isnt", "lodash"][..], true),
            (&["npm", "i", "--no-fund", "oxlint@1.55.0"][..], true),
            (&["npm", "i", "--help"][..], false),
            (&["npm", "i"][..], false),
            (&["npm", "install", "package-with-dashes"][..], true),
            // npm flags without a package shouldn't be flagged.
            (&["npm", "install", "--help"][..], false),
            (&["npm", "install", "--no-fund"][..], false),
            (&["npm", "ci"][..], false),
            // `npx` is not flagged for now, should be considered in the future.
            (&["npx", "foobar"][..], false),
            (&["npx", "-y", "foobar"][..], false),
            (&["npx", "--yes", "foobar"][..], false),
            (&["npx", "foobar@1.2.3"][..], false),
            // TODO: flip to `true` once `pip install` is covered.
            (&["pip", "install", "requests"][..], false),
            // "yarn add" is banned.
            (&["yarn", "add", "lodash"][..], true),
            (&["yarn", "add", "--dev", "oxlint@1.55.0"][..], true),
            (&["yarn", "add", "oxlint@^1.55.0"][..], true),
            // "yarn install" is fine.
            (&["yarn", "install"][..], false),
            (&["yarn", "install", "--frozen-lockfile"][..], false),
            // "pnpm add" is banned.
            (&["pnpm", "add", "lodash"][..], true),
            (&["pnpm", "add", "--no-fund", "oxlint@1.55.0"][..], true),
            (&["pnpm", "add", "oxlint@^1.55.0"][..], true),
            // "pnpm install" is fine.
            (&["pnpm", "install"][..], false),
            (&["pnpm", "install", "--frozen-lockfile"][..], false),
            // A dispatched tool's own `add` subcommand is not an install.
            (&["pnpm", "exec", "changeset", "add", "lodash"][..], false),
            (&["pnpm", "dlx", "changeset", "add", "lodash"][..], false),
            (&["pnpm", "run", "build", "add", "lodash"][..], false),
            (&["yarn", "exec", "changeset", "add", "lodash"][..], false),
            (&["yarn", "run", "lint", "add", "lodash"][..], false),
            // `pnpm <script>` is shorthand for `pnpm run <script>`.
            (&["pnpm", "test", "add", "lodash"][..], false),
            (&["pnpm", "lint", "add", "lodash"][..], false),
            // Flags before the subcommand, including ones taking a value.
            (&["pnpm", "-r", "add", "lodash"][..], true),
            (&["pnpm", "-r", "lint", "add", "lodash"][..], false),
            (&["pnpm", "-C", "./sub", "add", "lodash"][..], true),
            (&["pnpm", "--dir", "./sub", "add", "lodash"][..], true),
            (&["pnpm", "-F", "core", "add", "lodash"][..], true),
            (
                &["pnpm", "--filter-prod", "core", "add", "lodash"][..],
                true,
            ),
            (&["yarn", "--cwd", "./sub", "add", "lodash"][..], true),
            (&["yarn", "--mutex", "file", "add", "lodash"][..], true),
            (
                &["yarn", "--cache-folder", "./cache", "add", "lodash"][..],
                true,
            ),
            (
                &["pnpm", "--filter", "./pkgs/core/", "add", "lodash"][..],
                true,
            ),
            (
                &["pnpm", "--filter=./pkgs/core/", "add", "lodash"][..],
                true,
            ),
            // A `--flag=value` takes no separate value, so `lint` is the subcommand.
            (
                &["pnpm", "--filter=./pkgs/core/", "lint", "add", "lodash"][..],
                false,
            ),
            // `add` can itself be an option value.
            (&["pnpm", "--filter", "add", "test"][..], false),
            (&["pnpm", "--filter", "add", "add", "lodash"][..], true),
            (&["yarn", "--cwd", "add", "run", "lint"][..], false),
            // A required value or package name may be missing.
            (&["pnpm", "--filter"][..], false),
            (&["pnpm", "--filter", "core", "add"][..], false),
            // Unknown options are assumed to take no value.
            (&["pnpm", "--unknown", "add", "lodash"][..], true),
            (&["pnpm", "--unknown", "lint", "add", "lodash"][..], false),
            // `--` ends option scanning, including for known options.
            (&["pnpm", "--", "--filter", "add", "lodash"][..], false),
            // `yarn workspace <name> add` is still an install.
            (
                &["yarn", "workspace", "@acme/core", "add", "lodash"][..],
                true,
            ),
            (
                &["yarn", "workspace", "@acme/core", "build", "add", "lodash"][..],
                false,
            ),
            // Boolean options must not consume the workspace subcommand.
            (
                &["yarn", "--silent", "workspace", "core", "add", "lodash"][..],
                true,
            ),
            (
                &[
                    "yarn",
                    "--non-interactive",
                    "workspace",
                    "core",
                    "add",
                    "lodash",
                ][..],
                true,
            ),
            // Other package-manager prefixes can also dispatch to `add`.
            (&["yarn", "global", "add", "typescript"][..], true),
            (&["yarn", "global", "add"][..], false),
            (&["yarn", "global", "list", "add", "lodash"][..], false),
            (&["pnpm", "recursive", "add", "lodash"][..], true),
            (&["pnpm", "multi", "add", "lodash"][..], true),
            (&["pnpm", "m", "add", "lodash"][..], true),
            (&["pnpm", "recursive", "add"][..], false),
            (
                &["pnpm", "recursive", "--filter", "core", "add", "lodash"][..],
                true,
            ),
            (
                &["pnpm", "recursive", "exec", "changeset", "add", "lodash"][..],
                false,
            ),
            // Ensure we don't mix up different managers. For example,
            // `yarn workspace` exists but `pnpm workspace` does not.
            (&["pnpm", "workspace", "core", "add", "lodash"][..], false),
            (&["pnpm", "global", "add", "lodash"][..], false),
            (&["yarn", "recursive", "add", "lodash"][..], false),
            // Rust: `cargo install` and `cargo binstall` / `cargo-binstall`.
            (&["cargo", "install", "ripgrep"][..], true),
            (&["cargo", "install", "ripgrep@14.1.0"][..], true),
            (&["cargo", "install", "ripgrep", "fd-find"][..], true),
            (&["cargo", "install", "--locked", "ripgrep"][..], true),
            (
                &["cargo", "install", "--version", "14.1.0", "ripgrep"][..],
                true,
            ),
            (&["cargo", "+nightly", "install", "ripgrep"][..], true),
            (
                &[
                    "cargo",
                    "--config",
                    "net.git-fetch-with-cli=true",
                    "install",
                    "ripgrep",
                ][..],
                true,
            ),
            (
                &["cargo", "install", "--git", "https://github.com/sharkdp/fd"][..],
                true,
            ),
            (
                &["cargo", "install", "--git=https://github.com/sharkdp/fd"][..],
                true,
            ),
            (&["cargo", "install", "--", "ripgrep"][..], true),
            // Local `--path` installs and non-install queries should not be flagged.
            (&["cargo", "install", "--path", "."][..], false),
            (&["cargo", "install", "--path=crates/zizmor"][..], false),
            (&["cargo", "install", "--locked", "--path", "."][..], false),
            (&["cargo", "install"][..], false),
            (&["cargo", "install", "--list"][..], false),
            (&["cargo", "install", "--help"][..], false),
            (&["cargo", "install", "-V"][..], false),
            (&["cargo", "install", "--version", "14.1.0"][..], false),
            (&["cargo", "install", "--git"][..], false),
            (&["cargo", "build", "--release"][..], false),
            (&["cargo", "test"][..], false),
            (&["cargo", "run", "--", "install", "ripgrep"][..], false),
            // `cargo binstall` and `cargo-binstall`.
            (&["cargo", "binstall", "cargo-nextest"][..], true),
            (
                &["cargo", "binstall", "-y", "cargo-nextest@0.9.85"][..],
                true,
            ),
            (&["cargo", "+stable", "binstall", "cargo-nextest"][..], true),
            (&["cargo-binstall", "cargo-nextest"][..], true),
            (&["cargo-binstall", "-y", "cargo-nextest"][..], true),
            (
                &["cargo-binstall", "binstall", "-y", "cargo-nextest"][..],
                true,
            ),
            (&["cargo", "binstall"][..], false),
            (&["cargo", "binstall", "--help"][..], false),
            (
                &["cargo", "binstall", "--manifest-path", "Cargo.toml"][..],
                false,
            ),
            (&["cargo-binstall"][..], false),
            (&["cargo-binstall", "binstall"][..], false),
            (&["cargo-binstall", "--self-install"][..], false),
            (
                &["cargo-binstall", "--manifest-path=./Cargo.toml"][..],
                false,
            ),
            // Go: `go install <module/cmd>@<version>` and `go run <module/cmd>@<version>`.
            (
                &["go", "install", "golang.org/x/vuln/cmd/govulncheck@latest"][..],
                true,
            ),
            (&["go", "install", "mvdan.cc/gofumpt@v0.7.0"][..], true),
            (
                &[
                    "go",
                    "install",
                    "-ldflags",
                    "-s -w",
                    "mvdan.cc/gofumpt@v0.7.0",
                ][..],
                true,
            ),
            (
                &["go", "install", "./cmd/local", "mvdan.cc/gofumpt@v0.7.0"][..],
                true,
            ),
            (
                &[
                    "go",
                    "run",
                    "golang.org/x/vuln/cmd/govulncheck@v1.1.4",
                    "./...",
                ][..],
                true,
            ),
            (
                &[
                    "go",
                    "run",
                    "-tags",
                    "ci",
                    "mvdan.cc/gofumpt@latest",
                    "-l",
                    ".",
                ][..],
                true,
            ),
            (&["go", "install", "\"mvdan.cc/gofumpt@v0.7.0\""][..], true),
            // Module-contextual `go install` (no `@version`), local targets, and
            // `@` appearing inside build flags or runtime program arguments must not be flagged.
            (&["go", "install"][..], false),
            (&["go", "install", "."][..], false),
            (&["go", "install", "./..."][..], false),
            (&["go", "install", "./cmd/zizmor"][..], false),
            (
                &["go", "install", "golang.org/x/tools/cmd/stringer"][..],
                false,
            ),
            (
                &[
                    "go",
                    "install",
                    "-ldflags",
                    "-X main.email=dev@example.com",
                    "./cmd/app",
                ][..],
                false,
            ),
            (
                &[
                    "go",
                    "install",
                    "-ldflags=-X main.email=dev@example.com",
                    "./cmd/app",
                ][..],
                false,
            ),
            (&["go", "install", "example.com/tool@"][..], false),
            (&["go", "install", "\"example.com/tool@\""][..], false),
            (&["go", "install", "@latest"][..], false),
            (&["go", "run", "."][..], false),
            (&["go", "run", "main.go"][..], false),
            (
                &["go", "run", "./cmd/notify", "admin@example.com"][..],
                false,
            ),
            (&["go", "run", "main.go", "admin@example.com"][..], false),
            (&["go", "run", "./cmd/foo@latest"][..], false),
            (&["go", "run", "../cmd/foo@latest"][..], false),
            (&["go", "run", "main.go@latest"][..], false),
            (&["go", "build", "./..."][..], false),
            (&["go", "test", "./..."][..], false),
            // In the future we should consider catching wrapped commands, those using `sudo` and so on.
            // (&["sudo", "gem", "install", "rails"][..], true),
            // (&["bundle", "exec", "gem", "install", "rails"][..], true),
        ] {
            let cmd = args[0];
            let args_iter = args[1..].iter().copied();
            assert_eq!(
                super::AdhocPackages::is_adhoc_install_command(cmd, args_iter),
                *expected,
                "cmd: {cmd:?}, args: {args:?}"
            );
        }
    }
}
