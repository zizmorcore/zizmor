---
description: Abbreviated change notes about each zizmor release.
---

# Release Notes

This page contains _abbreviated_, user-focused release notes for each version
of `zizmor`.

## Next (UNRELEASED)

### New Features 🌈

- **New audit**: [weak-keygen] detects weak key generation commands (#2649)
- **New audit**: [ref-toctou] detects checkouts of a pull request through
  a reference that can change after a maintainer's review. It currently
  covers @actions/checkout in `issue_comment` workflows (#2658)

### Changes ⚠️

- zizmor's file-based HTTP cache has been removed, and the `--cache-dir` flag is now a no-op.
  A future version of zizmor may remove the `--cache-dir` flag entirely (#2589)

### Performance Improvements 🚄

- `--collect=workflows` is now significantly faster for large remote inputs (#2589)

- The [known-vulnerable-actions] audit is now significantly faster (#2598)

- Remote input collection is now faster and uses less peak memory (#2602)

- The [github-env] audit is now faster and uses less peak memory on small inputs (#2655)

    Many thanks to @shaanmajid for implementing this improvement!

### Enhancements 🌱

- The [unpinned-uses] audit now supports pre-commit config inputs (#2585)

- zizmor now has full support for inputs that use SHA-256 style Git repositories
  instead of SHA-1 (#2609)

- The [unpinned-tools] audit now supports more actions, including
  @hashicorp/setup-terraform (#2631)

- The [hardcoded-container-credentials] audit now provides more precise
  finding spans (#2634)

- The [archived-uses] audit now flags @getsentry/action-github-app-token (#2635)

- The [superfluous-actions] audit now recognizes @benc-uk/workflow-dispatch (#2664)

### Bug Fixes 🐛

- Fixed a bug where the [dangerous-checkout] audit accidentally
  loaded config under the `unsafe-checkout` name instead of its
  own name (#2596)

- Fixed a bug where [unpinned-images] would produce an imprecise
  finding when one or more Docker images are selected through
  a `case(...)` expression (#2618)

- Fixed a bug where the [superfluous-actions] audit would produce
  findings at an inappropriate persona (#2636)

- Fixed a bug where zizmor would crash on some inputs containing
  YAML tags (like `!!str`) (#2642)

- Fixed a bug where the [obfuscation] audit would incorrectly
  flag some expressions as constant-reducible that were not,
  due to embedded newlines or other control characters (#2647)

    Many thanks to @edgarrmondragon for implementing this fix!

- Fixed a bug where several contexts were incorrectly classified,
  resulting in false positives in the [template-injection] audit (#2665)

    Many thanks to @funnelfiasco for implementing this fix!

## 1.33.1

### Bug Fixes 🐛

- Fixed a bug where `zizmor` would fail to audit inputs containing
  a `#!yaml services:` clause where the body is an expression
  (#2579)

## 1.33.0

### New Features 🌈

* **New audit**: [dangerous-checkout] detects dangerous Git checkout
  patterns. The initial version of this audit is limited to
  @actions/checkout (#2532)

### Enhancements 🌱

* The [impostor-commit] audit is now aware of workflow lockfiles (#2534)

* The [ref-confusion] audit is now aware of workflow lockfiles (#2536)

* Recommend `gh release download` as a replacement for @robinraju/release-downloader
  in [superfluous-actions] (#2552)

* The [self-hosted-runner] audit is now aware of `xcode-27` Github runners (#2546)

* `apm` is now recognized as a `package-ecosystem` in `dependabot.yml` (#2544)

* The [dependabot-cooldown] audit now supports the `semver-{major,minor,patch}-days`
  cooldown settings (#2544)

### Bug Fixes 🐛

* LSP: Fixed a bug where findings that should have been suppressed
  when a workflow lockfile is present were still presented (#2520)

* Fixed a bug where `zizmor` would fail to audit workflow inputs
  containing a bare i.e. null `#!yaml inputs:` (#2527)

* Fixed a bug where `zizmor` would crash on some YAML inputs containing
  anchors mixed with comments (#2522)

    Many thanks to @DarkaMaul for implementing this fix!

* Fixed a bug where the [undocumented-permissions] audit would
  incorrectly flag a `none` permission as requiring an explanatory
  comment (#2530)

* Fixed a bug where `zizmor` would crash on workflow lockfiles that
  lack a `dependencies` key (#2543)

* Fixed a bug where the [dependabot-cooldown] audit would fail
  to audit some update stanzas (#2544)

* Fixed a bug where `zizmor` would crash on pre-commit inputs containing
  valid SCP-style Git repository references (e.g. `git@github.com:org/repo`)
  (#2553)

## 1.32.0

### New Features 🌈

* zizmor now has **experimental** support for GitHub Actions workflow lockfiles.
  Please see [the limitations documentation](./usage.md#workflow-lockfiles)
  for more information about the current implementation and its limitations
  (#2463)

### Enhancements 🌱

* zizmor's input collection is now "root-aware" by default,
  meaning that invocations like `zizmor .` will no longer collect inputs
  unless they would actually be used by GitHub Actions, etc.
  This should eliminate spurious findings from (e.g.) workflow
  definitions in vendored directories. See the [input collection]
  documentation for more information. (#2454)

* zizmor's LSP now honors the `didChangeWorkspaceFolders` event (#2461)

* zizmor's LSP now audits pre-commit inputs (#2485)

* zizmor now provides Windows ARM64 wheels on PyPI (#2424)

    Many thanks to @ndabas for proposing and implementing this improvement!

### Bug Fixes 🐛

* Fixed a bug where the [bot-conditions] audit did not properly flag
  `if:` condition of jobs that call a reusable workflow (#2457)

* Fixed a bug where the [obfuscation] audit would incorrectly flag
  (and suggest an incorrect auto-fix for) expressions that constant-reduce
  to other expressions (#2483)

* Fixed a bug where the [template-injection] audit did not flag
  attacker-controllable contexts wrapped in `fromJSON(...)`, such as
  `fromJSON(toJSON(github.event.issue.title))` (#2495)

* Fixed a bug where the [template-injection] audit did not flag
  attacker-controllable contexts in the values of `case(...)`, such as
  `case(cond, github.event.issue.title, 'x')` (#2504)

* Fixed a class of bugs in the [obfuscation] audit where a constant-reducible
  subexpression would not be replaced with a contextually correct form (#2483)

* Fixed a bug where zizmor would incorrectly audit pre-commit inputs that
  ended with `.yml`, despite pre-commit requiring the `.yaml` suffix (#2485)

* Fixed a bug where zizmor would not honor some ignore comments for
  the [stale-action-refs] audit (#2494)

* Fixed a bug where zizmor would not honor some ignore comments for
  the [ref-version-mismatch] audit (#2494)

## 1.31.1

### Bug Fixes 🐛

* Fixed a regression in [1.31.0](#1310) where some ignore comments/configurations
  would no longer apply to the [dangerous-triggers] audit (#2450)

## 1.31.0

### Enhancements 🌱

* The [typosquat-uses] audit now supports pre-commit config inputs (#2437)

* The [self-hosted-runner] audit is now significantly more precise (#2350)

    Many thanks to @ubiratansoares for proposing and implementing this enhancement!

* The [dangerous-triggers] audit now considers the `issue_comment` trigger
  fundamentally dangerous (#2396)

* zizmor is now aware of the `image_version` workflow trigger (#2397)

* The [dangerous-triggers] audit now produces more precise finding/diagnostic spans (#2402)

* The [cache-poisoning] audit is now aware of @pnpm/setup (#2409)

* The [unpinned-images] audit now produces more precise findings when the user's
  workflow contains an indirect matrix (#2395)

    Many thanks to @ubiratansoares for proposing and implementing this enhancement!

* The [cache-poisoning] audit is now aware of GitHub's new `#!yaml cache-mode:` setting,
  and will skip any findings that would occur when a job has an effective `#!yaml cache-mode: none`
  (#2418)

* The [cache-poisoning] audit now flags usages of `#!yaml cache-mode: write` and
  `#!yaml cache-mode: write-only` with dangerous triggers, i.e. triggers that give
  an attacker privileged code execution (#2426)

* zizmor now uses a tree-sitter grammar for PowerShell that's more precise/capable of
  capturing more non-trivial PowerShell expressions (#2444)

### Bug Fixes 🐛

* Fixed a class of false positives/imprecisions in [adhoc-packages] that caused
  some `pnpm` and `yarn` invocations to be misclassified as package installations (#2386)

    Many thanks to @marcalexiei for implementing this improvement!

* Fixed a bug where `zizmor` would fail to honor Git submodules and worktrees
  when discovering configuration files relative to a repo root (#2390)

* Fixed a bug where the [ref-version-mismatch] audit would crash on
  unusually placed version comments (#2394)

* Fixed a bug where `zizmor` would fail to handle some pre-commit inputs
  that use prek extensions to the `language_version` and `default_language_version`
  keys (#2413)

* Fixed a bug where the [use-trusted-publishing] audit would fail to detect certain
  true-positive patterns inside of PowerShell blocks (#2444)

## 1.30.1

### Bug Fixes 🐛

* Fixed a bug where `zizmor` would crash on pre-commit inputs that reference
  a GitHub URL with an explicit `.git` suffix (#2363)

* Fixed a bug where [self-repository] auto-fixes were incorrectly marked as
  "safe" instead of "unsafe" (#2373)

## 1.30.0

### New Features 🌈

* **New audit**: [self-repository] detects usages of the old "workspace-relative"
  form for local reusable workflows and actions and recommends the new "self-repository"
  form instead (#2271)

### Enhancements 🌱

* The [impostor-commit] audit now supports pre-commit config inputs (#2256)

* The [forbidden-uses] audit now supports pre-commit config inputs (#2263)

* The [adhoc-packages] audit now detects more ad-hoc package management patterns,
  including `bundle add` and `yarn add`

    Many thanks to @connorshea for proposing and implementing this enhancement!

* The [archived-uses] audit now supports pre-commit config inputs (#2272)

* The [ref-confusion] audit now supports pre-commit config inputs (#2274)

* The [cache-poisoning] audit now produces more detailed and more precise diagnostics (#2330)

* The [cache-poisoning] audit now handles and exposes auto-fixes in a more general manner (#2332)

* zizmor now recognizes @sethvargo/ratchet version comments when evaluating ref pinning (#2319)

    Many thanks to @njgudman for proposing and implementing this enhancement!

* The [unpinned-tools] audit now produces more detailed and more precise diagnostics (#2339)

* The [unpinned-tools] audit now detects usages of @extractions/setup-just (#2339)

* The [unpinned-tools] audit now detects usages of @extractions/setup-crate (#2340)

* The [archived-uses] audit now detects several more archived repositories (#2340)

* The [ref-version-mismatch] audit now supports `#!yaml uses:` that reference
  reusable workflows (#2344)

* The [stale-action-refs] audit now supports `#!yaml uses:` that reference
  reusable workflows (#2345)

### Bug Fixes 🐛

* Fixed a bug where `zizmor` would reject a `.pre-commit-config.yaml`
  input containing a `prek`-specific `builtin` section (#2259)

* Fixed a bug where the [unpinned-uses] audit would fail to honor
  ignore comments within the same step scope (#2289)

* Fixed a bug where `zizmor` would reject a `dependabot.yml` containing
  a `goproxy-server` registry definition (#2300)

* Fixed a bug where `zizmor` would reject pre-commit configurations containing
  `prek`-specific glob patterns in `files` or `exclude` (#2308)

* Fixed a handful of unsound patch bugs when performing YAML add and/or
  replace operations (#2295)

    Many thanks to @dmbuil for proposing and implementing this improvement!

* Fixed a bug where the [cache-poisoning] audit would incorrectly flag
  newer @astral-sh/setup-uv versions that disable caching behavior automatically (#2330)

* Fixed a bug where the [ref-version-mismatch] audit would produce a misleading
  diagnostic when an action has overlapping branch and tag names (#2337)

* Fixed a bug where the [artipacked] audit would incorrectly flag the `#!yaml with:`
  clauses of unrelated actions (#2339)

* Fixed a class of bugs where zizmor would incorrectly match an action's commit to a sibling
  action's tag (#2247)

    Many thanks to @potiuk for proposing and implementing this improvement!

* Fixed a bug where zizmor would crash on deeply nested GitHub Actions expressions (#2349)

## 1.29.0

### New Features 🌈

* zizmor now has **experimental** support for auditing pre-commit inputs,
  meaning both pre-commit configuration and hook definitions (#2209)

* **New audit**: [insecure-url-scheme] detects usages of insecure (i.e. plaintext)
  protocols when making network requests. The initial version of this audit
  is limited to pre-commit inputs only (#2228)

* zizmor now supports GitHub's "self-repository" reference syntax for local
  actions, e.g. `#!yaml uses: $/foo/bar` instead of a manual checkout and
  `#!yaml uses: ./foo/bar` (#2248)

### Changes ⚠️

* The [unpinned-uses] and [unpinned-images] audits have been separated more cleanly:
  [unpinned-uses] is now principally responsible for Git-style `#!yaml uses:` clauses,
  whereas [unpinned-images] is now responsible for `docker://`-style `#!yaml uses:` clauses
  (in addition to already checking other image references) (#2222)

### Removals 🌅

* `--collect=workflows-only` and `--collect=actions-only` have been fully removed.
  Use `--collect=workflows` and `--collect=actions` for the replacement behavior
  (#2242)

### Bug Fixes 🐛

* Fixed a bug where `zizmor` would reject a valid workflow definition for
  containing a literal `jobs.<job>.outputs.<name>` value for being a non-string (#2220)

* Fixed a bug where the [github-app] audit would incorrectly flag some usages
  as needing a `#!yaml repositories:` key, despite requesting organization-level-only
  permissions (#2227)

* Fixed a class of bugs where `zizmor` would discover the user's configuration in
  unintuitive ways. When auditing from a Git repository, `zizmor` now uses the repository
  root to discover configuration consistently (#2234)

## 1.28.0

### Security 🔒

* `v1.27.0` contained a logging defect that would print any configured GitHub
  credentials as part of zizmor's cleartext logging. No versions other than
  `v1.27.0` were affected. See [GHSA-f42p-wjw5-97qh] for full information.

    Many thanks to @shaanmajid for finding and reporting this vulnerability.

### Enhancements 🌱

* The JSON (v1) output format now includes metadata for each finding's fixes,
  if the finding has fixes (#2186)

* The [dependabot-cooldown] audit is now aware of GitHub's new three-day default
  cooldown (#2193)

* `sbt` is now recognized as a `package-ecosystem` in `dependabot.yml` (#2211)

### Bug Fixes 🐛

* Fixed a bug where the [template-injection] audit would incorrectly flag
  `steps.*.outcome` and `steps.*.conclusion` as injection risks in the default persona
  (#2199)

* Fixed a bug where the [github-env] audit would incorrectly flag some `printf`
  calls as exploitable (#2201)

* Fixed a bug where `zizmor` would produce a misleading and confusing error
  message when asked to audit an ambiguous remote input (#2205)

## 1.27.0

### New Features 🌈

* zizmor now has **experimental** support for workflows that
  specify parallel steps. See [Usage - Parallel steps](./usage.md#parallel-steps)
  for more information (#2153)

### Enhancements 🌱

* zizmor's handling of paths is now more consistent, particularly
  when run on Windows (#2163)

* zizmor now emits a helpful warning when being run in implicit offline mode (#2180)

### Bug Fixes 🐛

* Fixed a bug where the [secrets-outside-env] audit would not honor
  ignore comments within the same job scope (#2158)

* Fixed a bug where the [ref-version-mismatch] audit would not honor
  ignore comments within the same steps scope (#2177)

* Fixed a bug where `--collect=[MODE]` was not correctly handled
  when auditing remote inputs (#2185)

## 1.26.1

This is a small corrective release for [1.26.0](#1260).

## 1.26.0

### New Features 🌈

* **New audit**: [typosquat-uses] detects `#!yaml uses:` clauses that reference likely
  typoed actions (#1985)

    Many thanks to @andrew for proposing and implementing this improvement!

* **New audit**: [unsound-ternary] detects pseudo-ternary expressions that
  don't evaluate as expected (#2085)

    Many thanks to @terror for proposing and implementing this improvement!

* **New audit**: [adhoc-packages] detects `#!yaml run:` steps that install packages
  in an ad-hoc manner (#2061)

    Many thanks to @connorshea for proposing and implementing this improvement!

### Enhancements 🌱

* The [cache-poisoning] audit now detects additional cache disablement
  heuristics (#2053)

* The [known-vulnerable-actions] audit is now configurable.
  See [the configuration documentation](./audits.md#known-vulnerable-actions-configuration)
  for details (#2084)

* The [excessive-permissions] audit is now aware of the `code-quality` permission (#2088)

* The [unpinned-uses] audit's auto-fix now uses the fully qualified version tag
  (e.g. `# v6.0.2`) when fixing a major-version ref (e.g. `@v6`) (#2127)

### Performance Improvements 🚄

* Most online audits are significantly faster, thanks to more precise retry handling (#2036)

### Bug Fixes 🐛

* Fixed a bug where zizmor's LSP would not recognize `dependabot.yaml`
  files in its default configuration (#2026)

    Many thanks to @fionn for implementing this fix!

* Fixed a bug where [ref-version-mismatch] would fail to fully match some
  version comments (#2040)

* Fixed a bug where [dependabot-cooldown] would fail to honor the user's
  configured days when performing autofixes (#2055)

* Steps and jobs gated by statically-false `if:` conditions (e.g. `if: false`,
  `if: ${{ false }}`) are now skipped during auditing, since they cannot
  execute (#2059, #2069)

* Fixed a bug where [ref-version-mismatch] would fail to identify some valid
  version comments (#2073)

* Fixed a bug where [unpinned-images] would incorrectly flag empty matrix
  expansions as unpinned container image references (#2102)

* Fixed a bug where [unpinned-images] would incorrectly flag some `matrix`
  expansions as unpinned (#2098)

* The SARIF (`--format=sarif`) and GitHub Annotations (`--format=github`)
  output formats now provide more correct/useful paths, particularly when
  the user provides a relative path as input to `zizmor` rather than
  `zizmor .` (#1748, #2095)

### Changes ⚠️

* The [impostor-commit] audit no longer suggests auto-fixes,
  to avoid incorrectly minimizing the amount of manual remediation
  work needed (#2054)

* The JSON and SARIF outputs no longer contain a misleading `prefix`
  key (#2095)

## 1.25.2

### Bug Fixes 🐛

* Fixed a bug where the [unpinned-tools] audit would incorrectly flag the
  @aquasecurity/trivy-action action as installing an unpinned tool version,
  rather than @aquasecurity/setup-trivy (#2018)

## 1.25.1

### Bug Fixes 🐛

* Fixed a bug where the [cache-poisoning] audit would fail to consider
  `release` events as exempt from cache usage findings when filtered by a
  tag condition (#2004)

* Fixed a typo when suggesting `--fix` flags for findings (#2010)

    Many thanks to @0xdea for implementing this fix!

* Fixed a typo in [unpinned-tools] annotations (#2008)

    Many thanks to @martincostello for implementing this fix!

* Fixed a bug where the [github-app] audit would incorrectly flag some safe
  uses of @actions/create-github-app-token as unsafe (#2011)

## 1.25.0

### New Features 🌈

* zizmor's finding severities can now be remapped on a per-audit basis.
  See [the configuration](./configuration.md#rules-id-remap) for details (#1913)

    Many thanks to @Proximyst for proposing and implementing this improvement!

* **New audit**: [github-app] detects dangerous usages of GitHub App installation tokens
  (#1926)

* **New audit**: [unpinned-tools] detects actions that install tools without pinning
  to a specific version (#1820)

* `zizmor` now accepts the `--no-ignores` flag to disable all ignore comments and
  configurations when reporting findings (#1935)

* `zizmor`'s LSP now honors the `--persona` flag on the CLI (#1943)

* `zizmor` is now aware of Docker-based action definitions, in addition to the
  pre-existing support for "composite" actions (#1965)

### Enhancements

* Recommend `gh issue edit --add-label` / `gh pr edit --add-label` as a replacement for
  @actions-ecosystem/action-add-labels in [superfluous-actions]

* Recommend `gh issue edit --remove-label` / `gh pr edit --remove-label` as a replacement for
  @actions-ecosystem/action-remove-labels in [superfluous-actions]

* Recommend `jq` as a replacement for @sergeysova/jq-action in [superfluous-actions]

* Recommend `git add`, `git commit`, and `git push` as a replacement for
  @stefanzweifel/git-auto-commit-action in [superfluous-actions]

* Recommend `git add`, `git commit`, and `git push` as a replacement for
  @EndBug/add-and-commit in [superfluous-actions]

* @tibdex/github-app-token is now recognized as an archived action by
  [archived-uses] (#1910)

* The [dangerous-triggers] audit now explicitly exempts workflows that only
  invoke @actions/labeler (#1956)

* The [unpinned-images] audit now detects unpinned image references in
  Docker-based action definitions (#1965)

* zizmor's SARIF output now provides slightly more detailed finding messages
  (#1972)

* The [archived-uses] audit now detects more archived actions (#1978)

* `deno` is now recognized as a `package-ecosystem` in `dependabot.yml` (#1991)

### Performance Improvements 🚄

* The [impostor-commit] audit is now significantly faster (in addition to being
  more correct) when the user has pinned their action to a tag SHA instead of
  a commit SHA (#1998)

### Bug Fixes 🐛

* Fixed a crash in the [template-injection] audit when a workflow uses
  a parenthesized compound expression in context position (#1904)

* Fixed a bug where local directory input collection could miss workflows for
  relative-path invocations from within `.github` subdirectories (#1909)

* Fixed a bug where the [unpinned-images] audit would miss images defined
  in `container: <image>` clauses (#1944)

* Fixed a bug where inline ignore comments could not be easily applied
  to [superfluous-actions] findings (#1945)

* Fixed a bug where the [cache-poisoning] audit would fail to detect
  some release trigger patterns (#1946)

* Fixed a bug where inline ignore comments could not be easily applied
  to [cache-poisoning] findings (#1962)

* Fixed a class of imprecisions where the [cache-poisoning] audit would
  incorrectly flag cache usage that doesn't actually occur on release events
  (#1940)

    Many thanks to @reubenwong97 for implementing this fix!

* Fixed a bug where `dependabot.yml` files containing a private cargo
  repository couldn't be parsed (#1974)

* Fixed a bug where zizmor's input validation warnings lacked
  a mention of which files failed to validate (#1980)

* Fixed a bug where the [impostor-commit] audit would falsely indicate
  impostor commits if an action was pinned to a tag SHA instead of a commit SHA
  (#1998)

## 1.24.1

### Bug Fixes 🐛

* Fixed a bug where the [ref-version-mismatch] audit would incorrectly flag
  some version comments as not containing an appropriate version (#1900)

## 1.24.0

### New Features 🌈

* `zizmor` now allows users to audit from stdin, by passing `zizmor -` (#1611)

### Enhancements 🌱

* The [use-trusted-publishing] audit now detects `bun publish` and `bunx npm publish`
  patterns (#1737)

    Many thanks to @shaanmajid for proposing and implementing this improvement!

* `zizmor`'s CLI help and usage output now uses a custom color scheme for
  improved readability (#1747)

* The [secrets-outside-env] audit is now configurable with an allowlist of
  secret names that should not be flagged, even when referenced outside of
  an environment (#1759)

    Many thanks to @rmuir for proposing and implementing this improvement!

* The [dependabot-cooldown] audit now emits a pedantic finding whenever
  it encounters a cooldown used with a multi-ecosystem-group, as the two
  do not interact well (#1780)

* Recommend `gh release upload` as a replacement for @svenstaro/upload-release-action in
  [superfluous-actions] (#1801)

* Recommend `gh issue create` as a replacement for @dacbd/create-issue-action in
  [superfluous-actions] (#1873)

* The [obfuscation] audit now emits a finding for `with: ${{ expr }}`
  clauses cannot be analyzed (#1772)

* `zizmor --help` is now rendered with option groups for improved readability (#1831)

    Many thanks to @deckstose for implementing this improvement!

* zizmor's SARIF output now uses codeflows instead of related locations,
  improving its rendering behavior on GitHub Advanced Security (#1843)

* The [ref-version-mismatch] audit now uses a more useful audit description
  for its findings (#1843)

* The [unpinned-images] audit now produces more precise findings for
  image references that are computed through expressions (#1756)

    Many thanks to @miketheman for implementing this improvement!

* The [ref-version-mismatch] audit now detects missing version comments as well
  (#1849)

    Many thanks to @shaanmajid for proposing and implementing this improvement!

### Bug Fixes 🐛

* Fixed a bug where the [concurrency-limits] audit reported findings
  at the job level instead of the workflow level (#1793)

* Fixed a bug where `with: ${{ expr }}` clauses would cause a crash.
  `artipacked` audit emits a pedantic finding on such clauses. (#1772)

* Fixed a bug where auto-fixes for the [template-injection] audit would fail
  to preserve an environment variable's casing (#1766)

* Fixed a bug where the [secrets-outside-env] audit would incorrectly
  flag reusable workflows (#1777)

* Fixed a bug where expressions containing `Infinity` or `NaN` would fail to parse (#1778)

* Fixed several bugs where some parenthetical forms in expressions would fail to parse
  (#1779, #1856)

* Fixed a bug where expressions with invalid identifiers (such as `-Inf`) would
  be incorrectly accepted (#1794)

* Fixed a bug where the [known-vulnerable-actions] audit would fail to handle
  multiple discrete packages in a single advisory (#1810)

* Fixed a bug where the [template-injection] audit would incorrectly flag
  `needs.*.result` as an injection risk in the default persona (#1814)

* Fixed a bug where the [unpinned-uses] audit would product incorrect auto-fixes
  for actions with subpaths (#1841)

* Fixed a bug where the [ref-version-mismatch] audit would fail to produce
  findings for comments containing nonexistent refs (#1853)

* Fixed a bug where expressions containing `NaN` would be constant-evaluated
  incorrectly (#1858)

* Fixed a bug where `nix` would not be recognized as a `package-ecosystem` in
  `dependabot.yml` (#1867)

* Fixed a bug where the [ref-version-mismatch] audit would incorrectly parse
  prerelease version comments (such as `# v6-beta`), causing some findings
  to appear unresolvable (#1871)

* Fixed a bug where various string comparisons in expressions did not perfectly
  match GitHub's own special uppercasing semantics (#1879)

* Fixed a bug where zizmor would incorrectly contact `github.com` instead
  of the user's requested `--gh-hostname` for some online requests (#1874)

* Fixed a bug where the [artipacked] audit would fail to honor the
  `--no-online-audits` flag (#1874)

### Changes ⚠️

* The [secrets-outside-env] audit now only flags findings with the 'auditor'
  persona, due to numerous false positives and negatives caused by GitHub's
  platform limitations (primarily around interactions between environment
  secrets and reusable workflows) (#1777)

* zizmor's handling of GitHub Actions expressions has been made stricter,
  and now rejects unknown functions and function calls with incorrect
  arities (#1823, #1826)

* The [superfluous-actions] audit now uses the "pedantic" persona for some
  findings along with a medium or low confidence marker to signal when a action
  may not be easily replaced with built-in functionality (#1822, #1859)

* The [unpinned-uses] audit no longer suggests auto-fixes for Git references
  that don't look like version tags, such as `main` (#1860)

* The [template-injection] audit now considers more "URL-shaped" contexts
  to be fully attacker-controllable, rather than partially controllable (#1868)

## 1.23.1

### Bug Fixes 🐛

* Fixed a bug where `zizmor` would error if given both a `GH_TOKEN` and
  a `GITHUB_TOKEN` (or `ZIZMOR_GITHUB_TOKEN`) via the environment (#1724)

* Fixed a bug in [template-injection] where the `context` input of
  `docker/build-push-action` was incorrectly considered a code injection sink
  (#1705)

### Changes ⚠️

* `artipacked` audit emits a pedantic finding if `persist-credentials`
  is an expression (#1735)

## 1.23.0

### New Features 🌈

* **New audit**: [secrets-outside-env] detects usage of the `secrets` context
  in jobs that don't have a corresponding `environment` (#1599)

* **New audit**: [superfluous-actions] detects usage of actions that perform
  operations already provided by GitHub's own runner images (#1618)

### Enhancements 🌱

* `zizmor`'s LSP mode is now configuration-aware, and will load
  configuration files relative to workspace roots (#1555)

* `zizmor` now reads the `GITHUB_TOKEN` environment variable as an
  alias/equivalent for `GH_TOKEN` (#1566)

* `zizmor` now supports inputs that contain duplicated anchor names (#1575)

* `zizmor` now flags missing cooldowns on `opentofu` ecosystem definitions
  in Dependabot (again) (#1586)

* `zizmor` now reads the `ZIZMOR_GITHUB_TOKEN` environment variable as an
  alias/equivalent for `GH_TOKEN` and `GITHUB_TOKEN` (#1641)

* The SARIF output format now adds `zizmor/confidence`, `zizmor/persona` and `zizmor/severity`
  to the `properties` of findings (#1656)

* Added [awalsh128/cache-apt-pkgs-action](https://github.com/awalsh128/cache-apt-pkgs-action)
  as a cache-aware action to the cache-poisoning audit (#1708)

### Changes ⚠️

* SARIF categories have been regraded. `zizmor`'s "medium" is changed from SARIF's "warning" to "low" (#1635)

### Bug Fixes 🐛

* Fixed a bug where `zizmor` would crash on `uses:` clauses containing
  non-significant whitespace while performing the [unpinned-uses] audit
  (#1544)

* Fixed a bug in `yamlpath` where sequences containing anchors were splatted
  instead of being properly nested (#1557)

    Many thanks to @DarkaMaul for implementing this fix!

* Fixed a bug in `yamlpath` where anchor prefixes in sequences and mapping
  were not stripped during path queries (#1562)

* Fixed a bug where "merge into" autofixes would produce incorrect patches
  in the presence of multi-byte Unicode characters (#1581)

    Many thanks to @ManuelLerchnerQC for implementing this fix!

* Fixed a bug where the [template-injection] audit would produce
  duplicated pedantic-only findings (#1589)

* Fixed a bug where the [obfuscation] audit would produce incorrect
  autofixes for a subset of constant-reducible expressions (#1597)

* Fixed a bug where the [obfuscation] audit would fail to apply fixes
  to a subset of inputs with leading whitespace (#1597)

* Fixed a bug where the [concurrency-limits] audit would incorrectly flag
  reusable-only workflows as needing a `#!yaml concurrency:` key (#1620)

* Fixed a bug where the [known-vulnerable-actions] audit would fail
  when applying some fixes (#1640)

    Many thanks to @reubenwong97 for implementing this fix!

* Fixed a bug where the `pre-commit` ecosystem was not recognized in
  Dependabot configuration files (#1637)

* Fixed a bug where the [template-injection] audit would incorrectly
  flag `github.triggering_actor` as an injection risk in the default
  persona (#1645)

* Fixed a bug where `zizmor`'s expression parser did not correctly handle
  number literals in GitHub Actions expressions (#1625)

* Fixed a bug where the [template-injection] audit would crash on some
  forms of multi-line expressions (#1669)

* Fixed a bug where deserialization of a workflow containing fractional
  minutes would fail (#1675)

* Fixed a bug where deserialization of a workflow where a `workflow_run`
  with a scalar `types` would fail (#1676)

* Fixed a bug where `zizmor` would crash on workflows containing bare
  numeric values in `if:` conditions (#1683)

* Fixed a bug where GitHub Actions expression string comparisons were
  not case-insensitive (#1687)

* Fixed a bug in `yamlpath` where resolving an alias to an anchored
  scalar would navigate the wrong parent tree (#1732)

## 1.22.0

### Changes ⚠️

* The [misfeature] audit now only shows non-"well known" `#!yaml shell:`
  findings when running with the "auditor" persona (#1532)

### Bug Fixes 🐛

* Fixed a bug where inputs containing CRLF line endings were not patched
  correctly by the [unpinned-uses] audit (#1536)

## 1.21.0

### New Features 🌈

* **New audit**: [misfeature] detects usage of GitHub Actions features that
  are considered "misfeatures." (#1517)

### Enhancements 🌱

* zizmor now uses exit code `3` to signal an audit that has failed because
  no input files were collected. See the [exit code] documentation
  for details (#1515)

* The [unpinned-uses] audit now supports auto-fixes for many findings (#1525)

### Changes ⚠️

* The [obfuscation] audit no longer flags `#!yaml shell: cmd`. That check has
  been moved to the new [misfeature] audit. Users may need to update their
  ignore comments and/or configuration (#1517)

### Bug Fixes 🐛

* The [unpinned-uses] audit now flags reusable workflows that are unpinned,
  in addition to actions (#1509)

    Many thanks to @johnbillion for implementing this fix!

## 1.20.0

### Enhancements 🌱

* The [excessive-permissions] audit is now aware of the `artifact-metadata`
  and `models` permissions (#1461)

* The [cache-poisoning] audit is now aware of the @ramsey/composer-install
  action (#1489)

* The [unpinned-images] audit is now significantly more precise in the presence
  of matrix references, e.g. `image: ${{ matrix.image }}` (#1482)

### Changes ⚠️

* The default policy for the [unpinned-uses] audit has changed from allowing
  ref-pinning for first-party actions (those under `actions/*` and similar)
  to requiring hash-pinning. This makes the default policy more strict,
  as well as more consistent across the actions ecosystem.

    Users who with to retain the old (permissive policy) for first-party
    actions may configure it explicitly in their `zizmor.yml`:

    ```yaml title="zizmor.yml"
    rules:
      unpinned-uses:
        config:
          policies:
            actions/*: ref-pin
            github/*: ref-pin
            dependabot/*: ref-pin
    ```

### Bug Fixes 🐛

* The [dependabot-cooldown] audit no longer flags missing cooldowns on
  ecosystems that don't (yet) support cooldowns, such as `opentofu` (#1480)

* Fixed a false positive in the [cache-poisoning] audit where `zizmor` would
  treat empty strings (e.g. `cache: ''`) as enabling rather than disabling
  caching (#1482)

* Fixed two gaps in the [use-trusted-publishing] audit's detection of
  common `yarn` publishing commands (#1495)

### Miscellaneous 🛠

* zizmor's configuration now has an official JSON schema that is available
  via [SchemaStore](https://www.schemastore.org)!

    Many thanks to @kiwamizamurai for implementing this improvement!

## 1.19.0

### New Features 🌈

* **New audit**: [archived-uses] detects usages of archived repositories in
  `#!yaml uses:` clauses (#1411)

### Enhancements 🌱

* The [use-trusted-publishing] audit now detects additional publishing command
  patterns, including common "wrapped" patterns like `bundle exec gem publish`
  (#1394)

* zizmor now produces better error messages on a handful of error cases involving
  invalid input files. Specifically, a subset of syntax and schema errors now
  produce more detailed and actionable error messages (#1396)

* The [use-trusted-publishing] audit now detects additional publishing command
  patterns, including `uv run ...`, `uvx ...`, and `poetry publish`
  (#1402)

* zizmor now produces more useful and less ambiguous spans for many findings,
  particularly those from the [anonymous-definition] audit (#1416)

* zizmor now discovers configuration files named `zizmor.yaml`, in addition
  to `zizmor.yml` (#1431)

* zizmor now produces a more useful error message when input collection
  yields no inputs (#1439)

* The `--render-links` flag now allows users to control `zizmor`'s OSC 8 terminal
  link rendering behavior. This is particularly useful in environments that
  advertise themselves as terminals but fail to correctly render or ignore
  OSC 8 links (#1454)

### Performance Improvements 🚄

* The [impostor-commit] audit is now significantly faster on true positives,
  making true positive detection virtually as fast as true negative detection.
  In practice, true positive runs are over 100 times faster than before
  (#1429)

### Bug Fixes 🐛

* Fixed a bug where the [obfuscation] audit would crash if it encountered
  a CMD shell that was defined outside of the current step block (i.e.
  as a job or workflow default) (#1418)

* Fixed a bug where the `opentofu` ecosystem was not recognized in
  Dependabot configuration files (#1452)

* `--color=always` no longer implies `--render-links=always`, as some
  environments (like GitHub Actions) support ANSI color codes but fail
  to handle OSC escapes gracefully (#1454)

## 1.18.0

### Enhancements 🌱

* The [use-trusted-publishing] audit now detects NuGet publishing commands
  (#1369)

* The [dependabot-cooldown] audit now flags cooldown periods of less than 7
  days by default (#1375)

* The [dependabot-cooldown] audit can now be configured with a custom
  minimum cooldown period via `rules.dependabot-cooldown.config.days`
  (#1377)

* `zizmor` now produces slightly more useful error messages when the user supplies
  an invalid configuration for the [forbidden-uses] audit (#1381)

### Bug Fixes 🐛

* Fixed additional edge cases where auto-fixed would fail to preserve
  a document's final newline (#1372)

## 1.17.0

### Enhancements 🌱

* `zizmor` now produces a more useful error message when asked to
  collect only workflows from a remote input that contains no workflows (#1324)

* `zizmor` now produces more precise severities on @actions/checkout versions
  that have more misuse-resistant credentials persistence behavior (#1353)

    Many thanks to @ManuelLerchnerQC for proposing and implementing this improvement!

* The [use-trusted-publishing] audit now correctly detecting more "dry-run"
  patterns, making it significantly more accurate (#1357)

* The [obfuscation] audit now detects usages of `#!yaml shell: cmd` and similar,
  as the Windows CMD shell lacks a formal grammar and limits analysis of `#!yaml run:` blocks
  in other audits (#1361)

### Performance Improvements 🚄

* `zizmor`'s core has been refactored to be asynchronous, making online
  and I/O-heavy audits significantly faster. Typical user workloads
  should see speedups of 40% to 70% (#1314)

### Bug Fixes 🐛

* Fixed a bug where auto-fixes would fail to preserve a document's final
  newline (#1323)

* `zizmor` now uses the native (OS) TLS roots when performing HTTPS requests,
  improving compatibility with user environments that perform TLS interception
  (#1328)

* The [github-env] audit now falls back to assuming bash-like shell syntax in
  `run:` blocks if it can't infer the shell being used (#1336)

* The [concurrency-limits] audit now correctly detects job-level `concurrency`
  settings, in addition to workflow-level settings (#1338)

* Fixed a bug where `zizmor` would fail to collect workflows with names that
  overlapped with other input types (e.g. `action.yml` and `dependabot.yml`)
  when passed explicitly by path (#1345)

## 1.16.3

### Bug Fixes 🐛

* Fixed a bug where `zizmor` would crash on an unexpected caching middleware
  state. `zizmor` will now exit with a controlled error instead (#1319)

## 1.16.2

### Enhancements 🌱

* The [concurrency-limits] audit no longer flags explicit user concurrency
  overrides, e.g. `cancel-in-progress: false` (#1302)
* zizmor now detects CI environments and specializes its panic handling
  accordingly, improving the quality of panic reports when running
  in CI (#1307)

### Bug Fixes 🐛

* Fixed a bug where `zizmor` would reject some Dependabot configuration
  files with logically unsound schedules (but that are accepted by GitHub
  regardless) (#1308)

## 1.16.1

### Enhancements 🌱

* `zizmor` now produces a more useful error message when asked to indirectly
  access a nonexistent or private repository via a `uses:` clause (without
  a sufficiently privileged GitHub token) (#1293)

## 1.16.0

### New Features 🌈

* **New audit**: [concurrency-limits] detects insufficient concurrency limits
  in workflows (#1227)

    Many thanks to @jwallwork23 for proposing and implementing this audit!

### Performance Improvements 🚄

* `zizmor`'s online mode is now significantly (40% to over 95%) faster on
  common workloads, thanks to a combination of caching improvements and
  conversion of GitHub API requests into Git remote lookups (#1257)

    Many thanks to @Bo98 for implementing these improvements!

### Enhancements 🌱

* When running in `--fix` mode and all fixes are successfully applied,
  `zizmor` now has similar [exit code] behavior as the `--no-exit-codes`
  and `--format=sarif` flags (#1242)

    Many thanks to @cnaples79 for implementing this improvement!

* The [dependabot-cooldown] audit now supports auto-fixes for many findings
  (#1229)

    Many thanks to @mostafa for implementing this improvement!

* The [dependabot-execution] audit now supports auto-fixes for many findings
  (#1229)

    Many thanks to @mostafa for implementing this improvement!

* `zizmor` now has **limited, experimental** support for handling
  inputs that contain YAML anchors (#1266)

## 1.15.2

### Bug Fixes 🐛

* Fixed a bug where `zizmor` would fail to parse some Dependabot configuration
  files due to missing support for some schedule formats (#1247)

## 1.15.1

### Bug Fixes 🐛

* Fixed a bug where `zizmor` would fail to parse Dependabot configuration files
  due to missing support for some package ecosystems (#1240)

## 1.15.0

This release comes with support for auditing
[Dependabot](https://docs.github.com/en/code-security/dependabot) configuration
files! Like with composite action definition auditing (introduced in
[v1.0.0](#v100)), Dependabot configuration auditing is **enabled by default**
but can be disabled as part of input collection.

To complement this new functionality, this release comes with two new audits:
[dependabot-execution] and [dependabot-cooldown].

### New Features 🌈

* **New audit**: [dependabot-execution] detects Dependabot configurations
  that allow insecure external code execution (#1220)

* **New audit**: [dependabot-cooldown] detects Dependabot configurations
  that do not include cooldown settings, or that set an insufficient
  cooldown (#1223)

### Performance Improvements 🚄

* `zizmor` now uses `jemalloc` as its default allocator on non-MSVC targets,
  which should significantly improve performance for Linux and macOS users
  (#1200)

### Enhancements 🌱

* `zizmor` now unconditionally emits its version number to stderr on
  startup (#1199)

* The [ref-version-mismatch] audit now supports auto-fixes for many findings
  (#1205)

    Many thanks to @mostafa for implementing this improvement!

* The [impostor-commit] audit now supports auto-fixes for many findings
  (#1090)

    Many thanks to @mostafa for implementing this improvement!

* `zizmor` is now more resilient to sporadic request failures when performing
  GitHub API requests (#1219)

* `--collect=dependabot` is now supported as a collection option,
  allowing users to audit only Dependabot configuration files (#1215)

* The `--fix` mode (introduced with v1.10.0) is now considered
  **stable** and no longer experimental (#1232)

### Bug Fixes 🐛

* Fixed a bug where `zizmor` would fail instead of analyzing single-file
  inputs that lacked an explicit parent path component, e.g.
  `zizmor foo.yml` instead of `zizmor ./foo.yml` (#1212)

### Deprecations ⚠️

* The `workflows-only` and `actions-only` values for `--collect` are now
  deprecated. These values have been replaced with `workflows` and
  `actions`, respectively, which have the same behavior but
  can be composed together with other collection modes. The deprecated
  modes will be removed in a future release (#1228)

    Until removal, using these values will emit a warning.

## 1.14.2

### Bug Fixes 🐛

* Fixed a bug where the [use-trusted-publishing] audit would produce-false
  positive findings for some `run:` blocks that implicitly performed
  trusted publishing (#1191)

## 1.14.1

### Bug Fixes 🐛

* Fixed a bug where the [ref-version-mismatch] would incorrectly show the
  wrong commit SHAs in its findings (#1183)

## 1.14.0

### New Features 🌈

* **New audit**: [ref-version-mismatch] detects mismatches between
  hash-pinned action references and their version comments (#972)

    Many thanks to @segiddins for implementing this audit!

### Enhancements 🌱

* `zizmor` no longer uses the "Unknown" severity or confidence levels
  for any findings. All findings previously categorized at these levels
  are now given a more meaningful level (#1164)

* The [use-trusted-publishing] audit now detects various Trusted Publishing
  patterns for the npm ecosystem (#1161)

    Many thanks to @KristianGrafana for implementing this improvement!

* The [unsound-condition] audit now supports auto-fixes for many
  findings (#1089)

    Many thanks to @mostafa for implementing this improvement!

* `zizmor`'s error handling has been restructured, improving the quality
  of error messages and their associated suggestions (#1169)

### Bug Fixes 🐛

* Fixed a bug where the [cache-poisoning] audit would fail to detect
  some cache usage variants in newer versions of `actions/setup-node`
  (#1152)

* Fixed a bug where the [obfuscation] audit would incorrectly flag
  some subexpressions as constant-reducible when they were not (#1170)

### Deprecations ⚠️

* The `unknown` values for `--min-severity` and `--min-confidence`
  are now deprecated. These values were already no-ops (and have
  been since introduction), and will be removed in a future release
  (#1164)

    Until removal, using these values will emit a warning.

## 1.13.0

### New Features 🌈

* **New audit**: [undocumented-permissions] detects explicit permission
  grants that lack an explanatory comment (#1131)

    Many thanks to @johnbillion for proposing and implementing this audit!

### Enhancements 🌱

* `zizmor`'s configuration discovery behavior has been significantly refactored,
  making it easier to audit multiple independent inputs with their own
  configuration files (#1094)

    For most users, this change should cause no compatibility issues.
    For example, the following commands will continue to load the same
    configuration files as before:

    ```sh
    zizmor .
    zizmor .github/
    ```

    For other users, the behavior will change, but in a way that's intended
    to correct a long-standing bug with configuration discovery.
    In particular, the following commands will now behave differently:

    ```sh
    # OLD: would discover config in $CWD
    # NEW: will discover two different configs, one in each of the repos
    zizmor ./repoA ./repoB
    ```

    Separately from these changes, `zizmor` continues to support
    `--config <path>` and `ZIZMOR_CONFIG` with the exact same behavior as
    before.

    See [Configuration - Discovery](./configuration.md#discovery) for a
    detailed explanation of the new behavior.

* Audit rules can now be disabled entirely in `zizmor`'s configuration.
  See [`rules.<id>.disable`](./configuration.md#rules-id-disable)
  for details (#1132)

* The [obfuscation] audit now supports auto-fixes for many findings (#1088)

### Bug Fixes 🐛

* `zizmor` now correctly honors `--strict-collection` when collecting from
  remote inputs. This also means that the default collection strictness
  has changed for remote inputs to match all other inputs (#1122)

* Fixed a bug where `zizmor` would crash on certain UTF-8 inputs lacking
  an explicit final newline due to a bug in the `annotate-snippets` crate
  (#1136)

## 1.12.1

### Bug Fixes 🐛

* Fixed a bug where the [cache-poisoning] would incorrectly detect the
  opposite cases for cache enablement (#1081)

## 1.12.0

### New Features 🌈

* **New audit**: [unsound-condition] detects `if:` conditions that
  inadvertently always evaluate to `true` (#1053)

### Enhancements 🌱

* The [cache-poisoning] audit now supports auto-fixes for many findings (#923)
* The [known-vulnerable-actions] audit now supports auto-fixes for many findings
  (#1019)
* `zizmor` is now stricter about parsing `uses:` clauses. In particular,
  `zizmor` will no longer accept `uses: org/repo` without a trailing
  `@ref`, as GitHub Actions itself does not accept this syntax (#1019)
* The [use-trusted-publishing] audit now detects many more patterns, including
  `cargo publish` and other `#!yaml run:` blocks that make use of publishing
  commands directly (#1042)
* The [insecure-commands] audit now supports auto-fixes for many findings
  (#1045)
* The [template-injection] audit now detects more action injection sinks (#1059)

### Bug Fixes 🐛

* Fixed a bug where `--fix` would fail to preserve comments when modifying
  block-style YAML mappings (#995)
* Fixed a bug where `zizmor` would crash when given a GitHub API token
  with leading or trailing whitespace (#1027)
* Fixed a bug where [template-injection] findings in `--fix` mode would be
  incorrectly patched when referencing an `env.*` context (#1052)
* Fixed a bug where [template-injection] findings in `--fix` mode would be
  patched with shell syntax that didn't match the step's actual shell (#1064)

## 1.11.0

### New Features 🌈

* `zizmor` now has **experimental** support for IDE/editor integrations via
  `zizmor --lsp`; see the [IDE integration documentation](./integrations.md#ides)
  for more information (#984)

### Enhancements 🌱

* The [bot-conditions] audit now supports auto-fixes for many findings (#921)
* The [bot-conditions] audit now produces findings on triggers other than
  `pull_request_target` (#921)

### Bug Fixes 🐛

* Fixed a bug where `zizmor` would crash when attempting to extract
  subfeatures from features containing non-ASCII codepoints (#989)

## 1.10.0

This is a **huge** new release, with multiple new features, enhancements,
and bugfixes!

### New Features 🌈

* **New audit**: [anonymous-definition] detects unnamed workflows and actions.
  Definitions without a `name:` field appear anonymously in the GitHub Actions
  UI, making them harder to distinguish (#937)

    Many thanks to @andrewpollack for implementing this audit!

* **Auto-fix mode**: `zizmor` now **experimentally** supports `--fix=[MODE]`,
  which enables the brand new auto-fix mode. This mode can automatically fix a
  subset of `zizmor`'s findings. For this **experimental** release, auto-fixes
  are available for findings from the following audits:

    * [artipacked]: `zizmor` will attempt to add `#!yaml persist-credentials: false`
      to `actions/checkout` steps that do not already have it.

    * [template-injection]: `zizmor` will attempt to rewrite `#!yaml run:` blocks
      containing `${{ foo.bar }}` to use `${FOO_BAR}` instead, and will
      add an appropriate `#!yaml env:` block to set `FOO_BAR` to the expression's
      evaluation.

    Read more about the new auto-fix mode [in the documentation](./usage.md#auto-fixing-results).

    Many thanks to @mostafa for implementing this feature!

### Enhancements 🌱

* The [artipacked] audit now produces findings on composite action definitions,
  rather than just workflow definitions (#896)
* The [use-trusted-publishing] audit now produces findings on composite
  action definitions, rather than just workflow definitions (#899)
* The [bot-conditions] audit now detects more spoofable actor checks,
  including checks against well-known user IDs for bot accounts (#905)
* The [template-injection] and other audits now produce more precise
  findings when analyzing `env` context accesses for static-ness (#911)
* The [template-injection] audit now produces more precise findings
  when analyzing `inputs` context accesses (#919)
* zizmor now produces more descriptive error messages when it fails to
  parse a workflow or action definition (#956)
* The [bot-conditions] audit now returns precise spans for flagged
  actor checks, instead of flagging the entire `if:` value (#949)
* The [template-injection] audit now returns precise spans for flagged
  contexts and expressions, instead of flagging the entire script block
  (#958)
* The [obfuscation] audit now returns precise spans for flagged expressions
  (#969)
* The [obfuscation] audit now detects computed indices (e.g.
  `inputs.foo[inputs.bar]`) as a potentially obfuscatory pattern (#969)

### Bug Fixes 🐛

* The [template-injection] audit no longer crashes when attempting to
  evaluate the static-ness of an environment context within a
  composite action `uses:` step (#887)
* The [bot-conditions] audit now correctly analyzes index-style contexts,
  e.g. `github['actor']` (#905)
* Fixed a bug where `zizmor` would fail to parse expressions that
  contained `>=` or `<=` (#916)
* Fixed a bug where `zizmor` would fail to parse expressions containing
  contexts with interstitial whitespace (#958)

## 1.9.0

### New Features 🌈

* `zizmor` now supports generating completions for Nushell (#838)

### Enhancements 🌱

* The [template-injection] audit has been rewritten, and is now significantly
  more precise and general over contexts supplied via GitHub's webhook
  payloads (i.e. `github.event.*`) (#745)
* The [template-injection] audit now detects vulnerable template injections
  in more actions inputs, thanks to an integration with CodeQL's
  sink metadata (#849)

### Bug Fixes 🐛

* The [insecure-commands] now correctly detects different truthy
  values in `ACTIONS_ALLOW_UNSECURE_COMMANDS` (#840)
* The [template-injection] audit now correctly emits pedantic findings
  in a blanket manner, rather than filtering them based on the presence
  of other findings (#745)
* CLI: Fixed a misleading error message when `zizmor` is used with
  a GitHub host other than `github.com` (#863)

## v1.8.0

### Announcements 📣

* `zizmor`'s website has changed! The new website is hosted at
  [docs.zizmor.sh](https://docs.zizmor.sh/). The old website will
  redirect to the new one for a while, but users should update any
  old links in preparation for the v1.8.0 release, which will likely
  remove the redirects entirely (#769)

* `zizmor` is now hosted under the @zizmorcore GitHub organization
  as @zizmorcore/zizmor. The old repository at @woodruffw/zizmor
  will redirect to the new one, but users should update any old
  links to limit confusion

### New Features 🌈

* `zizmor` now supports the `ZIZMOR_CONFIG` environment variable as an
  alternative to `--config` (#789)

### Bug Fixes 🐛

* The [template-injection] audit no longer produces false positive findings
  on alternative representations of the same context pattern.
  For example, `github.event.pull_request.head.sha` is considered safe
  but `github['event']['pull_request']['head']['sha']` was not previously
  detected as equivalent to it (#800, #806)

## v1.7.0

This release comes with **four** new audits: [obfuscation], [stale-action-refs],
[unsound-contains], and [unpinned-images]. It also includes several
improvements to existing audits and zizmor's output formats and error
reporting behavior.

Additionally, this release comes with bugfixes for the SARIF output format
as well as input collection in some edge cases when collecting
from remote repositories.

### New Features 🌈

* **New audit**: The [obfuscation] audit detects obfuscatory patterns in
  GitHub Actions usages. These patterns are not themselves dangerous,
  but may indicate an attempt to obscure malicious behavior (#683)

* **New audit**: The [stale-action-refs] pedantic audit detects pinned
  action references which don't point to a Git tag (#713)

    Many thanks to @Marcono1234 for proposing and implementing this audit!

* **New audit**: The [unsound-contains] audit detects uses of
  the `contains()` function that can be bypassed (#577)

    Many thanks to @Holzhaus for proposing and implementing this audit!

* **New audit**: The [unpinned-images] audit detects uses of
  Docker images that are unpinned or pinned to `:latest` (#733)

    Many thanks to @trumant for proposing and implementing this audit!

* `zizmor` now reports much clearer error messages when auditing fails
  due to an invalid workflow or action definition (#719)

    Many thanks to @reandreev for implementing these improvements!

* `zizmor` now has a `--strict-collection` flag that turns skipped
  workflow or action definition warnings into errors. Passing this
  flag changes `zizmor`'s behavior back to the default in v1.6.0 and earlier,
  which was to terminate the audit if any collected input could
  not be parsed (#734)

* The [forbidden-uses] audit can now be configured with patterns that
  match exact `uses:` clauses, including refs. For example,
  exactly `actions/checkout@v4` can now be explicitly allowed or forbidden,
  rather than every ref that matches `actions/checkout` (#750)

* `zizmor` now has a `--completions=<shell>` flag that generates
  shell completion scripts (#765)

### Bug Fixes 🐛

* The SARIF output format now uses `zizmor/{id}` for rule IDs instead
  of bare IDs, reducing the chance of conflict or confusion with other tools
  (#710)
* The SARIF output format now includes a rule name for each rule descriptor,
  which should improve rendering behavior in SARIF viewers like the
  VS Code SARIF Viewer extension (#710)
* Fixed a bug where `zizmor` would fail to collection actions defined
  within subdirectories of `.github/workflows` when collecting from
  a remote source (#731)

### Upcoming Changes 🚧

* Starting with v1.8.0, `zizmor` will migrate from @woodruffw
  on GitHub to @zizmorcore. This should not cause any breakage
  as GitHub will handle redirects, but users who explicitly reference
  @woodruffw/zizmor should consider updating their references to
  @zizmorcore/zizmor once the migration occurs. See #758 for details.

## v1.6.0

### New Features 🌈

* **New audit**: The [forbidden-uses] audit is a configurable audit
  that allows allow- or denylisting of entire orgs, repos, or specific
  action patterns. This audit must be configured; by default it has
  no effect (#664)

    Many thanks to @Holzhaus for proposing and initiating this new audit!

* `zizmor` now supports `--format=github` as an output format.
  This format produces check annotations via GitHub workflow commands,
  e.g. `::warning` and `::error`. See the
  [Output formats](./usage.md#output-formats) documentation for more information
  on annotations, including key limitations (#634)
* The [unpinned-uses] audit has been completely rewritten, with two key
  changes:

    * The audit now has
      [configurable policies](./audits.md#unpinned-uses-configuration)
      that give users more control over the audit's behavior. In particular,
      users can now define policies that mirror their actual threat model,
      such as trusting their own GitHub organizations while leaving
      others untrusted.
    * The audit's default policy is more precise and conservative:
      official GitHub actions (e.g. those under `actions/*` and similar)
      are allowed to be pinned by branch or tag, but all other actions
      are required to be pinned by SHA. This is a change from the previous
      policy, which was to only flag completely unpinned actions by default.

    Many thanks to @Holzhaus for motivating this change! (#663, #574)

### Improvements 🌱

* The SARIF output format now marks each rule as a "security" rule,
  which helps GitHub's presentation of the results (#631)
* The [template-injection] audit is now performs dataflow analysis
  to determine whether contexts actually expand in an unsafe manner,
  making it significantly more accurate (#640)
* The [cache-poisoning] audit is now aware of @jdx/mise-action (#645)
* The [cache-poisoning] audit is now significantly more accurate
  when analyzing workflows that use @docker/setup-buildx-action (#644)
* `--format=json` is now an alias for `--format=json-v1`, enabling
  future JSON formats. The policy for the `--format=json` alias is
  documented under [Output formats - JSON](./usage.md#json) (#657)
* Configuration file loading is now stricter, and produces a more useful
  error message when the configuration file is invalid (#663)

### Bug Fixes 🐛

* The [template-injection] audit no longer considers
  `github.event.pull_request.head.sha` dangerous (#636)
* Fixed a bug where `zizmor` would fail to parse workflows
  with `workflow_call` triggers that specified inputs without the
  `required` field being present (#646)
* Fixed a bug where `zizmor` would fail to parse workflows with
  `pull_request` or `pull_request_target` triggers that specified
  `types` as a scalar value (#653)
* Fixed a crash where `zizmor` would fail to generate correct concrete
  location spans for YAML inputs with comments inside block sequences (#660)
* The [template-injection] audit no longer considers
  `github.job` dangerous (#661)
* The [template-injection] audit no longer considers
  `github.event.pull_request.head.repo.fork` dangerous (#675)

## v1.5.2

### Bug Fixes 🐛

* Fixed a bug where `zizmor` would over-eagerly parse invalid and
  commented-out expressions, resulting in spurious warnings (#570)
* Fixed a bug where `zizmor` would fail to honor `# zizmor: ignore[rule]`
  comments in unintuitive cases (#612)
* Fixed a regression in `zizmor`'s SARIF output format that caused suboptimal
  presentation of findings on GitHub (#621)

### Upcoming Changes 🚧

* The official [PyPI builds](./installation.md#pypi-pypi) for `zizmor`
  will support fewer architectures in the next release, due to
  cross-compilation and testing difficulties. This should have
  **no effect** on the overwhelming majority of users.
  See #603 for additional details.

## v1.5.1

### Bug Fixes 🐛

* Fixed a bug where `zizmor` would fail to honor `.gitignore` files
  when a `.git/` directory is not present (#598)

## v1.5.0

### New Features 🌈

* The [overprovisioned-secrets] audit now detects indexing operations
  on the `secrets` context that result in overprovisioning (#573)
* `zizmor` now ignores patterns in `.gitignore` (and related files,
  like `.git/info/exclude`) by default when performing input collection.
  This makes input collection significantly faster for users
  with local development state and more closely reflects typical
  user expectations. Users who wish to explicitly collect everything
  regardless of ignore patterns can continue to use `--collect=all`
  (#575)
* `zizmor` now has a `--no-progress` flag that disables
  progress bars, even if the terminal supports them (#589)
* `zizmor` now has a `--color` flag that controls when `zizmor`'s
  output is colorized (beyond basic terminal detection) (#586)

### Bug Fixes 🐛

* Fixed `zizmor`'s path presentation behavior to correctly present
  unambiguous paths in both SARIF and "plain" outputs when
  multiple input directories are given (#572)

## v1.4.1

This is a small corrective release for v1.4.0.

### Bug Fixes 🐛

* Findings produced by ([unredacted-secrets]) now use the correct ID and
  link to the correct URL in the audit documentation (#566)

## v1.4.0

This release comes with one new audit ([unredacted-secrets]), plus a handful
of bugfixes and analysis improvements to existing audits. It also comes
with improvements to SARIF presentation, ignore comments, as well as an
[official Docker image](https://ghcr.io/zizmorcore/zizmor)!

### New Features 🌈

* `zizmor` now has official Docker images! You can find them on the
  GitHub Container Registry under
  [`ghcr.io/zizmorcore/zizmor`](https://ghcr.io/zizmorcore/zizmor) (#532)
* **New audit**: [unredacted-secrets] detects secret accesses that
  are not redacted in logs (#549)

### Improvements 🌱

* SARIF outputs are now slightly more aligned with GitHub Code Scanning
  expectations (#528)
* `# zizmor: ignore[rule]` comments can now have trailing explanations,
  e.g. `# zizmor: ignore[rule] because reasons` (#531)
* The [bot-conditions] audit now detects `github.triggering_actor`
  as another spoofable actor check (#559)

### Bug Fixes 🐛

* Fixed a bug where `zizmor` would fail to parse workflows with
  `workflow_dispatch` triggers that contained non-string inputs
  (#563)

### Upcoming Changes 🚧

* The next minor release of `zizmor` will be built with
  [Rust 2024](https://blog.rust-lang.org/2025/02/20/Rust-1.85.0.html).
  This should have no effect on most users, but may require users
  who build `zizmor` from source to update their Rust toolchain.

## v1.3.1

### Improvements 🌱

* Passing both `--offline` and a GitHub token (either implicitly with
  `GH_TOKEN` or explicitly with `--gh-token`) no longer results in an
  error. `--offline` is now given precedence, regardless of
  any other flags or environment settings (#519)

### Bug Fixes 🐛

* Fixed a bug where `zizmor` would fail to parse composite actions with
  inputs/outputs that are missing descriptions (#502)
* Expressions that contain indices with non-semantic whitespace are now parsed
  correctly (#511)
* Fixed a false positive in [ref-confusion] where partial tag matches were
  incorrectly considered confusable (#519)
* Fixed a bug where `zizmor` would fail to parse workflow definitions with
  an expression inside `strategy.max-parallel` (#522)

## v1.3.0

This release comes with one new audit ([overprovisioned-secrets]), plus a
handful of bugfixes and analysis improvements to existing audits. It also
comes with a special easter egg for those who wish to *kvell* about their
audit results.

### New Features 🌈

* **New audit**: [overprovisioned-secrets] detects uses of the `secrets`
  context that result in excessive secret provisioning (#485)
* Added a special naches mode for when you're feeling particularly proud of
  your audit results (#490)

### Improvements 🌱

* `zizmor` produces slightly more informative error messages when given
  an invalid input file (#482)
* Case insensitivity in contexts is now handled more consistently
  and pervasively (#491)

### Bug Fixes 🐛

* Fixed a bug where `zizmor` would fail to discover actions within
  subdirectories of `.github/workflows` (#477)
* Fixed a bug where `zizmor` would fail to parse composite action definitions
  with no `name` field (#487)

## v1.2.2

### Bug Fixes 🐛

* The [excessive-permissions] audit is now more precise about both
  reusable workflows and reusable workflow calls (#473)

### Improvements 🌱

* Fetch failures when running `zizmor org/repo` are now more informative (#475)

## v1.2.1

This is a small corrective release for some SARIF behavior that
changed with v1.2.0.

### Bug Fixes 🐛

* SARIF outputs now use relative paths again, but more correctly
  than before [v1.2.0](#v120) (#469)

## v1.2.0

This release comes with one new audit ([bot-conditions]), plus a handful
of bugfixes and analysis improvements to existing audits.

One bugfix in this release is also a slight behavior change: `zizmor`
now emits SARIF outputs with absolute paths. This should not affect most
users, but may make it slightly harder to share SARIF outputs between
machines without fully reproducing exact file paths. If this affects
you, [please let us know](https://github.com/zizmorcore/zizmor/issues/new?template=bug-report.yml)!

### New Features 🌈

* **New audit**: [bot-conditions] detects spoofable uses of `github.actor`
  within dangerous triggers (#460)

### Improvements 🌱

* The [unpinned-uses] audit no longer flags local reusable workflows or actions
  as unpinned/unhashed (#439)
* The [excessive-permissions] audit has been refactored, and better captures
  both true positive and true negative cases (#441)
* The SARIF output mode (`--format=sarif`) now always returns absolute paths
  in its location information, rather than attempting to infer a (sometimes
  incorrect) repository-relative path (#453)
* `zizmor` now provides `manylinux` wheel builds for `aarch64` (#457)

### Bug Fixes 🐛

* The [template-injection] audit no longer considers `github.event.pull_request.base.sha`
  dangerous (#445)
* The [artipacked] audit now correctly handles the strings `'true'` and `'false'`
  as their boolean counterparts (#448)
* Expressions that span multiple source lines are now parsed correctly (#461)
* Workflows that contain `timeout-minutes: ${{ expr }}` are now parsed
  correctly (#462)

## v1.1.1

### Bug Fixes 🐛

* Fixed a regression where workflows with calls to unpinned reusable workflows
  would fail to parse (#437)

## v1.1.0

This release comes with one new audit ([secrets-inherit]), plus a slew
of bugfixes and internal refactors that unblock future improvements!

### New Features 🌈

* **New audit**: [secrets-inherit] detects use of `secrets: inherit` with
  reusable workflow calls (#408)

### Improvements 🌱

* The [template-injection] audit now detects injections in calls
  to @azure/cli and @azure/powershell (#421)

### Bug Fixes 🐛

* The [template-injection] audit no longer consider `github.server_url`
  dangerous (#412)
* The [template-injection] audit no longer crashes when evaluating
  the static-ness of an environment for a `uses:` step (#420)

## v1.0.1

This is a small quality and bugfix release. Thank you to everybody
who helped by reporting and shaking out bugs from our first stable release!

### Improvements 🌱

* The [github-env] audit now detects dangerous writes to `GITHUB_PATH`,
  is more precise, and can produce multiple findings per run block (#391)

### Bug Fixes 🐛

* `workflow_call.secrets` keys with missing values are now parsed correctly (#388)
* The [cache-poisoning] audit no longer incorrectly treats `docker/build-push-action` as
  a publishing workflow is `push: false` is explicitly set (#389)
* The [template-injection] audit no longer considers `github.action_path`
  to be a potentially dangerous expansion (#402)
* The [github-env] audit no longer skips `run:` steps with non-trivial
  `shell:` stanzas (#403)

## v1.0.0

This is the first stable release of `zizmor`!

Starting with this release, `zizmor` will use [Semantic Versioning] for
its versioning scheme. In short, this means that breaking changes will only
happen with a new major version.

[Semantic Versioning]: https://semver.org/

This stable release comes with a large number of new features as well
as stability commitments for existing features; read more below!

### New Features 🌈

* Composite actions (i.e. `action.yml` where the action is *not* a Docker
  or JavaScript action) are now supported, and are audited by default
  when running `zizmor` on a directory or remote repository (#331)

    !!! tip

        Composite action discovery and auditing can be disabled by passing
        `--collect=workflows-only`. Conversely, workflow discovery and auditing
        can be disabled by passing `--collect=actions-only`.

    See #350 for the status of each audit's support for analyzing
    composite actions.

* The GitHub host to connect to can now be configured with `--gh-hostname`
  or `GH_HOST` in the environment (#371)

    This can be used to connect to a GitHub Enterprise (GHE) instance
    instead of the default `github.com` instance.

### Improvements 🌱

* The [cache-poisoning] audit is now aware of common publishing actions
  and uses then to determine whether to produce a finding (#338, #341)
* The [cache-poisoning] audit is now aware of configuration-free caching
  actions, such as @Mozilla-Actions/sccache-action (#345)
* The [cache-poisoning] audit is now aware of even more caching actions
  (#346)
* The [cache-poisoning] audit is now aware of common publishing triggers
  (such as pushing to a release branch) and uses them to determine whether
  to produce a finding (#352)
* The [github-env] audit is now significantly more precise on `bash` and `pwsh`
  inputs (#354)

### Bug Fixes 🐛

* The [excessive-permissions] audit is now less noisy on single-job workflows (#337)
* Expressions like `function().foo.bar` are now parsed correctly (#340)
* The [cache-poisoning] defaults for `setup-go` were fixed (#343)
* `uses:` matching is now case-insensitive where appropriate (#353)
* Quoted YAML keys (like `'on': foo`) are now parsed correctly (#368)

## v0.10.0

**Full Changelog**: https://github.com/zizmorcore/zizmor/compare/v0.9.2...v0.10.0

### New Features 🌈
* feat: handle powershell in github-env audit by @woodruffw in #227
* feat: template-injection: filter static envs by @woodruffw in #318
* feat: add 'primary' locations by @woodruffw in #328
* feat: initial cache-poisoning audit by @ubiratansoares in #294
* feat: Fix Sarif schema and add rules to Sarif files  by @fcasal in #330

### Bug Fixes 🐛
* fix: template-injection: more safe contexts by @woodruffw in #309
* fix: expands_to_static_values considers expressions inside strings by @woodruffw in #317
* fix: sarif: add result and kind by @woodruffw in #68
* fix: sarif: use ResultKind for kind by @woodruffw in #326

### Performance Improvements 🚄
* refactor: use http-cache for caching, optimize network calls by @woodruffw in #304

### Documentation Improvements 📖
* docs: support commits in trophy case by @woodruffw in #303
* docs: Fix typo in development.md by @JustusFluegel in #305

### New Contributors
* @jsoref made their first contribution in #299
* @JustusFluegel made their first contribution in #305
* @fcasal made their first contribution in #330

## v0.9.2

**Full Changelog**: https://github.com/zizmorcore/zizmor/compare/v0.9.1...v0.9.2

### Bug Fixes 🐛
* fix: template-injection: consider runner.tool_cache safe by @woodruffw in #297

### Documentation Improvements 📖
* docs: more trophies by @woodruffw in #296

## v0.9.1

**Full Changelog**: https://github.com/zizmorcore/zizmor/compare/v0.9.0...v0.9.1

### Bug Fixes 🐛

* fix: dont crash when an expression does not expand a matrix by @ubiratansoares in #284

## v0.9.0

**Full Changelog**: https://github.com/zizmorcore/zizmor/compare/v0.8.0...v0.9.0

### New Features 🌈
* refactor: experiment with tracing by @woodruffw in #232
* feat: remove --no-progress by @woodruffw in #248

### Bug Fixes 🐛
* fix: handle non-static env: in job steps by @woodruffw in #246
* fix: template-injection: ignore another safe context by @woodruffw in #254
* fix: download both .yml and .yaml from repos by @woodruffw in #265
* fix: bump annotate-snippets to fix crash by @woodruffw in #264
* fix: move artipacked pendantic finding to auditor by @woodruffw in #272
* fix: template-injection: ignore runner.temp by @woodruffw in #277

### Performance Improvements 🚄
* feat: evaluates a matrix expansion only once by @ubiratansoares in #274

### Documentation Improvements 📖
* docs: document installing with PyPI by @woodruffw in #242
* docs: add a trophy case by @woodruffw in #243
* docs: update pre-commit docs to point to new repo by @woodruffw in #247
* docs: switch GHA example to uvx by @woodruffw in #255
* docs: add template-injection tips by @woodruffw in #259
* docs: audits: add another env hacking reference by @woodruffw in #266
* docs: Rename "unsecure" to insecure by @szepeviktor in #270
* docs: more trophies by @woodruffw in #276
* docs: make the trophy case prettier by @woodruffw in #279

## New Contributors
* @szepeviktor made their first contribution in #270

## v0.8.0

**Full Changelog**: https://github.com/zizmorcore/zizmor/compare/v0.7.0...v0.8.0

### New Features 🌈
* feat: remote auditing by @woodruffw in #230

### Bug Fixes 🐛
* fix: template-injection: ignore issue/PR numbers by @woodruffw in #238

### Documentation Improvements 📖
* docs: restore search plugin by @lazka in #239

## New Contributors
* @lazka made their first contribution in #239

## v0.7.0

**Full Changelog**: https://github.com/zizmorcore/zizmor/compare/v0.6.0...v0.7.0

### New Features 🌈
* Split unpinned-uses into two separate checks by @funnelfiasco in #205
* feat: even more precision for bash steps in github-env by @ubiratansoares in #208
* feat: add Step::default_shell by @woodruffw in #213
* feat: handle `shell: sh` in github-env by @woodruffw in #216
* feat: primitive Windows batch handling in github-env by @woodruffw in #217
* feat: unpinned-uses: make unhashed check pedantic for now by @woodruffw in #219
* feat: add personas by @woodruffw in #226

### Bug Fixes 🐛
* fix: bump github-actions-models by @woodruffw in #211

### Documentation Improvements 📖
* docs: tweak installation layout by @woodruffw in #223

## v0.6.0

**Full Changelog**: https://github.com/zizmorcore/zizmor/compare/v0.5.0...v0.6.0

This is one of `zizmor`'s bigger recent releases! Key enhancements include:

* A new `github-env` audit that detects dangerous `GITHUB_ENV` writes,
  courtesy of @ubiratansoares
* The `--min-severity` and `--min-confidence` flags for filtering results,
  courtest (in part) of @Ninja3047
* Support for `# zizmor: ignore[rule]` comments, courtesy of @ubiratansoares

### New Features 🌈

* feat: adds support to inlined ignores by @ubiratansoares in #187
* feat: add `--min-severity` by @woodruffw in #193
* feat: add `--min-confidence` by @Ninja3047 in #196
* feat: adds new github-env audit by @ubiratansoares in #192
* feat: improve precision for github-env by @woodruffw in #199
* feat: generalized ignore comments by @woodruffw in #200

### Documentation Improvements 📖

* docs: document ignore comments by @woodruffw in #190
* docs: usage: add note about support for ignore comments by @woodruffw in #191
* docs: add page descriptions by @woodruffw in #194
* docs: add more useful 3p references by @woodruffw in #198

## New Contributors

* @Ninja3047 made their first contribution in #196

## v0.5,0

**Full Changelog**: https://github.com/zizmorcore/zizmor/compare/v0.4.0...v0.5.0

### New Features 🌈
* feat: improve workflow registry error by @woodruffw in #172
* feat: unsecure-commands-allowed audit by @ubiratansoares in #176

### Documentation Improvements 📖
* docs: rewrite audit docs by @woodruffw in #167
* docs: enable social card generation by @miketheman in #175
* docs: more badges by @woodruffw in #180
* docs: adds recommentations on how to add or change audits by @ubiratansoares in #182

## New Contributors
* @chenrui333 made their first contribution in #90

## v0.4.0

**Full Changelog**: https://github.com/zizmorcore/zizmor/compare/v0.3.2...v0.4.0

### New Features 🌈
* Fix singular and plural for 'findings' by @hugovk in #162
* feat: unpinned-uses audit by @woodruffw in #161

### Bug Fixes 🐛
* Fix typos including `github.repostoryUrl` -> `github.repositoryUrl` by @hugovk in #164

## v0.3.2

**Full Changelog**: https://github.com/zizmorcore/zizmor/compare/v0.3.1...v0.3.2

### What's Changed
* fix(cli): remove '0 ignored' from another place by @woodruffw in #157
* perf: speed up [impostor-commit]'s fast path by @woodruffw in #158
* fix(cli): fixup error printing by @woodruffw in #159

## v0.3.1

**Full Changelog**: https://github.com/zizmorcore/zizmor/compare/v0.3.0...v0.3.1

### What's Changed
* feat(cli): don't render "0 ignored" by @woodruffw in #148
* feat: --no-exit-codes + sarif tweaks by @woodruffw in #154

### New Contributors
* @baggiponte made their first contribution in #150

## v0.3.0

**Full Changelog**: https://github.com/zizmorcore/zizmor/compare/v0.2.1...v0.3.0

### What's Changed

* feat: exit code support by @woodruffw in #133
* fix: github.event.merge_group.base_sha is a safe context by @woodruffw in #137
* fix: exclude information about the repo and owner by @funnelfiasco in #136
* feat: add `--no-config` by @woodruffw in #142

## v0.2.1

**Full Changelog**: https://github.com/zizmorcore/zizmor/compare/v0.2.0...v0.2.1

### What's Changed
* refactor: clean up expr APIs slightly by @woodruffw in #126
* feat: Exclude safe values from template injection rule by @funnelfiasco in #128
* fix: bump github-actions-models by @woodruffw in #131
* feat: analyze expressions for safety by @woodruffw in #127

## v0.2.0

**Full Changelog**: https://github.com/zizmorcore/zizmor/compare/v0.1.6...v0.2.0

### What's Changed
* chore: add description to `--help` by @woodruffw in #111
* fix: bump github-actions-models by @woodruffw in #112
* feat: improves plain output with audit confidence by @ubiratansoares in #119
* fix: bump github-actions-models by @woodruffw in #120
* docs: improve usage page and options for sarif and code scanning by @tobiastornros in #121
* feat: configuration file support by @woodruffw in #116

### New Contributors
* @dependabot made their first contribution in #118
* @tobiastornros made their first contribution in #121

## v0.1.6

**Full Changelog**: https://github.com/zizmorcore/zizmor/compare/v0.1.5...v0.1.6

### What's Changed
* feat: accept multiple arguments as inputs by @miketheman in #104

## v0.1.5

**Full Changelog**: https://github.com/zizmorcore/zizmor/compare/v0.1.4...v0.1.5

### What's Changed
* Exclude `github.run_*` from template injection check by @funnelfiasco in #92
* fix(ci): move read permissions to job scope by @miketheman in #95
* fix: links in README.md by @dmwyatt in #96
* test: adds acceptance tests on top of json-formatted output by @ubiratansoares in #97
* docs: add an example GHA workflow by @woodruffw in #98
* docs: update readme by @miketheman in #100
* docs: show example for usage in private repos by @miketheman in #99

### New Contributors
* @funnelfiasco made their first contribution in #92
* @dmwyatt made their first contribution in #96
* @ubiratansoares made their first contribution in #97

## v0.1.4

**Full Changelog**: https://github.com/zizmorcore/zizmor/compare/v0.1.3...v0.1.4

### What's Changed
* perf: Enable Link-Time Optimization (LTO) by @zamazan4ik in #81
* feat: begin prepping zizmor's website by @woodruffw in #78
* fix: Always use the plain formatter even when the output is not a terminal by @asmeurer in #83
* feat: show version by @miketheman in #84
* fix: finding url link to audits doc by @amenasria in #87

### New Contributors
* @zamazan4ik made their first contribution in #81
* @asmeurer made their first contribution in #83
* @amenasria made their first contribution in #87

## v0.1.3

**Full Changelog**: https://github.com/zizmorcore/zizmor/compare/v0.1.2...v0.1.3

### What's Changed
* fix: use relative workflow paths in SARIF output by @woodruffw in #77

## v0.1.2

**Full Changelog**: https://github.com/zizmorcore/zizmor/compare/v0.1.1...v0.1.2

### What's Changed
* feat: github.ref_name is always an injection risk by @woodruffw in #67
* Create workflow that runs zizmor latest by @colindean in #71
* Link to GitHub workflow examples by @ncoghlan in #70
* docs: add homebrew install by @miketheman in #74
* fix: bump github-actions-models by @woodruffw in #75

### New Contributors
* @colindean made their first contribution in #71
* @ncoghlan made their first contribution in #70

## v0.1.1

**Full Changelog**: https://github.com/zizmorcore/zizmor/compare/v0.1.0...v0.1.1

### What's Changed
* Fix typo: security -> securely by @hugovk in #61
* fix: bump github-action-models by @woodruffw in #65

### New Contributors
* @hugovk made their first contribution in #61

<!-- audit shortlinks -->

[artipacked]: ./audits.md#artipacked
[excessive-permissions]: ./audits.md#excessive-permissions
[cache-poisoning]: ./audits.md#cache-poisoning
[dangerous-triggers]: ./audits.md#dangerous-triggers
[github-env]: ./audits.md#github-env
[template-injection]: ./audits.md#template-injection
[secrets-inherit]: ./audits.md#secrets-inherit
[unpinned-uses]: ./audits.md#unpinned-uses
[bot-conditions]: ./audits.md#bot-conditions
[overprovisioned-secrets]: ./audits.md#overprovisioned-secrets
[unredacted-secrets]: ./audits.md#unredacted-secrets
[forbidden-uses]: ./audits.md#forbidden-uses
[obfuscation]: ./audits.md#obfuscation
[stale-action-refs]: ./audits.md#stale-action-refs
[unsound-contains]: ./audits.md#unsound-contains
[unpinned-images]: ./audits.md#unpinned-images
[insecure-commands]: ./audits.md#insecure-commands
[use-trusted-publishing]: ./audits.md#use-trusted-publishing
[anonymous-definition]: ./audits.md#anonymous-definition
[unsound-condition]: ./audits.md#unsound-condition
[known-vulnerable-actions]: ./audits.md#known-vulnerable-actions
[undocumented-permissions]: ./audits.md#undocumented-permissions
[ref-version-mismatch]: ./audits.md#ref-version-mismatch
[dependabot-execution]: ./audits.md#dependabot-execution
[dependabot-cooldown]: ./audits.md#dependabot-cooldown
[concurrency-limits]: ./audits.md#concurrency-limits
[archived-uses]: ./audits.md#archived-uses
[impostor-commit]: ./audits.md#impostor-commit
[misfeature]: ./audits.md#misfeature
[secrets-outside-env]: ./audits.md#secrets-outside-env
[superfluous-actions]: ./audits.md#superfluous-actions
[github-app]: ./audits.md#github-app
[unpinned-tools]: ./audits.md#unpinned-tools
[typosquat-uses]: ./audits.md#typosquat-uses
[unsound-ternary]: ./audits.md#unsound-ternary
[adhoc-packages]: ./audits.md#adhoc-packages
[insecure-url-scheme]: ./audits.md#insecure-url-scheme
[self-repository]: ./audits.md#self-repository
[ref-confusion]: ./audits.md#ref-confusion
[ref-toctou]: ./audits.md#ref-toctou
[self-hosted-runner]: ./audits.md#self-hosted-runner
[dangerous-checkout]: ./audits.md#dangerous-checkout
[weak-keygen]: ./audits.md#weak-keygen

[exit code]: ./usage.md#exit-codes

<!-- advisories -->

[GHSA-f42p-wjw5-97qh]: https://github.com/zizmorcore/zizmor/security/advisories/GHSA-f42p-wjw5-97qh

<!-- useful doc links -->

[input collection]: ./usage.md#input-collection
