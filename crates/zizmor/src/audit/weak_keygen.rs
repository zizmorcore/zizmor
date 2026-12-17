use subfeature::Subfeature;
use tree_sitter::StreamingIterator as _;

use crate::{
    audit::{Audit, AuditError, AuditLoadError, audit_meta},
    finding::{Confidence, Finding, Persona, Severity},
    models::{StepBodyCommon, StepCommon},
    state::AuditState,
    utils,
};

pub(crate) struct WeakKeygen;

audit_meta!(WeakKeygen, "weak-keygen", "weak key generation");

#[async_trait::async_trait]
impl Audit for WeakKeygen {
    fn new(_state: &AuditState) -> Result<Self, AuditLoadError>
    where
        Self: Sized,
    {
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

impl WeakKeygen {
    fn is_weak_keygen_command<'doc>(
        cmd: &'doc str,
        args: impl Iterator<Item = &'doc str>,
    ) -> Option<Persona> {
        let mut args = args;
        match cmd {
            "ssh-keygen" => {
                // We need to get the key type from `-t` and the key length from `-b`.
                let mut key_type = None;
                let mut key_length = None;

                while let Some(arg) = args.next() {
                    match arg {
                        "-t" => key_type = args.next(),
                        "-b" => key_length = args.next(),
                        _ => {}
                    }
                }

                // NOTE(ww): The personas here are currently somewhat subjective.
                // The rough idea is to flag keys at or below (approximately) 112
                // bits of symmetric security as weak under the "regular" persona,
                // and below 128 bits of symmetric security as weak under the "pedantic" persona.
                //
                // These correspond to Table 4 in NIST SP 800-57 Part 1 Rev. 6, IPD
                // (December 2025):
                // https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r6.ipd.pdf
                match (key_type, key_length.map(|len| len.parse::<u64>())) {
                    // Up to ~128 bits.
                    (Some("rsa"), Some(Ok(len))) if len <= 3072 => Some(Persona::Regular),
                    // Up to ~192 bits.
                    (Some("rsa"), Some(Ok(len))) if len < 7680 => Some(Persona::Pedantic),
                    // >=192 bits, but not PQ.
                    (Some("rsa"), _) => Some(Persona::Auditor),
                    // There are technically stronger DSA key sizes, but they are rarely used in practice,
                    // and ssh-keygen itself only supports 1024-bit DSA keys (~80 bits symmetric).
                    (Some("dsa"), _) => Some(Persona::Regular),
                    // Up to ~128 bits.
                    (Some("ecdsa" | "ecdsa-sk"), Some(Ok(len))) if len <= 256 => {
                        Some(Persona::Regular)
                    }
                    // Up to ~192 bits.
                    (Some("ecdsa" | "ecdsa-sk"), Some(Ok(len))) if len <= 384 => {
                        Some(Persona::Regular)
                    }
                    // >=192 bits, but not PQ.
                    (Some("ecdsa" | "ecdsa-sk"), _) => Some(Persona::Auditor),
                    // Ed25519 is ~128 bits symmetric.
                    (Some("ed25519" | "ed25519-sk"), None) => Some(Persona::Regular),
                    // TODO: Bother matching explicitly on mldsa hybrids?
                    _ => None,
                }
            }
            // TODO: patterns for GPG, etc.
            _ => None,
        }
    }

    fn weak_keygen_candidates<'doc>(
        &self,
        run: &'doc str,
        shell: &str,
    ) -> Result<Vec<(Subfeature<'doc>, Persona)>, AuditError> {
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

        let mut results = vec![];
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

            if let Some(persona) = Self::is_weak_keygen_command(cmd, args) {
                let span = mat
                    .captures()
                    .iter()
                    .find(|cap| cap.index == query.span_idx)
                    .expect("internal error: expected capture for span");

                results.push((run.subfeature(span.node), persona));
            }
        });

        Ok(results)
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

        for (subfeature, persona) in self.weak_keygen_candidates(run, shell)? {
            findings.push(
                Self::finding()
                    .severity(Severity::High)
                    .confidence(Confidence::High)
                    .persona(persona)
                    .add_location(step.location().hidden())
                    .add_location(step.location_with_grip())
                    .add_location(
                        step.location()
                            .primary()
                            .with_keys(["run".into()])
                            .subfeature(subfeature)
                            .annotated("performs weak key generation here"),
                    )
                    .build(step)?,
            );
        }

        Ok(findings)
    }
}
