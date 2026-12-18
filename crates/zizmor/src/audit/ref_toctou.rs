use github_actions_expressions::Expr;
use github_actions_models::common::{EnvValue, Uses, expr::LoE};
use subfeature::Subfeature;

use super::{Audit, AuditLoadError, audit_meta};
use crate::{
    audit::AuditError,
    finding::{Confidence, Finding, Persona, Severity, location::Locatable as _},
    models::{StepBodyCommon, StepCommon as _, repo_ref::RepoRef, workflow::Step},
    state::AuditState,
    utils::extract_fenced_expressions,
};

pub(crate) struct RefToctou;

audit_meta!(
    RefToctou,
    "ref-toctou",
    "checkout of a reference that can change after review"
);

#[async_trait::async_trait]
impl Audit for RefToctou {
    fn new(_state: &AuditState) -> Result<Self, AuditLoadError> {
        Ok(Self)
    }

    async fn audit_step<'doc>(
        &self,
        step: &Step<'doc>,
        _group: &crate::registry::input::InputGroup,
    ) -> Result<Vec<Finding<'doc>>, AuditError> {
        let mut findings = vec![];

        let Some(trigger_location) = step.workflow().issue_comment() else {
            return Ok(findings);
        };

        let Some(StepBodyCommon::Uses {
            uses: Uses::Repository(uses),
            with: LoE::Literal(with),
        }) = step.body()
        else {
            return Ok(findings);
        };

        if !RepoRef::from(uses).matches("actions/checkout") {
            return Ok(findings);
        }

        let Some(EnvValue::String(checkout_ref)) = with.get("ref") else {
            return Ok(findings);
        };

        if !checkout_ref.to_ascii_lowercase().contains("refs/pull/") {
            return Ok(findings);
        }

        for (expr, expr_span) in extract_fenced_expressions(checkout_ref) {
            let Ok(parsed) = Expr::parse(expr.as_bare()) else {
                tracing::warn!("couldn't parse expression: {expr}", expr = expr.as_raw());
                continue;
            };

            for (_, origin) in parsed
                .dataflow_contexts()
                .into_iter()
                .filter(|(context, _)| context.matches("github.event.issue.number"))
            {
                findings.push(
                    Self::finding()
                        .persona(Persona::Auditor)
                        .severity(Severity::Medium)
                        .confidence(Confidence::Medium)
                        .add_location(step.location().hidden())
                        .add_location(
                            trigger_location
                                .clone()
                                .annotated("runs in response to a comment"),
                        )
                        .add_location(
                            step.location()
                                .with_keys(["uses".into()])
                                .subfeature(Subfeature::new(0, uses.raw()))
                                .annotated("this checkout"),
                        )
                        .add_location(
                            step.location()
                                .with_keys(["with".into(), "ref".into()])
                                .primary()
                                .subfeature(Subfeature::new(
                                    expr_span.start + origin.span.start,
                                    origin.raw,
                                ))
                                .annotated("can point to a newer commit when the checkout runs"),
                        )
                        .build(step)?,
                );
            }
        }

        Ok(findings)
    }
}
