use std::sync::LazyLock;

use github_actions_models::common::Uses;
use subfeature::Subfeature;

use crate::{
    audit::{Audit, AuditError, AuditLoadError, audit_meta},
    finding::{Confidence, Finding, Persona, Severity},
    models::{StepCommon, action::CompositeStep, uses::RepositoryUsesPattern, workflow::Step},
    state::AuditState,
};

#[allow(clippy::unwrap_used)]
static SUPERFLUOUS_ACTIONS: LazyLock<Vec<(RepositoryUsesPattern, &str, Persona, Confidence)>> =
    LazyLock::new(|| {
        vec![
            (
                "ncipollo/release-action".parse().unwrap(),
                "use `gh release` in a script step",
                Persona::Regular,
                Confidence::High,
            ),
            (
                "softprops/action-gh-release".parse().unwrap(),
                "use `gh release` in a script step",
                Persona::Regular,
                Confidence::High,
            ),
            (
                "elgohr/Github-Release-Action".parse().unwrap(),
                "use `gh release` in a script step",
                Persona::Regular,
                Confidence::High,
            ),
            (
                "peter-evans/create-pull-request".parse().unwrap(),
                "use `gh pr create` in a script step",
                // NOTE(ww): Currently pedantic because creating a PR
                // with just `gh` and `git` is pretty cumbersome.
                Persona::Pedantic,
                Confidence::Low,
            ),
            (
                "peter-evans/create-or-update-comment".parse().unwrap(),
                "use `gh pr comment` or `gh issue comment` in a script step",
                // NOTE(ww): Currently pedantic because `gh` doesn't support
                // editing a comment by ID.
                // See: <https://github.com/cli/cli/issues/3613>
                Persona::Pedantic,
                Confidence::Low,
            ),
            (
                "dacbd/create-issue-action".parse().unwrap(),
                "use `gh issue create` in a script step",
                Persona::Regular,
                Confidence::High,
            ),
            (
                "actions-ecosystem/action-add-labels".parse().unwrap(),
                "use `gh issue edit --add-label` or `gh pr edit --add-label` in a script step",
                Persona::Regular,
                Confidence::High,
            ),
            (
                "actions-ecosystem/action-remove-labels".parse().unwrap(),
                "use `gh issue edit --remove-label` or `gh pr edit --remove-label` in a script step",
                Persona::Regular,
                Confidence::High,
            ),
            (
                "svenstaro/upload-release-action".parse().unwrap(),
                "use `gh release create` and `gh release upload` in a script step",
                Persona::Regular,
                Confidence::High,
            ),
            (
                "robinraju/release-downloader".parse().unwrap(),
                "use `gh release download` in a script step",
                Persona::Regular,
                Confidence::High,
            ),
            (
                "benc-uk/workflow-dispatch".parse().unwrap(),
                "use `gh workflow run` in a script step",
                Persona::Regular,
                Confidence::High,
            ),
            (
                "addnab/docker-run-action".parse().unwrap(),
                "use `docker run` in a script step, or use a container step",
                Persona::Regular,
                Confidence::High,
            ),
            (
                "sergeysova/jq-action".parse().unwrap(),
                "use `jq` in a script step",
                Persona::Regular,
                Confidence::High,
            ),
            (
                "dtolnay/rust-toolchain".parse().unwrap(),
                "use `rustup` and/or `cargo` in a script step",
                // NOTE(ww): Currently pedantic because this action does
                // some additional environment setup, and users find the
                // finding here disruptive.
                // See: <https://github.com/zizmorcore/zizmor/issues/1817>
                Persona::Pedantic,
                Confidence::Medium,
            ),
            (
                "stefanzweifel/git-auto-commit-action".parse().unwrap(),
                "use `git add`, `git commit`, and `git push` in a script step",
                // NOTE: Currently pedantic because replicating this action's
                // full behaviour (empty commit detection, auth setup, etc.)
                // requires multiple git commands and some care.
                Persona::Pedantic,
                Confidence::Low,
            ),
            (
                "EndBug/add-and-commit".parse().unwrap(),
                "use `git add`, `git commit`, and `git push` in a script step",
                // NOTE: Currently pedantic because replicating this action's
                // full behaviour (empty commit detection, auth setup, etc.)
                // requires multiple git commands and some care.
                Persona::Pedantic,
                Confidence::Low,
            ),
        ]
    });

pub(crate) struct SuperfluousActions;

impl SuperfluousActions {
    async fn process_step<'doc>(
        &self,
        step: &impl StepCommon<'doc>,
        parent_is_container: bool,
    ) -> Result<Vec<Finding<'doc>>, AuditError> {
        let Some(Uses::Repository(uses)) = step.uses() else {
            return Ok(vec![]);
        };

        let mut findings = vec![];
        for (pattern, recommendation, persona, confidence) in SUPERFLUOUS_ACTIONS.iter() {
            if pattern.matches(&uses.into()) {
                let persona = if parent_is_container {
                    // If the step is running inside a container,
                    // then we can't really be confident in saying that a user
                    // can replace any given action with a built-in tool
                    // (since the container might not have that tool).
                    //
                    // Lower to the auditor persona in that case.
                    Persona::Auditor
                } else {
                    *persona
                };

                findings.push(
                    Self::finding()
                        .confidence(*confidence)
                        .severity(Severity::Informational)
                        .persona(persona)
                        .add_location(step.location_with_grip())
                        .add_location(
                            step.location()
                                .with_keys(["uses".into()])
                                .subfeature(Subfeature::new(0, uses.raw()))
                                .annotated(*recommendation)
                                .primary(),
                        )
                        .add_location(step.location().hidden())
                        .build(step)?,
                );
            }
        }

        Ok(findings)
    }
}

audit_meta!(
    SuperfluousActions,
    "superfluous-actions",
    "action functionality is already included by the runner"
);

#[async_trait::async_trait]
impl Audit for SuperfluousActions {
    fn new(_state: &AuditState) -> Result<Self, AuditLoadError>
    where
        Self: Sized,
    {
        Ok(Self)
    }

    async fn audit_step<'doc>(
        &self,
        step: &Step<'doc>,
        _group: &crate::registry::input::InputGroup,
    ) -> Result<Vec<Finding<'doc>>, AuditError> {
        let parent_is_container = step.parent.container.is_some();
        self.process_step(step, parent_is_container).await
    }

    async fn audit_composite_step<'doc>(
        &self,
        step: &CompositeStep<'doc>,
        _group: &crate::registry::input::InputGroup,
    ) -> Result<Vec<Finding<'doc>>, AuditError> {
        self.process_step(step, false).await
    }
}
