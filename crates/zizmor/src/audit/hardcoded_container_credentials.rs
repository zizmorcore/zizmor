use github_actions_models::{
    common::expr::{ExplicitExpr, LoE},
    workflow::job::{Container, DockerCredentials},
};

use super::{Audit, AuditLoadError, Job, audit_meta};
use crate::{
    audit::AuditError,
    finding::{Confidence, Severity, location::Locatable as _},
    state::AuditState,
};

pub(crate) struct HardcodedContainerCredentials;

audit_meta!(
    HardcodedContainerCredentials,
    "hardcoded-container-credentials",
    "hardcoded credential in GitHub Actions container configurations"
);

#[async_trait::async_trait]
impl Audit for HardcodedContainerCredentials {
    fn new(_state: &AuditState) -> Result<Self, AuditLoadError>
    where
        Self: Sized,
    {
        Ok(Self)
    }

    async fn audit_workflow<'doc>(
        &self,
        workflow: &'doc crate::models::workflow::Workflow,
        _group: &crate::registry::input::InputGroup,
    ) -> Result<Vec<crate::finding::Finding<'doc>>, AuditError> {
        let mut findings = vec![];

        for job in workflow.jobs() {
            let Job::NormalJob(job) = &job else {
                continue;
            };

            if let Some(Container::Container {
                image: _,
                credentials:
                    Some(DockerCredentials {
                        username: _,
                        password: Some(password),
                    }),
                ..
            }) = &job.container
            {
                // If the password doesn't parse as an expression, it's hardcoded.
                if ExplicitExpr::from_curly(password).is_none() {
                    findings.push(
                        Self::finding()
                            .severity(Severity::High)
                            .confidence(Confidence::High)
                            .add_location(job.location().with_keys(["container".into()]).hidden())
                            .add_location(
                                job.location()
                                    .with_keys(["container".into()])
                                    .annotated("this container definition")
                                    .key_only(),
                            )
                            .add_location(
                                job.location()
                                    .primary()
                                    .with_keys([
                                        "container".into(),
                                        "credentials".into(),
                                        "password".into(),
                                    ])
                                    .annotated("uses a hard-coded credential here"),
                            )
                            .build(workflow)?,
                    )
                }
            }

            let LoE::Literal(services) = &job.services else {
                // TODO: Handle this? The container credential could
                // be hard-coded via a context somewhere.
                continue;
            };

            for (service, config) in services.iter() {
                if let Container::Container {
                    image: _,
                    credentials:
                        Some(DockerCredentials {
                            username: _,
                            password: Some(password),
                        }),
                    ..
                } = &config
                    && ExplicitExpr::from_curly(password).is_none()
                {
                    findings.push(
                        Self::finding()
                            .severity(Severity::High)
                            .confidence(Confidence::High)
                            .add_location(job.location().with_keys(["services".into()]).hidden())
                            .add_location(
                                job.location()
                                    .with_keys(["services".into(), service.as_str().into()])
                                    .annotated("this service definition")
                                    .key_only(),
                            )
                            .add_location(
                                job.location()
                                    .primary()
                                    .with_keys([
                                        "services".into(),
                                        service.as_str().into(),
                                        "credentials".into(),
                                        "password".into(),
                                    ])
                                    .annotated("uses a hard-coded credential here"),
                            )
                            .build(workflow)
                            .map_err(Self::err)?,
                    )
                }
            }
        }

        Ok(findings)
    }
}
