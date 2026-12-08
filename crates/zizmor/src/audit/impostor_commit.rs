//! Audits reusable workflows and pinned actions for "impostor" commits,
//! using the ref lookup technique from [`clank`].
//!
//! `clank` is licensed by Chainguard under the Apache-2.0 License.
//!
//! [`clank`]: https://github.com/chainguard-dev/clank

use anyhow::anyhow;
use github_actions_models::common::Uses;
use subfeature::Subfeature;

use super::{Audit, AuditLoadError, audit_meta};
use crate::{
    audit::AuditError,
    finding::{Confidence, Finding, Severity, location::Locatable as _},
    git::{self, RemoteRefs, types::Oid, types::OidRef},
    github::{self, ComparisonStatus},
    models::{
        StepCommon as _,
        pre_commit::PreCommitConfig,
        repo_ref::{RepoRef, Slug},
        workflow::{ReusableWorkflowCallJob, Step},
    },
    state::AuditState,
    utils::once::debug_once,
};

const IMPOSTOR_ANNOTATION: &str = "uses a commit that doesn't belong to the specified org/repo";

pub(crate) struct ImpostorCommit {
    gh_client: github::Client,
    git_client: git::Client,
}

audit_meta!(
    ImpostorCommit,
    "impostor-commit",
    "commit with no history in referenced repository"
);

/// An intermediate result type for the impostor check. This is used to
/// encode our fallthroughs from fastest -> fast -> slow paths for
/// impostor checks.
enum IntermediateDetermination {
    /// Definitely an impostor.
    NotImpostor,
    /// Definitely not an impostor.
    Impostor,
    /// Not sure yet.
    Indeterminate,
}

impl ImpostorCommit {
    async fn named_ref_contains_commit(
        &self,
        slug: &Slug<'_>,
        base_ref: &str,
        head_ref: &str,
    ) -> Result<bool, AuditError> {
        Ok(
            match self
                .gh_client
                .compare_commits(slug, base_ref, head_ref)
                .await
                .map_err(Self::err)?
            {
                // A base ref "contains" a commit if the base is either identical
                // to the head ("identical") or the target is behind the base ("behind").
                Some(comp) => {
                    matches!(comp, ComparisonStatus::Behind | ComparisonStatus::Identical)
                }
                // GitHub's API returns 404 when the refs under comparison
                // are completely divergent, i.e. no contains relationship is possible.
                None => false,
            },
        )
    }

    /// Our "fastest path" impostor check: iterate through the remote's tags and branches
    /// and see if any of them point directly at `candidate_oid`. This is fast for two reasons:
    ///
    /// 1. We expect the majority of users to be on the happy path where their hash-pin
    ///    is directly at the tip of some tag or branch.
    /// 2. Internally, listing refs is very cheap within zizmor (since we GitHub's
    ///    Git backend directly, not the REST API), at least compared to a REST API roundtrip.
    async fn fastest_path_impostor_check(
        &self,
        refs: &RemoteRefs,
        candidate_oid: OidRef<'_>,
    ) -> Result<IntermediateDetermination, AuditError> {
        for tag in refs.by_kind(git::RefKind::Tag) {
            if tag.oid.as_ref() == candidate_oid {
                return Ok(IntermediateDetermination::NotImpostor);
            }
        }

        for branch in refs.by_kind(git::RefKind::Branch) {
            if branch.oid.as_ref() == candidate_oid {
                return Ok(IntermediateDetermination::NotImpostor);
            }
        }

        Ok(IntermediateDetermination::Indeterminate)
    }

    /// Our second fastest impostor check: we use GitHub's undocumented
    /// `branch_commits` API, which is what GitHub's own frontend uses to
    /// perform a fast check for which tags and/or branches a commit OID
    /// appears on.
    ///
    /// TODO: Benchmark this more; this might actually be faster than listing refs?
    /// We currently assume this is slower because it's through the REST API.
    async fn fast_path_impostor_check(
        &self,
        slug: &Slug<'_>,
        candidate_oid: OidRef<'_>,
    ) -> IntermediateDetermination {
        match self
            .gh_client
            .branch_commits(slug, candidate_oid.as_str())
            .await
        {
            Ok(branch_commits) => {
                if branch_commits.is_empty() {
                    IntermediateDetermination::Impostor
                } else {
                    IntermediateDetermination::NotImpostor
                }
            }
            Err(e) => {
                tracing::warn!("fast path impostor check failed for {slug}: {e}");
                IntermediateDetermination::Indeterminate
            }
        }
    }

    /// Perform both our fastest path and fast path impostor check on the candidate OID.
    async fn combined_fast_paths_impostor_check(
        &self,
        slug: &Slug<'_>,
        refs: &RemoteRefs,
        candidate_oid: OidRef<'_>,
    ) -> Result<IntermediateDetermination, AuditError> {
        match self
            .fastest_path_impostor_check(refs, candidate_oid)
            .await?
        {
            IntermediateDetermination::Indeterminate => {
                Ok(self.fast_path_impostor_check(slug, candidate_oid).await)
            }
            determination => Ok(determination),
        }
    }

    /// Our slow path for impostor checks: we use GitHub's comparison API
    /// to see whether any tag or branch in the repo has the candidate OID
    /// in its history.
    ///
    /// This is ludicrously slow, both because this endpoint is slow
    /// and because in the worst case it requires pathological numbers
    /// of requests (thousands for repos with thousands of branches or tags).
    async fn slow_path_impostor_check(
        &self,
        slug: &Slug<'_>,
        refs: &RemoteRefs,
        candidate_oid: OidRef<'_>,
    ) -> Result<IntermediateDetermination, AuditError> {
        for branch in refs.by_kind(git::RefKind::Branch) {
            if self
                .named_ref_contains_commit(
                    slug,
                    &format!("refs/heads/{}", branch.name),
                    candidate_oid.as_str(),
                )
                .await?
            {
                return Ok(IntermediateDetermination::NotImpostor);
            }
        }

        for tag in refs.by_kind(git::RefKind::Tag) {
            if self
                .named_ref_contains_commit(
                    slug,
                    &format!("refs/tags/{}", tag.name),
                    candidate_oid.as_str(),
                )
                .await?
            {
                return Ok(IntermediateDetermination::NotImpostor);
            }
        }

        // At this point we pretty much know it's an impostor commit,
        // but we don't make that classification here.
        Ok(IntermediateDetermination::Indeterminate)
    }

    /// Returns a boolean indicating whether or not this commit is an "impostor",
    /// i.e. resolves due to presence in GitHub's fork network but is not actually
    /// present in any of the specified `owner/repo`'s tags or branches.
    async fn impostor(&self, repo_ref: impl Into<RepoRef<'_>>) -> Result<bool, AuditError> {
        let repo_ref = repo_ref.into();
        let Some(slug) = repo_ref.slug() else {
            return Ok(false);
        };

        // If there's no ref or the ref is not a commit, there's nothing to impersonate.
        let Some(initial_candidate_oid) = repo_ref.oid() else {
            return Ok(false);
        };

        // Our logic is a little nuanced here: we have two fast paths, and we want to try
        // both fast paths on the commit OID before we fall back to the slow path.
        // So what we do is first try the fast paths while *assuming* that the user has
        // hash-pinned to a commit OID. If that fails we then treat their hash-pin
        // as a tag OID, try the fast paths again, and then only fall through
        // to the slow path after that.

        let refs = self
            .git_client
            .list_refs(slug.slug())
            .await
            .map_err(Self::err)?;
        match self
            .combined_fast_paths_impostor_check(&slug, &refs, initial_candidate_oid)
            .await?
        {
            IntermediateDetermination::NotImpostor => return Ok(false),
            IntermediateDetermination::Impostor => return Ok(true),
            IntermediateDetermination::Indeterminate => {
                // Fall through.
            }
        }

        // If our first set of fast paths didn't work then `initial_candidate_oid`
        // might actually be a tag OID, so we need to peel it to find the real
        // underlying commit OID for the checks below.
        let peeled_oid = self
            .gh_client
            .tag_oid_to_commit_oid(&slug, initial_candidate_oid)
            .await
            .map_err(Self::err)?;
        let final_candidate_oid = peeled_oid
            .as_ref()
            .map_or(initial_candidate_oid, Oid::as_ref);

        // At this point we definitely have a commit OID, so try the fast
        // paths again if the OID has changed.
        if initial_candidate_oid != final_candidate_oid {
            match self
                .combined_fast_paths_impostor_check(&slug, &refs, final_candidate_oid)
                .await?
            {
                IntermediateDetermination::NotImpostor => return Ok(false),
                IntermediateDetermination::Impostor => return Ok(true),
                IntermediateDetermination::Indeterminate => {
                    // Fall through.
                }
            }
        }

        match self
            .slow_path_impostor_check(&slug, &refs, final_candidate_oid)
            .await?
        {
            IntermediateDetermination::NotImpostor => Ok(false),
            // If we've made it here, the commit isn't present in any commit or tag's history,
            // strongly suggesting that it's an impostor.
            _ => Ok(true),
        }
    }
}

#[async_trait::async_trait]
impl Audit for ImpostorCommit {
    fn new(state: &AuditState) -> Result<Self, AuditLoadError> {
        if state.no_online_audits {
            return Err(AuditLoadError::Skip(anyhow!(
                "offline audits only requested"
            )));
        }

        state
            .gh_client
            .clone()
            .zip(state.git_client.clone())
            .ok_or_else(|| AuditLoadError::Skip(anyhow!("can't run without a GitHub API token")))
            .map(|(gh_client, git_client)| Self {
                gh_client,
                git_client,
            })
    }

    async fn audit_step<'doc>(
        &self,
        step: &Step<'doc>,
        group: &crate::registry::input::InputGroup,
    ) -> Result<Vec<Finding<'doc>>, AuditError> {
        // If we have a lockfile and this step's workflow is present in it,
        // then we assume that the lockfile is protecting against impostor commits.
        if let Some(lock) = group.lock()
            && lock.is_locked(step.as_ref())
        {
            debug_once!(
                "{input} is covered by a lockfile, no impostor commit checks needed",
                input = step.as_ref()
            );
            return Ok(vec![]);
        }

        let Some(Uses::Repository(uses)) = step.uses() else {
            return Ok(vec![]);
        };

        let mut findings = vec![];
        if self.impostor(uses).await? {
            let finding_builder = Self::finding()
                .severity(Severity::High)
                .confidence(Confidence::High)
                .add_location(step.location_with_grip())
                .add_location(
                    step.location()
                        .with_keys(["uses".into()])
                        .subfeature(Subfeature::new(0, uses.raw()))
                        .primary()
                        .annotated(IMPOSTOR_ANNOTATION),
                );

            findings.push(finding_builder.build(step)?);
        }

        Ok(findings)
    }

    async fn audit_reusable_job<'doc>(
        &self,
        job: &ReusableWorkflowCallJob<'doc>,
        _group: &crate::registry::input::InputGroup,
    ) -> Result<Vec<Finding<'doc>>, AuditError> {
        // Reusable workflows can also be commit pinned, meaning
        // they can also be impersonated.
        let Uses::Repository(uses) = &job.uses else {
            return Ok(vec![]);
        };

        let mut findings = vec![];
        if self.impostor(uses).await? {
            let finding_builder = Self::finding()
                .severity(Severity::High)
                .confidence(Confidence::High)
                .add_location(job.location_with_grip())
                .add_location(
                    job.location()
                        .with_keys(["uses".into()])
                        .subfeature(Subfeature::new(0, uses.raw()))
                        .primary()
                        .annotated(IMPOSTOR_ANNOTATION),
                );

            findings.push(finding_builder.build(job)?);
        }

        Ok(findings)
    }

    async fn audit_composite_step<'a>(
        &self,
        step: &super::CompositeStep<'a>,
        _group: &crate::registry::input::InputGroup,
    ) -> Result<Vec<Finding<'a>>, AuditError> {
        let mut findings = vec![];
        let Some(Uses::Repository(uses)) = step.uses() else {
            return Ok(findings);
        };

        if self.impostor(uses).await? {
            let finding_builder = Self::finding()
                .severity(Severity::High)
                .confidence(Confidence::High)
                .add_location(step.location_with_grip())
                .add_location(
                    step.location()
                        .with_keys(["uses".into()])
                        .subfeature(Subfeature::new(0, uses.raw()))
                        .primary()
                        .annotated(IMPOSTOR_ANNOTATION),
                );

            findings.push(finding_builder.build(step).map_err(Self::err)?);
        }

        Ok(findings)
    }

    async fn audit_pre_commit_config<'doc>(
        &self,
        pre_commit: &'doc PreCommitConfig,
        _group: &crate::registry::input::InputGroup,
    ) -> Result<Vec<Finding<'doc>>, AuditError> {
        let mut findings = vec![];

        for repo in pre_commit.repos() {
            let Some(remote) = repo.repo() else {
                continue;
            };

            if self.impostor(remote).await? {
                findings.push(
                    Self::finding()
                        .severity(Severity::High)
                        .confidence(Confidence::High)
                        .add_location(repo.location_with_grip())
                        .add_location(
                            repo.location()
                                .with_keys(["rev".into()])
                                .annotated(IMPOSTOR_ANNOTATION)
                                .primary(),
                        )
                        .build(pre_commit)?,
                );
            }
        }

        Ok(findings)
    }
}
