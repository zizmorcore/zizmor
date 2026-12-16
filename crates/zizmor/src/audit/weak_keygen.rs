use crate::{
    audit::{Audit, AuditLoadError, audit_meta},
    state::AuditState,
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
}
