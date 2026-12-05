//! 1Password, not implemented yet.
//!
//! Registered so there is a second provider from the first day: the list in
//! Preferences, the picker in the host editor and the `provider` id stored in
//! a profile are all written against more than one implementation. The real
//! one will run the `op` command line client the way [`super::Bitwarden`]
//! runs `bw`, and this file is the only one that changes.

use super::{ProviderState, ProviderStatus, SecretProvider, VaultItem, VaultLogin};
use crate::{Error, Result};

const NAME: &str = "1Password";

#[derive(Default)]
pub struct OnePassword;

impl OnePassword {
    pub fn new() -> Self {
        Self
    }

    fn refused<T>() -> Result<T> {
        Err(Error::ProviderNotImplemented(NAME.to_string()))
    }
}

impl SecretProvider for OnePassword {
    fn id(&self) -> &'static str {
        "1password"
    }

    fn name(&self) -> &'static str {
        NAME
    }

    fn status(&self) -> ProviderStatus {
        ProviderStatus::new(ProviderState::NotImplemented)
            .with_detail("1Password support is planned and not available in this version.")
    }

    fn unlock(&self, _master_password: &str) -> Result<()> {
        Self::refused()
    }

    fn lock(&self) {}

    fn search(&self, _query: &str) -> Result<Vec<VaultItem>> {
        Self::refused()
    }

    fn login(&self, _item_id: &str) -> Result<VaultLogin> {
        Self::refused()
    }
}
