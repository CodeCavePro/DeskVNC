/// Crate-wide result alias.
pub type Result<T> = std::result::Result<T, Error>;

/// Why a password manager call failed, for the webview to choose what to
/// offer. The message beside it is for the person.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProviderCode {
    Locked,
    NotInstalled,
    SignedOut,
    ItemMissing,
    NotALogin,
    PasswordHidden,
    NoEditPermission,
    OrgPolicy,
    Archived,
    PremiumRequired,
    InTrash,
    ChangedElsewhere,
    Timeout,
    Unsupported,
    Error,
}

/// All errors produced by `vnc-store`.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("keychain error: {0}")]
    Keyring(#[from] keyring::Error),

    #[error("credential store is locked; unlock it with the master password first")]
    Locked,

    #[error("wrong master password (or the credential file is corrupted)")]
    InvalidMasterPassword,

    #[error(
        "serialized credentials are {size} bytes, exceeding the {limit}-byte \
         platform credential limit (Windows Credential Manager blob cap)"
    )]
    CredentialTooLarge { size: usize, limit: usize },

    #[error("credential file is malformed: {0}")]
    MalformedCredentialFile(String),

    #[error("cryptographic operation failed: {0}")]
    Crypto(String),

    #[error("image processing error: {0}")]
    Image(String),

    #[error("invalid data: {0}")]
    InvalidData(String),

    #[error(
        "this profile's RDP settings are version {found}, and this build \
         understands up to version {max}: the profile was written by a newer \
         version of the app"
    )]
    RdpSettingsTooNew { found: u32, max: u32 },

    #[error(
        "this profile's SSH settings are version {found}, and this build \
         understands up to version {max}: the profile was written by a newer \
         version of the app"
    )]
    SshSettingsTooNew { found: u32, max: u32 },

    #[error("this .rdp file cannot be imported: {0}")]
    RdpFileRefused(String),

    #[error("could not determine the application data directory")]
    NoDataDir,

    #[error("{provider} is locked; unlock it to use the passwords it holds")]
    ProviderLocked { provider: String },

    #[error("{provider}: {message}")]
    Provider { provider: String, message: String },

    /// A password manager refusal the webview acts on by `code`. Reads the
    /// same as [`Error::Provider`], so a message that only gained a code is
    /// shown unchanged.
    #[error("{provider}: {message}")]
    ProviderFailed {
        provider: String,
        code: ProviderCode,
        message: String,
    },

    /// The password manager has no way to do this (it only reads, say).
    #[error("{provider} cannot {action}")]
    ProviderUnsupported {
        provider: String,
        action: &'static str,
    },

    #[error("this version of the app knows no password manager called {0:?}")]
    UnknownProvider(String),
}

impl Error {
    /// The code of a password manager error, None for every other error.
    pub fn provider_code(&self) -> Option<ProviderCode> {
        match self {
            Self::ProviderLocked { .. } => Some(ProviderCode::Locked),
            Self::ProviderFailed { code, .. } => Some(*code),
            Self::ProviderUnsupported { .. } | Self::UnknownProvider(_) => {
                Some(ProviderCode::Unsupported)
            }
            Self::Provider { .. } => Some(ProviderCode::Error),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_codes_and_messages() {
        let failed = Error::ProviderFailed {
            provider: "Bitwarden".into(),
            code: ProviderCode::ItemMissing,
            message: "the item is no longer in your vault".into(),
        };
        assert_eq!(
            failed.to_string(),
            "Bitwarden: the item is no longer in your vault"
        );
        assert_eq!(failed.provider_code(), Some(ProviderCode::ItemMissing));
        let unsupported = Error::ProviderUnsupported {
            provider: "Bitwarden".into(),
            action: "create items",
        };
        assert_eq!(unsupported.to_string(), "Bitwarden cannot create items");
        assert_eq!(unsupported.provider_code(), Some(ProviderCode::Unsupported));
        assert_eq!(
            Error::ProviderLocked {
                provider: "Bitwarden".into()
            }
            .provider_code(),
            Some(ProviderCode::Locked)
        );
        assert_eq!(Error::Locked.provider_code(), None);
        assert_eq!(
            serde_json::to_string(&ProviderCode::NoEditPermission).unwrap(),
            "\"no-edit-permission\""
        );
    }
}
