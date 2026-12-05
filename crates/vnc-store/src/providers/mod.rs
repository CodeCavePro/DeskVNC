//! Password managers a host can take its sign in from.
//!
//! The keychain ([`crate::CredentialStore`]) is where DeskVNC keeps a secret
//! somebody typed into it. A provider is the other direction: the secret
//! already lives in a password manager, and a host profile only says which
//! item it is ([`CredentialSource`]). Nothing from the vault is written to the
//! profile database or to the keychain; the login is fetched when a session
//! connects and dropped when the handshake has it.
//!
//! One trait, [`SecretProvider`], and a [`ProviderRegistry`] that holds every
//! implementation this build ships:
//!
//! - [`Bitwarden`], through the official `bw` command line client.
//! - [`OnePassword`], a placeholder that reports itself as not implemented.
//!   It is registered so the rest of the app (the list in Preferences, the
//!   picker in the host editor, the stored `provider` id) is exercised with
//!   more than one provider from the start.
//!
//! Adding a provider is one file implementing the trait and one line in
//! [`ProviderRegistry::with_defaults`].
//!
//! All calls block (a provider usually runs a child process or talks to a
//! local agent). Callers on an async runtime wrap them in
//! `tokio::task::spawn_blocking`, like every other call into this crate.

mod bitwarden;
mod onepassword;

use std::sync::Arc;

use remote_core::ProtocolKind;
use zeroize::Zeroize;

use crate::{Error, HostProfile, Result, StoredCredentials};

pub use bitwarden::{Bitwarden, BwOutput, BwRunner};
pub use onepassword::OnePassword;

/// What a provider can do right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProviderState {
    /// Unlocked: items can be searched and fetched.
    Ready,
    /// Signed in, and waiting for the master password.
    Locked,
    /// Installed, but nobody has signed in to it on this computer.
    SignedOut,
    /// The program this provider talks to is not on this computer.
    NotInstalled,
    /// This build names the provider and cannot use it yet.
    NotImplemented,
    /// The provider answered with something this build could not read.
    Error,
}

/// A provider's state, with the two things worth showing beside it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderStatus {
    pub state: ProviderState,
    /// The account signed in, when the provider says. Not a secret.
    pub account: Option<String>,
    /// A sentence for the person, when the state alone does not say enough.
    pub detail: Option<String>,
}

impl ProviderStatus {
    pub fn new(state: ProviderState) -> Self {
        Self {
            state,
            account: None,
            detail: None,
        }
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }
}

/// One login in a vault, as the picker shows it. Never carries the password,
/// so it is safe to hand to the webview.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultItem {
    pub id: String,
    pub name: String,
    pub username: Option<String>,
}

/// A login fetched from a vault. Deliberately not `Serialize`: it stays in
/// Rust, exactly like [`StoredCredentials`] loaded from the keychain.
#[derive(Default)]
pub struct VaultLogin {
    pub username: Option<String>,
    pub password: Option<String>,
}

impl std::fmt::Debug for VaultLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redact = |v: &Option<String>| if v.is_some() { "Some(***)" } else { "None" };
        f.debug_struct("VaultLogin")
            .field("username", &redact(&self.username))
            .field("password", &redact(&self.password))
            .finish()
    }
}

impl Drop for VaultLogin {
    fn drop(&mut self) {
        for field in [&mut self.username, &mut self.password] {
            if let Some(value) = field.as_mut() {
                value.zeroize();
            }
        }
    }
}

impl VaultLogin {
    /// The login as the fields `protocol` signs in with.
    ///
    /// A vault item is one user name and one password; the store has a slot
    /// per protocol. VNC fills both of its password slots, because which one
    /// is read depends on the security type the server negotiates.
    ///
    /// An RDP name goes into the user slot whole, `DOMAIN\user` and
    /// `user@domain` alike, and the domain slot is left empty. The RDP core
    /// splits it where it decides who is signing in
    /// (`rdp_core::connection::nla::logon_identity`), and there a name that
    /// carries its own domain keeps it. Split here instead, the domain
    /// became a stored one, which the profile's configured domain overrides:
    /// a host whose settings name `OLDCORP` (an imported `.rdp` file writes
    /// that, and the editor shows no box for it) signed a vault item for
    /// `NEWCORP\alice` in as `OLDCORP\alice`, somebody else's account.
    pub fn into_stored(mut self, protocol: ProtocolKind) -> StoredCredentials {
        let user = self.username.take().filter(|u| !u.trim().is_empty());
        let password = self.password.take().filter(|p| !p.is_empty());
        let mut out = StoredCredentials::default();
        match protocol {
            ProtocolKind::Rdp => {
                out.rdp_user = user;
                out.rdp_password = password;
            }
            ProtocolKind::Ssh => {
                out.ssh_user = user;
                out.ssh_password = password;
            }
            _ => {
                out.vencrypt_user = user;
                out.vencrypt_pass = password.clone();
                out.vnc_password = password;
            }
        }
        out
    }
}

/// A password manager.
///
/// Implementations are `Send + Sync` and keep whatever session they hold
/// behind their own lock; every method may be called from any blocking thread.
pub trait SecretProvider: Send + Sync {
    /// The stable id stored in a profile's [`CredentialSource`]. Lower case,
    /// never shown, never changed once shipped.
    fn id(&self) -> &'static str;

    /// The name people know it by.
    fn name(&self) -> &'static str;

    fn status(&self) -> ProviderStatus;

    /// Unlock the vault for this run of the app.
    fn unlock(&self, master_password: &str) -> Result<()>;

    /// Forget whatever [`SecretProvider::unlock`] obtained.
    fn lock(&self);

    /// Logins matching `query`, without their passwords.
    fn search(&self, query: &str) -> Result<Vec<VaultItem>>;

    /// The login for one item, by the id [`SecretProvider::search`] returned.
    fn login(&self, item_id: &str) -> Result<VaultLogin>;
}

/// Which vault item a host signs in with: the typed form of the
/// `hosts.credential_source` blob.
///
/// Holds an item's id and, for display only, the name it had when it was
/// picked. No secret, so it is stored in the profile database in clear.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialSource {
    /// A [`SecretProvider::id`].
    pub provider: String,
    pub item_id: String,
    #[serde(default)]
    pub item_name: Option<String>,
}

impl CredentialSource {
    /// Reads the column. `None`, an empty string and JSON `null` all mean
    /// "this host uses what DeskVNC saved itself". A blob that will not parse
    /// is an error rather than `None`: silently falling back to the keychain
    /// would send a different password than the one the person chose.
    pub fn parse(raw: Option<&str>) -> Result<Option<Self>> {
        let Some(raw) = raw.map(str::trim).filter(|r| !r.is_empty() && *r != "null") else {
            return Ok(None);
        };
        let source: Self = serde_json::from_str(raw)
            .map_err(|e| Error::InvalidData(format!("credential source: {e}")))?;
        if source.provider.trim().is_empty() || source.item_id.trim().is_empty() {
            return Err(Error::InvalidData(
                "credential source names no provider or no item".into(),
            ));
        }
        Ok(Some(source))
    }

    /// Whether the column says this host signs in from a password manager.
    ///
    /// True for a link that will not parse, too. A caller that only has to
    /// know whether what the keychain holds is still this host's sign in
    /// must not take a broken link for no link, for the reason
    /// [`CredentialSource::parse`] gives.
    pub fn is_linked(raw: Option<&str>) -> bool {
        !matches!(Self::parse(raw), Ok(None))
    }

    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }
}

/// Whether a profile's link to a vault item is one a connect may use.
///
/// A vault item is a user name and a password, so a link applies where the
/// host signs in with exactly that: VNC, RDP, and SSH set to sign in with a
/// password. Not a Boundary computer, which has neither, and not an SSH host
/// that signs in with a key file or an agent: its secret is a key's
/// passphrase, and a vault password offered as one is the wrong secret in the
/// right slot. A protocol this build does not know is not trusted with one
/// either.
///
/// The host editor applies the same rule when it saves (`vaultLinkApplies`
/// in `ui/src/lib/hostDraft.ts`), but a profile can reach the store without
/// passing through that editor (an older webview, a hand edit, a restored
/// database), so the shell does not take the saved link on trust.
pub fn link_applies(profile: &HostProfile) -> bool {
    use remote_core::options::SshAuthKind;
    match profile.protocol_kind() {
        Some(ProtocolKind::Vnc | ProtocolKind::Rdp) => true,
        Some(ProtocolKind::Ssh) => matches!(
            crate::SshSettings::parse(profile.ssh_settings.as_deref()),
            Ok(Some(settings)) if settings.options.auth == SshAuthKind::Password
        ),
        _ => false,
    }
}

/// Every provider this build knows, in the order they are listed.
pub struct ProviderRegistry {
    providers: Vec<Arc<dyn SecretProvider>>,
}

impl ProviderRegistry {
    /// The providers DeskVNC ships.
    pub fn with_defaults() -> Self {
        Self::new(vec![
            Arc::new(Bitwarden::new()),
            Arc::new(OnePassword::new()),
        ])
    }

    pub fn new(providers: Vec<Arc<dyn SecretProvider>>) -> Self {
        Self { providers }
    }

    pub fn all(&self) -> &[Arc<dyn SecretProvider>] {
        &self.providers
    }

    pub fn get(&self, id: &str) -> Result<Arc<dyn SecretProvider>> {
        self.providers
            .iter()
            .find(|p| p.id() == id)
            .cloned()
            .ok_or_else(|| Error::UnknownProvider(id.to_string()))
    }

    /// The login a profile's [`CredentialSource`] points at.
    pub fn resolve(&self, source: &CredentialSource) -> Result<VaultLogin> {
        self.get(&source.provider)?.login(&source.item_id)
    }

    pub fn lock_all(&self) {
        for provider in &self.providers {
            provider.lock();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login(user: Option<&str>, password: Option<&str>) -> VaultLogin {
        VaultLogin {
            username: user.map(str::to_string),
            password: password.map(str::to_string),
        }
    }

    fn linked(protocol: &str, ssh_settings: Option<&str>) -> HostProfile {
        HostProfile {
            protocol: protocol.into(),
            ssh_settings: ssh_settings.map(str::to_string),
            credential_source: Some(r#"{"provider":"bitwarden","itemId":"x"}"#.into()),
            ..HostProfile::default()
        }
    }

    /// Finding: the rule lived only in the webview, so a profile saved some
    /// other way could send a vault password as an SSH key's passphrase.
    #[test]
    fn a_link_applies_where_the_host_signs_in_with_a_password() {
        assert!(link_applies(&linked("vnc", None)));
        assert!(link_applies(&linked("rdp", None)));
        assert!(link_applies(&linked(
            "ssh",
            Some(r#"{"v":1,"auth":"password"}"#)
        )));
    }

    #[test]
    fn a_link_does_not_apply_where_the_secret_is_not_a_password() {
        // An SSH host with no settings signs in with the agent, the default.
        assert!(!link_applies(&linked("ssh", None)));
        assert!(!link_applies(&linked(
            "ssh",
            Some(r#"{"v":1,"auth":"agent"}"#)
        )));
        assert!(!link_applies(&linked(
            "ssh",
            Some(r#"{"v":1,"auth":"key-file","keyPath":"~/.ssh/id_ed25519"}"#)
        )));
        // Settings that will not parse do not say "password" either.
        assert!(!link_applies(&linked("ssh", Some("{not json"))));
        assert!(!link_applies(&linked("boundary", None)));
        assert!(!link_applies(&linked("spice", None)));
    }

    #[test]
    fn a_vault_login_fills_the_slots_its_protocol_reads() {
        let rdp = login(Some("alice"), Some("pw")).into_stored(ProtocolKind::Rdp);
        assert_eq!(rdp.rdp_user.as_deref(), Some("alice"));
        assert_eq!(rdp.rdp_password.as_deref(), Some("pw"));
        assert_eq!(rdp.rdp_domain, None);
        assert_eq!(rdp.vnc_password, None);

        let ssh = login(Some("ops"), Some("pw")).into_stored(ProtocolKind::Ssh);
        assert_eq!(ssh.ssh_user.as_deref(), Some("ops"));
        assert_eq!(ssh.ssh_password.as_deref(), Some("pw"));
        assert_eq!(ssh.ssh_passphrase, None);

        let vnc = login(Some("godwin"), Some("pw")).into_stored(ProtocolKind::Vnc);
        assert_eq!(vnc.vencrypt_user.as_deref(), Some("godwin"));
        assert_eq!(vnc.vencrypt_pass.as_deref(), Some("pw"));
        assert_eq!(vnc.vnc_password.as_deref(), Some("pw"));
        assert!(vnc.has_for(ProtocolKind::Vnc));
    }

    /// The name is handed on as the item has it. Splitting it is the RDP
    /// core's job, where a name with a domain of its own keeps that domain
    /// whatever the profile's settings say; a domain split off here would be
    /// a stored one, and the profile's configured domain overrides those.
    #[test]
    fn an_rdp_name_is_passed_whole_with_no_domain_of_its_own_slot() {
        for name in [
            r"CORP\alice",
            "alice@corp.example",
            r".\Administrator",
            "alice",
        ] {
            let got = login(Some(name), Some("pw")).into_stored(ProtocolKind::Rdp);
            assert_eq!(got.rdp_user.as_deref(), Some(name));
            assert_eq!(got.rdp_domain, None, "{name}");
            assert_eq!(got.rdp_password.as_deref(), Some("pw"));
        }
    }

    #[test]
    fn blank_vault_fields_are_absent_rather_than_empty() {
        let got = login(Some("  "), Some("")).into_stored(ProtocolKind::Ssh);
        assert_eq!(got.ssh_user, None);
        assert_eq!(got.ssh_password, None);
    }

    #[test]
    fn debug_never_prints_a_vault_login() {
        let shown = format!("{:?}", login(Some("alice"), Some("hunter2")));
        assert!(!shown.contains("alice"));
        assert!(!shown.contains("hunter2"));
    }

    #[test]
    fn a_credential_source_round_trips_and_absence_reads_as_none() {
        assert_eq!(CredentialSource::parse(None).unwrap(), None);
        assert_eq!(CredentialSource::parse(Some("")).unwrap(), None);
        assert_eq!(CredentialSource::parse(Some(" null ")).unwrap(), None);

        let source = CredentialSource {
            provider: "bitwarden".into(),
            item_id: "0e9a1c2e-1111-4222-8333-444455556666".into(),
            item_name: Some("Front desk".into()),
        };
        let json = source.to_json().unwrap();
        assert!(
            json.contains(r#""itemId""#),
            "camelCase, as the webview writes it"
        );
        assert_eq!(CredentialSource::parse(Some(&json)).unwrap(), Some(source));

        // The name is display only, so a blob without one still reads.
        let bare = CredentialSource::parse(Some(r#"{"provider":"bitwarden","itemId":"abc"}"#))
            .unwrap()
            .unwrap();
        assert_eq!(bare.item_name, None);
    }

    #[test]
    fn a_broken_credential_source_is_an_error_not_a_fallback() {
        assert!(CredentialSource::parse(Some("{")).is_err());
        assert!(CredentialSource::parse(Some(r#"{"provider":"","itemId":"x"}"#)).is_err());
        assert!(CredentialSource::parse(Some(r#"{"provider":"bitwarden","itemId":" "}"#)).is_err());
    }

    /// A host is linked whenever the column holds anything but "no link",
    /// a link that cannot be read included: the keychain's sign in is not
    /// that host's any more either way.
    #[test]
    fn a_host_is_linked_unless_the_column_says_no_link() {
        assert!(!CredentialSource::is_linked(None));
        assert!(!CredentialSource::is_linked(Some("")));
        assert!(!CredentialSource::is_linked(Some(" null ")));
        assert!(CredentialSource::is_linked(Some(
            r#"{"provider":"bitwarden","itemId":"abc"}"#
        )));
        assert!(CredentialSource::is_linked(Some("{")));
    }

    #[test]
    fn the_default_registry_lists_bitwarden_and_the_one_password_placeholder() {
        let registry = ProviderRegistry::with_defaults();
        let ids: Vec<&str> = registry.all().iter().map(|p| p.id()).collect();
        assert_eq!(ids, ["bitwarden", "1password"]);
        assert!(matches!(
            registry.get("keepass"),
            Err(Error::UnknownProvider(id)) if id == "keepass"
        ));

        let placeholder = registry.get("1password").unwrap();
        assert_eq!(placeholder.status().state, ProviderState::NotImplemented);
        let source = CredentialSource {
            provider: "1password".into(),
            item_id: "x".into(),
            item_name: None,
        };
        assert!(matches!(
            registry.resolve(&source),
            Err(Error::ProviderNotImplemented(_))
        ));
    }
}
