//! Password manager commands.
//!
//! A host can take its sign in from a password manager (Bitwarden today)
//! instead of from what DeskVNC saved itself. The profile only says which vault item it is.
//!
//! SECURITY INVARIANT, the same one `credentials.rs` holds: **the webview
//! never receives a password.** It can ask which providers exist and what
//! state they are in, unlock one (the master password flows JS → Rust once),
//! and search for an item, which returns ids, names and user names only. The
//! login itself is fetched in Rust by [`linked_credentials`], inside
//! `connect_session`, `files_connect` and the agent sidecar, and goes
//! straight into the connect options.
//!
//! Whether a connect uses the vault item at all is decided first, by
//! [`link_in_effect`]: the item wins over a saved credential, which wins over
//! the host's own login, except where the saved credential is an SSH key.
//!
//! Every provider call runs a child process, so everything hops to a blocking
//! thread via [`super::blocking`].

use std::sync::Arc;

use tauri::{AppHandle, Emitter, Manager, State};
use vnc_store::{
    CredentialSource, HostProfile, ProtocolKind, ProviderRegistry, ProviderState,
    StoredCredentials, VaultItem,
};

/// The registry, as Tauri managed state. Separate from `AppState` because
/// nothing else in it depends on a password manager, and a headless build of
/// the shell does not need one to exist.
pub struct Providers(pub Arc<ProviderRegistry>);

impl Providers {
    pub fn new() -> Self {
        Self(Arc::new(ProviderRegistry::with_defaults()))
    }
}

impl Default for Providers {
    fn default() -> Self {
        Self::new()
    }
}

/// The event a window hears when a connect needed a password manager that is
/// locked. Payload: `{ "provider": "bitwarden", "name": "Bitwarden" }`.
pub const SECRET_PROVIDER_LOCKED: &str = "secret-provider-locked";

/// The event every window hears when a provider was unlocked or locked here.
/// Payload: `{ "provider": "bitwarden" }`.
///
/// A Tauri event and not a DOM one, because each window is its own webview.
/// An unlock from the master password dialog in a session window has to
/// reach Preferences and the host editor in the main window too, or they
/// would keep saying "locked", with an Unlock button, until opened again.
pub const SECRET_PROVIDERS_CHANGED: &str = "secret-providers-changed";

fn announce_change(app: &AppHandle, provider: &str) {
    let _ = app.emit(
        SECRET_PROVIDERS_CHANGED,
        serde_json::json!({ "provider": provider }),
    );
}

/// One provider, for the list in Preferences and the picker in the editor.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderInfo {
    pub id: String,
    pub name: String,
    pub state: ProviderState,
    pub account: Option<String>,
    pub detail: Option<String>,
}

#[tauri::command]
pub async fn secret_providers(
    providers: State<'_, Providers>,
) -> Result<Vec<ProviderInfo>, String> {
    let registry = providers.0.clone();
    tokio::task::spawn_blocking(move || {
        registry
            .all()
            .iter()
            .map(|provider| {
                let status = provider.status();
                ProviderInfo {
                    id: provider.id().to_string(),
                    name: provider.name().to_string(),
                    state: status.state,
                    account: status.account,
                    detail: status.detail,
                }
            })
            .collect()
    })
    .await
    .map_err(|e| e.to_string())
}

/// Unlock a provider for this run of the app. The master password flows
/// JS → Rust only; nothing secret is returned.
#[tauri::command]
pub async fn unlock_secret_provider(
    app: AppHandle,
    providers: State<'_, Providers>,
    provider: String,
    master_password: String,
) -> Result<(), String> {
    let registry = providers.0.clone();
    let id = provider.clone();
    super::blocking(move || registry.get(&id)?.unlock(&master_password)).await?;
    announce_change(&app, &provider);
    Ok(())
}

#[tauri::command]
pub async fn lock_secret_provider(
    app: AppHandle,
    providers: State<'_, Providers>,
    provider: String,
) -> Result<(), String> {
    let registry = providers.0.clone();
    let id = provider.clone();
    super::blocking(move || {
        registry.get(&id)?.lock();
        Ok::<(), vnc_store::Error>(())
    })
    .await?;
    announce_change(&app, &provider);
    Ok(())
}

/// Logins matching `query`: id, name and user name, never a password.
#[tauri::command]
pub async fn search_secret_provider(
    providers: State<'_, Providers>,
    provider: String,
    query: String,
) -> Result<Vec<VaultItem>, String> {
    let registry = providers.0.clone();
    super::blocking(move || registry.get(&provider)?.search(&query)).await
}

/// The start of every error [`linked_credentials`] returns.
///
/// A stable symbol, because the webview decides what to do with a failed
/// connect by reading its reason, and these reasons are full of the word
/// "password": without something to key on, a locked vault read as "the
/// server rejected the password", and Reconnect then asked to be prompted,
/// which skips the vault. `diagnose.ts` matches this symbol.
pub const LINK_ERROR: &str = "password-manager-link";

fn link_error(message: impl std::fmt::Display) -> String {
    format!("{LINK_ERROR}: {message}")
}

/// Whether a connect for `profile` signs in with its vault item, by the one
/// rule every connect path shares, `vnc_store::vault_link_in_effect`.
///
/// Asked before the link is parsed, so a broken link on a host whose SSH key
/// credential wins anyway does not stop the key from signing in. A host
/// with no link at all never touches the store here.
///
/// An error is a link error, and fails the connect like any other: the
/// person chose a vault item for this host, and when it cannot be told
/// whether that choice applies, quietly signing in with the saved credential
/// underneath would hide it.
pub(crate) async fn link_in_effect(app: &AppHandle, profile: &HostProfile) -> Result<bool, String> {
    if !CredentialSource::is_linked(profile.credential_source.as_deref()) {
        return Ok(false);
    }
    let Some(state) = app.try_state::<crate::state::AppState>() else {
        return Err(link_error("the library is not available"));
    };
    let store = state.store.clone();
    let host = profile.clone();
    super::blocking(move || vnc_store::vault_link_in_effect(&store, &host))
        .await
        .map_err(link_error)
}

/// The sign in a host's linked vault item holds, as the fields `kind` reads,
/// or `None` for a host that is not linked to a password manager, or whose
/// link loses to its saved SSH key (see [`link_in_effect`]).
///
/// An error fails the connect, on purpose. The person chose this item for
/// this computer; falling back to whatever the keychain holds, or to a
/// prompt, would sign in as somebody else or hide that the link is broken. A
/// locked provider is additionally announced to the window that asked, which
/// asks for its master password, so the next attempt goes through.
pub(crate) async fn linked_credentials(
    app: &AppHandle,
    window_label: &str,
    profile: &HostProfile,
    kind: ProtocolKind,
) -> Result<Option<StoredCredentials>, String> {
    // A link the host's way of signing in has no use for is not followed,
    // whatever saved it, and that is decided before the link is read.
    if !link_in_effect(app, profile).await? {
        if CredentialSource::is_linked(profile.credential_source.as_deref()) {
            tracing::warn!(
                profile = %profile.id,
                protocol = %profile.protocol,
                "ignoring a password manager link this host does not sign in with"
            );
        }
        return Ok(None);
    }
    let source = CredentialSource::parse(profile.credential_source.as_deref()).map_err(|e| {
        link_error(format!(
            "this computer's password manager link could not be read: {e}"
        ))
    })?;
    let Some(source) = source else {
        return Ok(None);
    };
    let Some(providers) = app.try_state::<Providers>() else {
        return Err(link_error(
            "password managers are not available in this build",
        ));
    };
    let registry = providers.0.clone();
    let provider_id = source.provider.clone();
    let fetched = tokio::task::spawn_blocking(move || registry.resolve(&source))
        .await
        .map_err(link_error)?;
    match fetched {
        Ok(login) => Ok(Some(login.into_stored(kind))),
        Err(e) => {
            if let vnc_store::Error::ProviderLocked { provider } = &e {
                // To the window that asked, and only to it: with sessions in
                // windows of their own, a dialog in the library window is a
                // dialog behind the one the person is looking at.
                let _ = app.emit_to(
                    window_label,
                    SECRET_PROVIDER_LOCKED,
                    serde_json::json!({ "provider": provider_id, "name": provider }),
                );
            }
            Err(link_error(e))
        }
    }
}

/// What DeskVNC holds for a host, without the sign in `kind` uses.
///
/// `stored` is what `vnc_store::resolve_host_credentials` returns: the host's
/// own entry with any saved credential written over it. A linked host signs
/// in with its vault item instead. Either of those is some other account,
/// and laying the item over it field by field let whatever the item left
/// blank show through: a vault login `alice` with no domain went out as
/// `OLDCORP\alice`, with the domain of the account saved before. So the
/// fields the vault item stands in for are dropped first. What stays is what
/// a vault item has no slot for: an SSH key's passphrase and an RD Gateway's
/// password.
pub(crate) fn without_sign_in(
    mut stored: StoredCredentials,
    kind: ProtocolKind,
) -> StoredCredentials {
    match kind {
        ProtocolKind::Rdp => {
            stored.rdp_user = None;
            stored.rdp_domain = None;
            stored.rdp_password = None;
        }
        ProtocolKind::Ssh => {
            stored.ssh_user = None;
            stored.ssh_password = None;
        }
        _ => {
            stored.vencrypt_user = None;
            stored.vencrypt_pass = None;
            stored.vnc_password = None;
        }
    }
    stored
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the webview is handed about a provider: a state and, at most, an
    /// account name. The shape is asserted because `secretProviders.ts`
    /// reads exactly these keys.
    #[test]
    fn provider_info_is_camel_case_and_holds_no_secret() {
        let info = ProviderInfo {
            id: "bitwarden".into(),
            name: "Bitwarden".into(),
            state: ProviderState::SignedOut,
            account: Some("me@example.com".into()),
            detail: None,
        };
        assert_eq!(
            serde_json::to_string(&info).unwrap(),
            r#"{"id":"bitwarden","name":"Bitwarden","state":"signed-out","account":"me@example.com","detail":null}"#
        );
    }

    /// A linked RDP host must not borrow the domain (or anything else) of
    /// the account DeskVNC saved for it before, and must keep what a vault
    /// item cannot hold.
    #[test]
    fn a_linked_host_keeps_only_what_the_vault_has_no_slot_for() {
        let saved = StoredCredentials {
            rdp_user: Some("bob".into()),
            rdp_domain: Some("OLDCORP".into()),
            rdp_password: Some("old".into()),
            rdg_password: Some("gateway".into()),
            ssh_passphrase: Some("key".into()),
            ..Default::default()
        };
        let base = without_sign_in(saved, ProtocolKind::Rdp);
        assert_eq!(base.rdp_user, None);
        assert_eq!(base.rdp_domain, None);
        assert_eq!(base.rdp_password, None);
        assert_eq!(base.rdg_password.as_deref(), Some("gateway"));
        assert_eq!(base.ssh_passphrase.as_deref(), Some("key"));

        // Laid over that, a vault login with no domain has no domain.
        let linked = vnc_store::VaultLogin {
            username: Some("alice".into()),
            password: Some("new".into()),
        }
        .into_stored(ProtocolKind::Rdp);
        let merged = vnc_store::overlay_credentials(Some(base), &linked);
        assert_eq!(merged.rdp_user.as_deref(), Some("alice"));
        assert_eq!(merged.rdp_domain, None);
        assert_eq!(merged.rdp_password.as_deref(), Some("new"));
        assert_eq!(merged.rdg_password.as_deref(), Some("gateway"));
    }

    #[test]
    fn each_protocol_drops_its_own_sign_in_and_nothing_else() {
        let saved = || StoredCredentials {
            vnc_password: Some("v".into()),
            vencrypt_user: Some("vu".into()),
            vencrypt_pass: Some("vp".into()),
            ssh_user: Some("su".into()),
            ssh_password: Some("sp".into()),
            ssh_passphrase: Some("key".into()),
            rdp_user: Some("ru".into()),
            ..Default::default()
        };
        let ssh = without_sign_in(saved(), ProtocolKind::Ssh);
        assert_eq!((ssh.ssh_user, ssh.ssh_password), (None, None));
        assert_eq!(ssh.ssh_passphrase.as_deref(), Some("key"));
        assert_eq!(ssh.vnc_password.as_deref(), Some("v"));

        let vnc = without_sign_in(saved(), ProtocolKind::Vnc);
        assert_eq!(
            (vnc.vnc_password, vnc.vencrypt_user, vnc.vencrypt_pass),
            (None, None, None)
        );
        assert_eq!(vnc.ssh_user.as_deref(), Some("su"));
        assert_eq!(vnc.rdp_user.as_deref(), Some("ru"));
    }

    /// `diagnose.ts` keys on this text. Changing it here without changing it
    /// there turns a locked vault back into "incorrect password".
    #[test]
    fn a_link_error_starts_with_the_symbol_the_webview_matches() {
        assert_eq!(LINK_ERROR, "password-manager-link");
        let locked = vnc_store::Error::ProviderLocked {
            provider: "Bitwarden".into(),
        };
        assert_eq!(
            link_error(locked),
            "password-manager-link: Bitwarden is locked; unlock it to use the passwords it holds"
        );
    }
}
