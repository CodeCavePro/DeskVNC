//! Saving a host's sign in, and moving a login between DeskVNC and a
//! password manager.
//!
//! SECURITY INVARIANT, the one `credentials.rs` and `providers.rs` hold:
//! **the webview never receives a password.** A password arrives here typed,
//! or is read in Rust from the keychain or a vault item, and goes only to the
//! keychain or the vault. Nothing this module returns or emits carries one.
//! Nor does any answer say whether two passwords are equal unless the person
//! could read both: a move into an item whose password the vault hides is
//! refused before that password is read, or "needs a choice" would tell a
//! guess from the right one.
//!
//! One order for every save ([`save_host_sign_in`]): validate; a new shared
//! secret first, so a row never claims a secret that is not there; the vault;
//! the database in one transaction; the host's own keychain entry last. Each
//! stage starts only when the one before it succeeded, and an error names
//! its stage ([`SignInError::stage`]), so the editor knows what was written.
//!
//! Every command here that writes holds `AppState::sign_in_writes`, and so
//! does the prompt's save after a connect (`session::write_credentials`).
//! Every call runs on a blocking thread: the keychain, SQLite and the
//! password manager's child process are all synchronous.

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};
use vnc_store::{
    CredentialField, CredentialKind, CredentialProfile, CredentialStore, CredentialWrite,
    DbCredential, DbSignIn, Destination, Destinations, Error, HostProfile, ItemDescription,
    ItemState, LoginUpdate, NewLogin, ProtocolKind, ProviderCode, ProviderRegistry, SecretProvider,
    SshSettings, Store, StoredCredentials, VaultRef, VaultTarget, MAX_TARGETS,
};

use super::credentials::holds_password;
use super::providers::Providers;
use crate::state::{join_domain, wipe, AppState};

/// The event every window hears after a write here or by the prompt's save.
/// Payload: `{ "hostIds": [..], "credentialIds": [..] }`.
pub const CREDENTIALS_CHANGED: &str = "credentials-changed";

/// The event a session's windows hear when a password typed at its prompt
/// was not saved where the prompt said. Payload: [`TypedLoginNotSaved`].
pub const TYPED_LOGIN_NOT_SAVED: &str = "typed-login-not-saved";

/// The longest user name accepted, in bytes. Far past any real one; it keeps
/// a pasted page out of the database and the vault.
const MAX_USER_NAME: usize = 512;

const SHARED_SECRET_LOCKED: &str =
    "Unlock DeskVNC's saved passwords first, so the shared login's password can be saved.";
/// The text `vnc_store` uses for the same refusal (`VAULT_MOVE_WHILE_LOCKED`),
/// so the Logins screen and the editor say the same thing.
const MOVE_WHILE_LOCKED: &str =
    "unlock DeskVNC's saved passwords first, so the password kept for this credential can be removed";
const COPY_WHILE_LOCKED: &str =
    "Unlock DeskVNC's saved passwords first, so the password can be copied into them.";
const OWN_LOGIN_LOCKED: &str =
    "Unlock DeskVNC's saved passwords first, so this host's saved login can be read.";
/// What the prompt's save says when the login it was told to update is not
/// the one the host signs in with any more.
pub(crate) const TARGET_CHANGED: &str =
    "The login changed since the prompt opened; nothing was saved.";

// ---- request and response shapes -------------------------------------------

/// A password on its way through one save. Wiped when dropped, and `Debug`
/// never prints it. Never `Serialize`: it only ever comes in.
pub struct Secret(String);

impl Secret {
    fn as_str(&self) -> &str {
        &self.0
    }

    /// The password itself, for the one write it is going to. The empty
    /// husk left behind is what the drop wipes.
    fn into_string(mut self) -> String {
        std::mem::take(&mut self.0)
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("***")
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(Secret)
    }
}

/// A secret box in the editor: leave it, set it, or empty it.
#[derive(Debug, Default, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case")]
pub enum SecretChange {
    #[default]
    Keep,
    Set {
        value: Secret,
    },
    Clear,
}

impl SecretChange {
    fn is_keep(&self) -> bool {
        matches!(self, Self::Keep)
    }

    fn is_clear(&self) -> bool {
        matches!(self, Self::Clear)
    }

    /// Take the change out, leaving `Keep`. A box set to nothing empties
    /// it: there is no such thing as a saved empty password.
    fn take(&mut self) -> SecretChange {
        match std::mem::take(self) {
            Self::Set { value } if value.as_str().is_empty() => Self::Clear,
            other => other,
        }
    }
}

/// Which VNC fields a password-only or an account login lives in. From the
/// editor's `vncTakesUsername`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VncSlot {
    PasswordOnly,
    Account,
}

/// A login as the editor holds it.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginInput {
    /// None: keep. `Some("")`: clear. Otherwise the whole box as typed,
    /// `CORP\alice` included.
    #[serde(default)]
    pub user_name: Option<String>,
    #[serde(default)]
    pub password: SecretChange,
    /// Shared key logins only; a host's own key path is in `sshSettings`.
    #[serde(default)]
    pub key_path: Option<String>,
    #[serde(default)]
    pub passphrase: SecretChange,
    #[serde(default)]
    pub vnc_slot: Option<VncSlot>,
}

fn yes() -> bool {
    true
}

/// What a host signs in with after the save.
#[derive(Debug, Deserialize)]
#[serde(
    tag = "source",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum SignInPlan {
    /// Leave the host's sign in as the database has it.
    Keep,
    /// The host's own login.
    Host { login: LoginInput },
    /// A shared login, perhaps edited in the same save.
    Credential {
        credential_id: String,
        edit: Option<CredentialEdit>,
    },
    /// A new shared login. With `copy_from_host`, its user name and password
    /// are the host's own saved ones, read here, and the host's own copy is
    /// removed last: "share this login with other hosts".
    NewCredential {
        name: String,
        kind: String,
        #[serde(default)]
        login: LoginInput,
        #[serde(default)]
        copy_from_host: bool,
    },
    /// A password manager item picked in the editor, perhaps changed in the
    /// same save. `username` and `targets` are what the picker showed; they
    /// only fill the display caches, are checked again here, and never sign
    /// in.
    VaultItem {
        provider: String,
        item_id: String,
        item_name: Option<String>,
        username: Option<String>,
        #[serde(default)]
        targets: Vec<VaultTarget>,
        update: Option<VaultUpdateInput>,
    },
    /// A new password manager item. `add_host_address`: the URI is built
    /// here from the host, never taken from the webview. `copy_from_host`:
    /// "move this host's login", as for `NewCredential`.
    NewVaultItem {
        provider: String,
        item_name: String,
        #[serde(default)]
        destination: Destination,
        #[serde(default)]
        login: LoginInput,
        #[serde(default = "yes")]
        add_host_address: bool,
        #[serde(default)]
        copy_from_host: bool,
        marker: Option<String>,
        created_item_id: Option<String>,
    },
    /// Move a shared DeskVNC login into a password manager, then save the
    /// host pointing at it: [`move_login_to_vault`] and the host save in
    /// one Save.
    MoveCredential {
        credential_id: String,
        provider: String,
        target: MoveTarget,
        password_choice: Option<Choice>,
        user_name_choice: Option<Choice>,
        marker: Option<String>,
    },
}

/// Where a move puts the login.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum MoveTarget {
    Create {
        item_name: String,
        #[serde(default)]
        destination: Destination,
    },
    ItemId(String),
}

/// What to do with a field where the item and DeskVNC's login differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Choice {
    KeepItem,
    ReplaceWithDeskvnc,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialEdit {
    pub name: Option<String>,
    pub login: Option<LoginInput>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultUpdateInput {
    pub user_name: Option<String>,
    #[serde(default)]
    pub password: SecretChange,
    #[serde(default)]
    pub add_host_address: bool,
    pub expected_revision: Option<String>,
}

/// A move into an existing item found a difference and wrote nothing. User
/// names are not secrets; the passwords were compared here and are not sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChoiceNeeded {
    pub password_differs: bool,
    pub user_name_differs: bool,
    pub item_user_name: Option<String>,
    pub login_user_name: Option<String>,
}

/// What a save answered when nothing failed.
#[derive(Debug, Serialize)]
#[serde(
    tag = "status",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum SaveOutcome {
    Saved {
        host: Box<HostProfile>,
        credential_id: Option<String>,
        created_item_id: Option<String>,
        /// Codes: `reconciled`, `keychain-parked`, `share-left-own-login`,
        /// `old-secret-kept`.
        warnings: Vec<String>,
    },
    NeedsChoice(ChoiceNeeded),
}

/// What [`move_login_to_vault`] answered when nothing failed.
#[derive(Debug, Serialize)]
#[serde(
    tag = "status",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum MoveOutcome {
    Moved {
        credential_id: String,
        item_id: String,
        warnings: Vec<String>,
    },
    NeedsChoice(ChoiceNeeded),
}

/// The stage a save failed at. Everything before it was written; nothing
/// after it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Stage {
    Validate,
    Vault,
    Database,
    Keychain,
}

/// Every error this module returns. `code` is a provider code for the vault
/// stage, otherwise `invalid`, `host-missing`, `credential-missing`,
/// `does-not-fit`, `unsupported`, `store-locked`, `too-large`, `db`,
/// `keychain` or `password-hidden`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignInError {
    pub stage: Stage,
    pub code: String,
    pub message: String,
    /// The item a create made, on a database error after it: resent as
    /// `createdItemId`, it skips the vault stage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_item_id: Option<String>,
    /// The marker a create used: resent, the provider looks for it before
    /// it creates, so a create that timed out is linked rather than made
    /// twice.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub marker: Option<String>,
    /// Set on the one keychain error that comes after the database step:
    /// the host and its login are saved and only the host's own password
    /// is not, so the editor closes. Every other keychain error came first
    /// and saved nothing.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub host_saved: bool,
}

impl SignInError {
    fn new(stage: Stage, code: &str, message: impl Into<String>) -> Self {
        Self {
            stage,
            code: code.to_string(),
            message: message.into(),
            created_item_id: None,
            marker: None,
            host_saved: false,
        }
    }

    fn invalid(message: impl Into<String>) -> Self {
        Self::new(Stage::Validate, "invalid", message)
    }

    fn store_locked(message: &str) -> Self {
        Self::new(Stage::Keychain, "store-locked", message)
    }

    fn unsupported(provider: &str, what: &str) -> Self {
        Self::new(
            Stage::Validate,
            "unsupported",
            format!("{provider} cannot {what} from DeskVNC."),
        )
    }

    fn vault(e: Error) -> Self {
        Self::new(Stage::Vault, &provider_code_name(&e), e.to_string())
    }

    fn vault_code(code: ProviderCode, message: impl Into<String>) -> Self {
        Self::new(Stage::Vault, &code_name(code), message)
    }

    fn database(e: Error) -> Self {
        match e {
            Error::InvalidData(message) => {
                let code = if message.contains("no longer there") {
                    "credential-missing"
                } else {
                    "invalid"
                };
                Self::new(Stage::Database, code, message)
            }
            e => Self::new(Stage::Database, "db", e.to_string()),
        }
    }

    fn keychain(e: Error) -> Self {
        Self::new(Stage::Keychain, keychain_code(&e), e.to_string())
    }

    fn with_created(mut self, created_item_id: Option<String>, marker: Option<String>) -> Self {
        self.created_item_id = created_item_id;
        self.marker = marker;
        self
    }
}

impl std::fmt::Display for SignInError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

fn keychain_code(e: &Error) -> &'static str {
    match e {
        Error::Locked => "store-locked",
        Error::CredentialTooLarge { .. } => "too-large",
        _ => "keychain",
    }
}

/// A provider code as the webview reads it (`no-edit-permission`).
fn code_name(code: ProviderCode) -> String {
    serde_json::to_value(code)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| "error".into())
}

/// The provider code of a provider's error, `error` for anything else.
pub(crate) fn provider_code_name(e: &Error) -> String {
    code_name(e.provider_code().unwrap_or(ProviderCode::Error))
}

/// The ids a write changed, for [`CREDENTIALS_CHANGED`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Changed {
    pub host_ids: Vec<String>,
    pub credential_ids: Vec<String>,
}

impl Changed {
    pub(crate) fn host(&mut self, id: &str) {
        if !self.host_ids.iter().any(|h| h == id) {
            self.host_ids.push(id.to_string());
        }
    }

    pub(crate) fn credential(&mut self, id: &str) {
        if !self.credential_ids.iter().any(|c| c == id) {
            self.credential_ids.push(id.to_string());
        }
    }

    fn is_empty(&self) -> bool {
        self.host_ids.is_empty() && self.credential_ids.is_empty()
    }
}

/// Tell every window what changed, so an open editor, the Library and the
/// Logins screen read it again rather than show what was there before.
pub(crate) fn announce(app: &AppHandle, changed: &Changed) {
    if !changed.is_empty() {
        let _ = app.emit(CREDENTIALS_CHANGED, changed);
    }
}

/// The payload of [`TYPED_LOGIN_NOT_SAVED`].
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TypedLoginNotSaved {
    pub session_id: String,
    pub host_id: String,
    pub code: String,
    pub message: String,
}

/// What every body here reads and writes through.
pub(crate) struct Deps<'a> {
    pub store: &'a Store,
    pub credentials: &'a CredentialStore,
    pub providers: &'a ProviderRegistry,
}

// ---- small helpers ----------------------------------------------------------

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// A box with something in it, as typed. Only emptiness is judged on the
/// trimmed text: a user name is kept whole.
fn filled(s: impl Into<String>) -> Option<String> {
    let s = s.into();
    (!s.trim().is_empty()).then_some(s)
}

/// Every field of a blob, for [`wipe_blob`].
const ALL_FIELDS: [CredentialField; 11] = [
    CredentialField::VncPassword,
    CredentialField::VencryptUser,
    CredentialField::VencryptPass,
    CredentialField::SshPassphrase,
    CredentialField::RdpUser,
    CredentialField::RdpDomain,
    CredentialField::RdpPassword,
    CredentialField::SshUser,
    CredentialField::SshPassword,
    CredentialField::RdgPassword,
    CredentialField::Secret,
];

/// Wipe every value of a blob that carried passwords on their way to or
/// from the store. `CredentialWrite` has no `Drop` of its own, by design
/// (`vnc_store` says why), so every write here ends with this.
pub(crate) fn wipe_blob(blob: &mut StoredCredentials) {
    for field in ALL_FIELDS {
        field.clear(blob);
    }
}

fn slot(blob: &mut StoredCredentials, field: CredentialField) -> &mut Option<String> {
    match field {
        CredentialField::VncPassword => &mut blob.vnc_password,
        CredentialField::VencryptUser => &mut blob.vencrypt_user,
        CredentialField::VencryptPass => &mut blob.vencrypt_pass,
        CredentialField::SshPassphrase => &mut blob.ssh_passphrase,
        CredentialField::RdpUser => &mut blob.rdp_user,
        CredentialField::RdpDomain => &mut blob.rdp_domain,
        CredentialField::RdpPassword => &mut blob.rdp_password,
        CredentialField::SshUser => &mut blob.ssh_user,
        CredentialField::SshPassword => &mut blob.ssh_password,
        CredentialField::RdgPassword => &mut blob.rdg_password,
        CredentialField::Secret => &mut blob.secret,
    }
}

fn clear(write: &mut CredentialWrite, field: CredentialField) {
    if !write.clear.contains(&field) {
        write.clear.push(field);
    }
}

fn put_secret(change: &mut SecretChange, field: CredentialField, write: &mut CredentialWrite) {
    match change.take() {
        SecretChange::Keep => {}
        SecretChange::Set { value } => *slot(&mut write.set, field) = Some(value.into_string()),
        SecretChange::Clear => clear(write, field),
    }
}

fn put_user(user: &str, field: CredentialField, write: &mut CredentialWrite) {
    match filled(user) {
        Some(user) => *slot(&mut write.set, field) = Some(user),
        None => clear(write, field),
    }
}

/// The host account's fields for a `Host` plan.
fn host_login_write(protocol: ProtocolKind, login: &mut LoginInput, write: &mut CredentialWrite) {
    let user = login.user_name.take();
    match protocol {
        ProtocolKind::Rdp => {
            // The domain is cleared only in the write that sets the user
            // name to the whole box: a save that keeps the user name keeps
            // the legacy domain that goes with it.
            if let Some(user) = user {
                put_user(&user, CredentialField::RdpUser, write);
                clear(write, CredentialField::RdpDomain);
            }
            put_secret(&mut login.password, CredentialField::RdpPassword, write);
        }
        ProtocolKind::Ssh => {
            if let Some(user) = user {
                put_user(&user, CredentialField::SshUser, write);
            }
            put_secret(&mut login.password, CredentialField::SshPassword, write);
            put_secret(&mut login.passphrase, CredentialField::SshPassphrase, write);
        }
        ProtocolKind::Vnc => {
            let slot = login
                .vnc_slot
                .unwrap_or(if user.as_deref().and_then(filled).is_some() {
                    VncSlot::Account
                } else {
                    VncSlot::PasswordOnly
                });
            let password = login.password.take();
            // A password set in one slot empties the other: under Security
            // Auto the connect prefers the account pair, so a pair left
            // behind would keep signing in with the old password.
            match (slot, password) {
                (_, SecretChange::Keep) => {}
                (VncSlot::PasswordOnly, SecretChange::Set { value }) => {
                    write.set.vnc_password = Some(value.into_string());
                    clear(write, CredentialField::VencryptUser);
                    clear(write, CredentialField::VencryptPass);
                }
                (VncSlot::Account, SecretChange::Set { value }) => {
                    write.set.vencrypt_pass = Some(value.into_string());
                    clear(write, CredentialField::VncPassword);
                }
                (_, SecretChange::Clear) => {
                    clear(write, CredentialField::VncPassword);
                    clear(write, CredentialField::VencryptPass);
                }
            }
            if let (VncSlot::Account, Some(user)) = (slot, user) {
                put_user(&user, CredentialField::VencryptUser, write);
            }
        }
        _ => put_secret(&mut login.password, CredentialField::VncPassword, write),
    }
}

/// A host's own saved login, as a shared one would hold it.
struct OwnLogin {
    user: Option<String>,
    secret: Option<Secret>,
    kind: CredentialKind,
    key_path: Option<String>,
}

/// The key file an SSH host signs in with, when its settings say key file.
fn ssh_key_path(host: &HostProfile) -> Option<String> {
    let settings = SshSettings::parse(host.ssh_settings.as_deref())
        .ok()
        .flatten()?;
    (settings.options.auth == remote_core::options::SshAuthKind::KeyFile)
        .then_some(settings.options.key_path)
        .flatten()
        .and_then(filled)
}

fn own_login(host: &HostProfile, protocol: ProtocolKind, blob: &StoredCredentials) -> OwnLogin {
    let secret = |s: &Option<String>| s.clone().and_then(filled).map(Secret);
    let mut own = OwnLogin {
        user: None,
        secret: None,
        kind: CredentialKind::Password,
        key_path: None,
    };
    match protocol {
        ProtocolKind::Rdp => {
            // An older build saved the domain apart; it travels in the user
            // name now, so the shared login keeps what the host signed in as.
            own.user = join_domain(blob.rdp_user.as_deref(), blob.rdp_domain.as_deref());
            own.secret = secret(&blob.rdp_password);
        }
        ProtocolKind::Ssh => {
            own.user = blob.ssh_user.clone().and_then(filled);
            match ssh_key_path(host) {
                Some(path) => {
                    own.kind = CredentialKind::SshKey;
                    own.key_path = Some(path);
                    own.secret = secret(&blob.ssh_passphrase);
                }
                None => own.secret = secret(&blob.ssh_password),
            }
        }
        ProtocolKind::Vnc => {
            if blob.vencrypt_pass.is_some() {
                own.user = blob.vencrypt_user.clone().and_then(filled);
                own.secret = secret(&blob.vencrypt_pass);
            } else {
                own.secret = secret(&blob.vnc_password);
            }
        }
        _ => {}
    }
    own
}

/// A host's own blob, read to be moved or shared. A locked store is a
/// refusal here, not a parked write: there is nothing to move yet.
fn read_own(deps: &Deps, host_id: &str, locked: &str) -> Result<StoredCredentials, SignInError> {
    if deps.credentials.is_locked() {
        return Err(SignInError::store_locked(locked));
    }
    match deps.credentials.load(host_id) {
        Ok(blob) => Ok(blob.unwrap_or_default()),
        Err(Error::Locked) => Err(SignInError::store_locked(locked)),
        Err(e) => Err(SignInError::keychain(e)),
    }
}

/// A shared login's secret, or None when it has none.
fn read_shared_secret(
    deps: &Deps,
    credential_id: &str,
    locked: &str,
) -> Result<Option<Secret>, SignInError> {
    if deps.credentials.is_locked() {
        return Err(SignInError::store_locked(locked));
    }
    match deps
        .credentials
        .load(&CredentialProfile::secret_account(credential_id))
    {
        Ok(Some(mut blob)) => {
            let secret = blob.secret.take().and_then(filled).map(Secret);
            wipe_blob(&mut blob);
            Ok(secret)
        }
        Ok(None) => Ok(None),
        Err(Error::Locked) => Err(SignInError::store_locked(locked)),
        Err(e) => Err(SignInError::keychain(e)),
    }
}

/// Write a shared login's secret, refusing rather than parking on a locked
/// store: the row that claims it is written next, and must not claim a
/// secret that is not on disk.
fn write_shared_secret(
    deps: &Deps,
    credential_id: &str,
    secret: Secret,
    locked: &str,
) -> Result<(), SignInError> {
    if deps.credentials.is_locked() {
        return Err(SignInError::store_locked(locked));
    }
    let mut write = CredentialWrite {
        set: StoredCredentials {
            secret: Some(secret.into_string()),
            ..Default::default()
        },
        clear: Vec::new(),
    };
    let result = deps
        .credentials
        .write_fields(&CredentialProfile::secret_account(credential_id), &write);
    wipe_blob(&mut write.set);
    result.map_err(|e| match e {
        Error::Locked => SignInError::store_locked(locked),
        e => SignInError::keychain(e),
    })
}

/// Set the library row's key icon from what the host's own entry now holds.
/// A failure is logged: the secret itself is where it belongs.
fn refresh_has_password(deps: &Deps, host_id: &str) {
    let has = match deps.credentials.load(host_id) {
        Ok(Some(mut blob)) => {
            let has = holds_password(&blob);
            wipe_blob(&mut blob);
            has
        }
        Ok(None) => false,
        Err(_) => return,
    };
    if let Err(e) = deps.store.set_has_password(host_id, has) {
        tracing::warn!(host = %host_id, "could not update has_password: {e}");
    }
}

fn provider_of(
    deps: &Deps,
    provider: &str,
) -> Result<std::sync::Arc<dyn SecretProvider>, SignInError> {
    deps.providers.get(provider).map_err(SignInError::vault)
}

/// A login kept in a password manager is a password: it signs in to VNC,
/// RDP and SSH hosts, never to a Boundary one.
fn require_password_protocol(protocol: ProtocolKind) -> Result<(), SignInError> {
    match protocol {
        ProtocolKind::Vnc | ProtocolKind::Rdp | ProtocolKind::Ssh => Ok(()),
        _ => Err(SignInError::new(
            Stage::Validate,
            "does-not-fit",
            "This kind of host has no login to keep in a password manager.",
        )),
    }
}

fn does_not_fit(row: &CredentialProfile) -> SignInError {
    let message = match row.credential_kind() {
        Some(CredentialKind::SshKey) => "This login signs in with a key, not a password.",
        _ => "This login cannot sign in to this kind of host.",
    };
    SignInError::new(Stage::Validate, "does-not-fit", message)
}

fn load_row(deps: &Deps, credential_id: &str) -> Result<CredentialProfile, SignInError> {
    deps.store
        .get_credential(credential_id)
        .map_err(SignInError::database)?
        .ok_or_else(|| {
            SignInError::new(
                Stage::Validate,
                "credential-missing",
                "The shared login is no longer there; choose another.",
            )
        })
}

fn check_user_name(user: Option<&str>) -> Result<(), SignInError> {
    match user {
        Some(u) if u.len() > MAX_USER_NAME => {
            Err(SignInError::invalid("That user name is too long."))
        }
        _ => Ok(()),
    }
}

fn check_user_names(plan: &SignInPlan) -> Result<(), SignInError> {
    match plan {
        SignInPlan::Host { login }
        | SignInPlan::NewCredential { login, .. }
        | SignInPlan::NewVaultItem { login, .. } => check_user_name(login.user_name.as_deref()),
        SignInPlan::Credential { edit, .. } => check_user_name(
            edit.as_ref()
                .and_then(|e| e.login.as_ref())
                .and_then(|l| l.user_name.as_deref()),
        ),
        SignInPlan::VaultItem {
            username, update, ..
        } => {
            check_user_name(username.as_deref())?;
            check_user_name(update.as_ref().and_then(|u| u.user_name.as_deref()))
        }
        SignInPlan::Keep | SignInPlan::MoveCredential { .. } => Ok(()),
    }
}

/// Targets the webview sent back, checked again and capped, for a display
/// cache only. `checked` drops a user name or password in front of an
/// address and refuses anything that does not read back as itself.
fn checked_uris(targets: &[VaultTarget]) -> Vec<String> {
    let mut uris: Vec<String> = Vec::new();
    for uri in targets
        .iter()
        .filter_map(VaultTarget::checked)
        .map(|t| t.to_uri())
    {
        if !uris.contains(&uri) && uris.len() < MAX_TARGETS {
            uris.push(uri);
        }
    }
    uris
}

/// The addresses of every host that uses a credential, built here from the
/// host rows, at most [`MAX_TARGETS`] (the first hosts by name).
fn host_targets(deps: &Deps, credential_id: &str) -> Result<Vec<VaultTarget>, SignInError> {
    let mut targets: Vec<VaultTarget> = Vec::new();
    let hosts = deps
        .store
        .hosts_using_credential(credential_id)
        .map_err(SignInError::database)?;
    for (host_id, _) in hosts {
        let Some(host) = deps
            .store
            .get_host(&host_id)
            .map_err(SignInError::database)?
        else {
            continue;
        };
        let Some(target) = host
            .protocol_kind()
            .and_then(|p| VaultTarget::for_host(p, &host.address, host.port))
        else {
            continue;
        };
        if !targets.contains(&target) {
            targets.push(target);
        }
        if targets.len() == MAX_TARGETS {
            break;
        }
    }
    Ok(targets)
}

/// Refuse an item a write or a read of its password must not touch.
/// `hidden` is the refusal for an item whose password the vault hides from
/// this person; it comes first, before anything else is read.
fn refuse_unusable(
    desc: &ItemDescription,
    provider: &str,
    needs_edit: bool,
    hidden: &str,
) -> Result<(), SignInError> {
    if desc.hide_passwords || desc.state == ItemState::PasswordHidden {
        return Err(SignInError::vault_code(
            ProviderCode::PasswordHidden,
            hidden,
        ));
    }
    let (code, message) = match desc.state {
        ItemState::Missing => (
            ProviderCode::ItemMissing,
            format!("The item is no longer in your {provider} vault."),
        ),
        ItemState::InTrash => (ProviderCode::InTrash, "The item is in the trash.".into()),
        ItemState::Archived => (ProviderCode::Archived, "The item is archived.".into()),
        ItemState::NotALogin => (ProviderCode::NotALogin, "The item is not a login.".into()),
        _ if needs_edit && (desc.read_only || desc.state == ItemState::ReadOnly) => (
            ProviderCode::NoEditPermission,
            format!("{provider} lets you view this item but not change it."),
        ),
        _ => return Ok(()),
    };
    Err(SignInError::vault_code(code, message))
}

fn hidden_message(provider: &str, what: &str) -> String {
    format!("{provider} hides this item's password from you, so DeskVNC cannot {what}.")
}

// ---- save_host_sign_in -------------------------------------------------------

/// One Save of a host's sign in. The fields mirror the command's arguments.
pub(crate) struct SaveRequest {
    pub host: HostProfile,
    pub sign_in: SignInPlan,
    pub gateway_password: SecretChange,
    pub tunnel_passphrase: SecretChange,
    pub delete_own_login: bool,
}

/// What the keychain stage still has to do for the plan, beyond the host's
/// own fields.
enum Then {
    Nothing,
    HostLogin(LoginInput),
    /// The host's own login went into a shared login or an item: remove it.
    ClearOwnLogin,
    /// An edit emptied a shared login's password.
    ClearSharedSecret(String),
    /// A move: DeskVNC's copy of the password goes last.
    DeleteMovedSecret(String),
}

/// A move found nothing to ask about, and this is where the login is now.
pub(crate) struct Moved {
    row: CredentialProfile,
    vault: VaultRef,
    marker: Option<String>,
    reconciled: bool,
}

pub(crate) enum MoveStep {
    NeedsChoice(ChoiceNeeded),
    Ready(Box<Moved>),
}

/// Steps 1 to 4 of a move, shared by [`move_login_to_vault`] and the
/// `MoveCredential` plan: read DeskVNC's secret, then create the item, or
/// compare with an existing one and update it. Nothing local is written.
#[allow(clippy::too_many_arguments)] // the command's arguments, one for one
fn move_body(
    deps: &Deps,
    credential_id: &str,
    provider: &str,
    target: MoveTarget,
    password_choice: Option<Choice>,
    user_name_choice: Option<Choice>,
    marker: Option<String>,
    now: i64,
) -> Result<MoveStep, SignInError> {
    let row = load_row(deps, credential_id)?;
    if row.vault.is_some() {
        return Err(SignInError::invalid(
            "This login is already kept in a password manager.",
        ));
    }
    if row.credential_kind() != Some(CredentialKind::Password) {
        return Err(SignInError::invalid(
            "Only a password can be kept in a password manager; a key file stays in DeskVNC.",
        ));
    }
    let p = provider_of(deps, provider)?;
    let caps = p.caps();
    match &target {
        MoveTarget::Create { .. } if !caps.create => {
            return Err(SignInError::unsupported(p.name(), "create an item"))
        }
        MoveTarget::ItemId(_) if !(caps.describe && caps.update) => {
            return Err(SignInError::unsupported(p.name(), "change an item"))
        }
        _ => {}
    }
    let secret = read_shared_secret(deps, credential_id, MOVE_WHILE_LOCKED)?
        .ok_or_else(|| SignInError::invalid("This login has no saved password to move."))?;
    let uris = host_targets(deps, credential_id)?;
    let user = join_domain(row.username.as_deref(), row.domain.as_deref());
    match target {
        MoveTarget::Create {
            item_name,
            destination,
        } => {
            let name = filled(item_name).unwrap_or_else(|| row.name.clone());
            // Fresh for each move, not the row id: the row keeps its id when
            // it is copied back, so a later move with the row id as marker
            // would find and relink the first item, which may since have
            // been changed or shared, instead of making a new one. A retry
            // sends back the marker the failed move reported.
            let marker = marker.and_then(filled).unwrap_or_else(new_id);
            let new = NewLogin {
                name: name.clone(),
                username: user.clone(),
                password: secret.into_string().into(),
                uris: uris.clone(),
                destination,
                marker: marker.clone(),
            };
            let made = p
                .create_login(&new)
                .map_err(|e| SignInError::vault(e).with_created(None, Some(marker.clone())))?;
            Ok(MoveStep::Ready(Box::new(Moved {
                row,
                vault: VaultRef {
                    provider: provider.to_string(),
                    item_id: made.item_id,
                    item_name: Some(name),
                    username: user,
                    uris: uris.iter().map(VaultTarget::to_uri).collect(),
                    seen_at: Some(now),
                },
                marker: Some(marker),
                reconciled: made.reconciled,
            })))
        }
        MoveTarget::ItemId(item_id) => {
            let desc = p.describe(&item_id).map_err(SignInError::vault)?;
            // Before `login`, and before any comparison: an answer about a
            // hidden password would tell a guess from the right one.
            refuse_unusable(
                &desc,
                p.name(),
                true,
                &hidden_message(p.name(), "move a login into it"),
            )?;
            // The moved row keeps its id, so a second row would name the
            // item, and the next open's dedupe would keep the older one and
            // delete this one, name and all, without a word.
            if let Some(other) = deps
                .store
                .find_vault_credential(provider, &item_id)
                .map_err(SignInError::database)?
                .filter(|other| other.id != credential_id)
            {
                return Err(SignInError::invalid(format!(
                    "That {} item is already the saved login \"{}\"; use that one for these hosts instead.",
                    p.name(),
                    other.name
                )));
            }
            let login = p.login(&item_id).map_err(SignInError::vault)?;
            let password_differs =
                !vnc_store::same_secret(login.password.as_deref().unwrap_or(""), secret.as_str());
            let item_user = login.username.clone();
            drop(login);
            let user_name_differs =
                item_user.as_deref().unwrap_or("") != user.as_deref().unwrap_or("");
            if (password_differs && password_choice.is_none())
                || (user_name_differs && user_name_choice.is_none())
            {
                return Ok(MoveStep::NeedsChoice(ChoiceNeeded {
                    password_differs,
                    user_name_differs,
                    item_user_name: item_user,
                    login_user_name: user,
                }));
            }
            let replace_user =
                user_name_differs && user_name_choice == Some(Choice::ReplaceWithDeskvnc);
            let replace_password =
                password_differs && password_choice == Some(Choice::ReplaceWithDeskvnc);
            let add: Vec<VaultTarget> = uris
                .into_iter()
                .filter(|t| !desc.targets.contains(t))
                .collect();
            if replace_user || replace_password || !add.is_empty() {
                let update = LoginUpdate {
                    username: replace_user.then(|| user.clone().unwrap_or_default()),
                    password: replace_password.then(|| secret.into_string().into()),
                    add_uris: add.clone(),
                    expected_revision: desc.revision.clone(),
                };
                p.update_login(&item_id, &update)
                    .map_err(SignInError::vault)?;
            }
            let mut cached = desc.uris.clone();
            for uri in add.iter().map(VaultTarget::to_uri) {
                if !cached.contains(&uri) {
                    cached.push(uri);
                }
            }
            cached.truncate(MAX_TARGETS);
            Ok(MoveStep::Ready(Box::new(Moved {
                row,
                vault: VaultRef {
                    provider: provider.to_string(),
                    item_id,
                    item_name: Some(desc.name.clone()),
                    username: if replace_user { user } else { item_user },
                    uris: cached,
                    seen_at: Some(now),
                },
                marker: None,
                reconciled: false,
            })))
        }
    }
}

/// The row as it is once its login lives in the item: no user name, domain,
/// key path or secret of its own, the same id, so every host follows.
fn into_vault_row(row: CredentialProfile, vault: VaultRef) -> CredentialProfile {
    CredentialProfile {
        vault: Some(vault),
        username: None,
        domain: None,
        key_path: None,
        has_secret: false,
        ..row
    }
}

/// The body of [`save_host_sign_in`].
pub(crate) fn save_sign_in_body(
    deps: &Deps,
    request: SaveRequest,
    changed: &mut Changed,
) -> Result<SaveOutcome, SignInError> {
    let SaveRequest {
        host,
        sign_in,
        mut gateway_password,
        mut tunnel_passphrase,
        delete_own_login,
    } = request;

    // 0. Validate.
    super::hosts::validate_host(&host).map_err(SignInError::invalid)?;
    let protocol = host.protocol_kind().ok_or_else(|| {
        SignInError::invalid(format!(
            "DeskVNC cannot sign in to a {} host.",
            host.protocol
        ))
    })?;
    if protocol == ProtocolKind::Ssh && !tunnel_passphrase.is_keep() {
        return Err(SignInError::invalid(
            "An SSH host's key passphrase is part of its sign in, not of a tunnel.",
        ));
    }
    if delete_own_login && matches!(sign_in, SignInPlan::Host { .. }) {
        return Err(SignInError::invalid(
            "A host's own login cannot be removed by the save that sets it.",
        ));
    }
    check_user_names(&sign_in)?;

    let now = now();
    let mut warnings: Vec<String> = Vec::new();
    // A new shared login's secret account, removed if the database refuses.
    let mut fresh_secret: Option<String> = None;
    // The item a create made, and its marker, for a database error after it.
    let mut created: Option<(String, String)> = None;

    // 1 and 2. The new shared secret first, then the vault.
    let (credential, mut then) = match sign_in {
        SignInPlan::Keep => (DbCredential::Keep, Then::Nothing),
        SignInPlan::Host { login } => (DbCredential::HostOwn, Then::HostLogin(login)),
        SignInPlan::Credential {
            credential_id,
            edit,
        } => {
            let row = load_row(deps, &credential_id)?;
            if !row.fits(protocol) {
                return Err(does_not_fit(&row));
            }
            match edit {
                None => (
                    DbCredential::Existing {
                        id: credential_id,
                        edit: None,
                    },
                    Then::Nothing,
                ),
                Some(edit) => {
                    let (row, then) = edit_shared(deps, row, edit)?;
                    (
                        DbCredential::Existing {
                            id: credential_id,
                            edit: Some(row),
                        },
                        then,
                    )
                }
            }
        }
        SignInPlan::NewCredential {
            name,
            kind,
            mut login,
            copy_from_host,
        } => {
            let kind = CredentialKind::parse(&kind)
                .ok_or_else(|| SignInError::invalid("That kind of login is not known."))?;
            let name = filled(name.trim())
                .ok_or_else(|| SignInError::invalid("A shared login needs a name."))?;
            let mut change = match kind {
                CredentialKind::SshKey => login.passphrase.take(),
                CredentialKind::Password => login.password.take(),
            };
            let (user, secret, key_path) = if copy_from_host {
                require_saved_host(deps, &host.id)?;
                let mut blob = read_own(deps, &host.id, SHARED_SECRET_LOCKED)?;
                let own = own_login(&host, protocol, &blob);
                wipe_blob(&mut blob);
                let user = match login.user_name.take() {
                    Some(u) => filled(u),
                    None => own.user,
                };
                let secret = match change.take() {
                    SecretChange::Set { value } => Some(value),
                    SecretChange::Clear => None,
                    SecretChange::Keep => own.secret,
                };
                (
                    user,
                    secret,
                    login.key_path.take().and_then(filled).or(own.key_path),
                )
            } else {
                let secret = match change.take() {
                    SecretChange::Set { value } => Some(value),
                    _ => None,
                };
                (
                    login.user_name.take().and_then(filled),
                    secret,
                    login.key_path.take().and_then(filled),
                )
            };
            let profile = CredentialProfile {
                id: new_id(),
                name,
                kind: kind.as_str().to_string(),
                username: user,
                key_path: (kind == CredentialKind::SshKey)
                    .then_some(key_path)
                    .flatten(),
                has_secret: secret.is_some(),
                ..CredentialProfile::default()
            };
            if !profile.fits(protocol) {
                return Err(does_not_fit(&profile));
            }
            if let Some(secret) = secret {
                write_shared_secret(deps, &profile.id, secret, SHARED_SECRET_LOCKED)?;
                fresh_secret = Some(profile.id.clone());
            }
            let then = if copy_from_host {
                Then::ClearOwnLogin
            } else {
                Then::Nothing
            };
            (DbCredential::New(profile), then)
        }
        SignInPlan::VaultItem {
            provider,
            item_id,
            item_name,
            username,
            targets,
            update,
        } => {
            require_password_protocol(protocol)?;
            let p = provider_of(deps, &provider)?;
            let mut cache_user = username.and_then(filled);
            let mut uris = checked_uris(&targets);
            if let Some(mut update) = update {
                let password = update.password.take();
                if password.is_clear() {
                    return Err(SignInError::invalid(
                        "A password manager item keeps a password; type one, or leave the box as it is.",
                    ));
                }
                let add = if update.add_host_address {
                    VaultTarget::for_host(protocol, &host.address, host.port)
                } else {
                    None
                };
                let user = update.user_name.take();
                if user.is_some() || !password.is_keep() || add.is_some() {
                    if !p.caps().update {
                        return Err(SignInError::unsupported(p.name(), "change an item"));
                    }
                    let change = LoginUpdate {
                        username: user.clone(),
                        password: match password {
                            SecretChange::Set { value } => Some(value.into_string().into()),
                            _ => None,
                        },
                        add_uris: add.iter().cloned().collect(),
                        expected_revision: update.expected_revision.take(),
                    };
                    p.update_login(&item_id, &change)
                        .map_err(SignInError::vault)?;
                    if let Some(user) = user {
                        cache_user = filled(user);
                    }
                    if let Some(uri) = add.as_ref().map(VaultTarget::to_uri) {
                        if !uris.contains(&uri) && uris.len() < MAX_TARGETS {
                            uris.push(uri);
                        }
                    }
                }
            }
            let vault = VaultRef {
                provider,
                item_id,
                item_name: item_name.and_then(filled),
                username: cache_user,
                uris,
                seen_at: Some(now),
            };
            (
                DbCredential::Vault {
                    vault,
                    new_id: new_id(),
                },
                Then::Nothing,
            )
        }
        SignInPlan::NewVaultItem {
            provider,
            item_name,
            destination,
            mut login,
            add_host_address,
            copy_from_host,
            marker,
            created_item_id,
        } => {
            require_password_protocol(protocol)?;
            let p = provider_of(deps, &provider)?;
            let item_name = filled(item_name.trim())
                .ok_or_else(|| SignInError::invalid("The new item needs a name."))?;
            let password = login.password.take();
            if password.is_clear() {
                return Err(SignInError::invalid(
                    "A password manager item keeps a password; type one, or leave the box as it is.",
                ));
            }
            if copy_from_host && (login.user_name.is_some() || !password.is_keep()) {
                return Err(SignInError::invalid(
                    "Moving this host's login takes its saved user name and password; leave both boxes as they are.",
                ));
            }
            // The marker is also the new row's id, so the item names the row
            // it backs.
            let marker = marker.and_then(filled).unwrap_or_else(new_id);
            let uris: Vec<VaultTarget> = if add_host_address {
                VaultTarget::for_host(protocol, &host.address, host.port)
                    .into_iter()
                    .collect()
            } else {
                Vec::new()
            };
            let (item_id, user) = match created_item_id.and_then(filled) {
                // A resend after the database refused: the item is there.
                Some(item_id) => (item_id, login.user_name.take().and_then(filled)),
                None => {
                    if !p.caps().create {
                        return Err(SignInError::unsupported(p.name(), "create an item"));
                    }
                    let (user, password) = if copy_from_host {
                        require_saved_host(deps, &host.id)?;
                        let mut blob = read_own(deps, &host.id, OWN_LOGIN_LOCKED)?;
                        let own = own_login(&host, protocol, &blob);
                        wipe_blob(&mut blob);
                        (
                            own.user,
                            own.secret.map(Secret::into_string).unwrap_or_default(),
                        )
                    } else {
                        let password = match password {
                            SecretChange::Set { value } => value.into_string(),
                            _ => String::new(),
                        };
                        (login.user_name.take().and_then(filled), password)
                    };
                    let new = NewLogin {
                        name: item_name.clone(),
                        username: user.clone(),
                        password: password.into(),
                        uris: uris.clone(),
                        destination,
                        marker: marker.clone(),
                    };
                    let made = p.create_login(&new).map_err(|e| {
                        SignInError::vault(e).with_created(None, Some(marker.clone()))
                    })?;
                    if made.reconciled {
                        warnings.push("reconciled".into());
                    }
                    (made.item_id, user)
                }
            };
            created = Some((item_id.clone(), marker.clone()));
            let vault = VaultRef {
                provider,
                item_id,
                item_name: Some(item_name),
                username: user,
                uris: uris.iter().map(VaultTarget::to_uri).collect(),
                seen_at: Some(now),
            };
            let then = if copy_from_host {
                Then::ClearOwnLogin
            } else {
                Then::Nothing
            };
            (
                DbCredential::Vault {
                    vault,
                    new_id: marker,
                },
                then,
            )
        }
        SignInPlan::MoveCredential {
            credential_id,
            provider,
            target,
            password_choice,
            user_name_choice,
            marker,
        } => {
            require_password_protocol(protocol)?;
            let step = move_body(
                deps,
                &credential_id,
                &provider,
                target,
                password_choice,
                user_name_choice,
                marker,
                now,
            )?;
            let moved = match step {
                // Nothing has been written anywhere.
                MoveStep::NeedsChoice(choice) => return Ok(SaveOutcome::NeedsChoice(choice)),
                MoveStep::Ready(moved) => moved,
            };
            if moved.reconciled {
                warnings.push("reconciled".into());
            }
            if let Some(marker) = moved.marker {
                created = Some((moved.vault.item_id.clone(), marker));
            }
            // The row moves and the host is saved in the one transaction.
            let edit = into_vault_row(moved.row, moved.vault);
            (
                DbCredential::Existing {
                    id: credential_id.clone(),
                    edit: Some(edit),
                },
                Then::DeleteMovedSecret(credential_id),
            )
        }
    };

    // 3. The database, one transaction.
    let wrote_credential = !matches!(credential, DbCredential::Keep | DbCredential::HostOwn);
    let outcome = deps
        .store
        .save_sign_in(&DbSignIn { host, credential })
        .map_err(|e| {
            if let Some(id) = &fresh_secret {
                // Best effort: an orphaned secret is harmless, only untidy.
                let _ = deps
                    .credentials
                    .delete(&CredentialProfile::secret_account(id));
            }
            let error = SignInError::database(e);
            match &created {
                Some((item_id, marker)) => {
                    error.with_created(Some(item_id.clone()), Some(marker.clone()))
                }
                None => error,
            }
        })?;
    let host_id = outcome.host.id.clone();
    changed.host(&host_id);
    if let (true, Some(id)) = (wrote_credential, &outcome.credential_id) {
        changed.credential(id);
    }

    // 4. The keychain: the host's own entry, then what the plan leaves.
    let mut write = CredentialWrite::default();
    if let Then::HostLogin(login) = &mut then {
        host_login_write(protocol, login, &mut write);
    }
    put_secret(
        &mut gateway_password,
        CredentialField::RdgPassword,
        &mut write,
    );
    // Not in a VNC or RDP host's sign in fields, so `deleteOwnLogin` keeps it.
    if protocol != ProtocolKind::Ssh {
        put_secret(
            &mut tunnel_passphrase,
            CredentialField::SshPassphrase,
            &mut write,
        );
    }
    if delete_own_login && outcome.credential_id.is_some() {
        for field in CredentialField::sign_in_fields(protocol) {
            clear(&mut write, *field);
        }
    }
    let mut touched_host = false;
    // Reported only after the steps below: the vault and the database are
    // already written, so a moved login's old secret must still go and a
    // shared host's own copy must still be cleared.
    let mut keychain_error: Option<SignInError> = None;
    if !write.set.is_blank() || !write.clear.is_empty() {
        touched_host = true;
        let result = deps.credentials.write_fields(&host_id, &write);
        wipe_blob(&mut write.set);
        match result {
            Ok(()) => {}
            // Parked: written when the store is unlocked.
            Err(Error::Locked) => warnings.push("keychain-parked".into()),
            Err(e) => {
                let error = SignInError {
                    host_saved: true,
                    ..SignInError::new(
                        Stage::Keychain,
                        keychain_code(&e),
                        format!("The host was saved, but its password was not: {e}"),
                    )
                };
                // So a resend links the item made, rather than making another.
                keychain_error = Some(match &created {
                    Some((item_id, marker)) => {
                        error.with_created(Some(item_id.clone()), Some(marker.clone()))
                    }
                    None => error,
                });
            }
        }
    }
    match then {
        Then::ClearOwnLogin => {
            let own = CredentialWrite {
                clear: CredentialField::sign_in_fields(protocol).to_vec(),
                ..Default::default()
            };
            touched_host = true;
            match deps.credentials.write_fields(&host_id, &own) {
                Ok(()) => {}
                Err(Error::Locked) => {
                    if !warnings.iter().any(|w| w == "keychain-parked") {
                        warnings.push("keychain-parked".into());
                    }
                }
                Err(e) => {
                    tracing::warn!(host = %host_id, "the shared login's host kept its own copy: {e}");
                    warnings.push("share-left-own-login".into());
                }
            }
        }
        Then::ClearSharedSecret(id) => {
            let secret = CredentialWrite {
                clear: vec![CredentialField::Secret],
                ..Default::default()
            };
            if let Err(e) = deps
                .credentials
                .write_fields(&CredentialProfile::secret_account(&id), &secret)
            {
                tracing::warn!(credential = %id, "could not remove a shared login's password: {e}");
                warnings.push("old-secret-kept".into());
            }
        }
        Then::DeleteMovedSecret(id) => {
            if let Err(e) = deps
                .credentials
                .delete(&CredentialProfile::secret_account(&id))
            {
                tracing::warn!(credential = %id, "the moved login's old password stays: {e}");
                warnings.push("old-secret-kept".into());
            }
        }
        Then::Nothing | Then::HostLogin(_) => {}
    }
    if touched_host {
        refresh_has_password(deps, &host_id);
    }
    if let Some(error) = keychain_error {
        return Err(error);
    }
    let host = deps
        .store
        .get_host(&host_id)
        .ok()
        .flatten()
        .unwrap_or(outcome.host);
    Ok(SaveOutcome::Saved {
        host: Box::new(host),
        credential_id: outcome.credential_id,
        created_item_id: created.map(|(item_id, _)| item_id),
        warnings,
    })
}

fn require_saved_host(deps: &Deps, host_id: &str) -> Result<(), SignInError> {
    match deps
        .store
        .get_host(host_id)
        .map_err(SignInError::database)?
    {
        Some(_) => Ok(()),
        None => Err(SignInError::new(
            Stage::Validate,
            "host-missing",
            "Save the host before moving its login.",
        )),
    }
}

/// A shared login edited in the same save. A new secret is written here,
/// before the row, like a new login's.
fn edit_shared(
    deps: &Deps,
    mut row: CredentialProfile,
    edit: CredentialEdit,
) -> Result<(CredentialProfile, Then), SignInError> {
    let CredentialEdit { name, login } = edit;
    if let Some(name) = name.and_then(|n| filled(n.trim())) {
        row.name = name;
        row.name_follows_item = false;
    }
    let mut then = Then::Nothing;
    // No login is a rename only: the user name and its legacy domain stay
    // as they are.
    if let Some(mut login) = login {
        if row.vault.is_some()
            && (login.user_name.is_some()
                || !login.password.is_keep()
                || !login.passphrase.is_keep())
        {
            return Err(SignInError::invalid(
                "A login kept in a password manager is changed in the password manager.",
            ));
        }
        // Only a new user name is stored whole with no domain of its
        // own. A kept one keeps its legacy domain apart: folded in, an
        // SSH or VNC host using the row would sign in as `CORP\alice`,
        // and an RDP host whose `.rdp` file names another domain would
        // stop preferring it.
        if let Some(user) = login.user_name.take() {
            row.username = filled(user);
            row.domain = None;
        }
        let key = row.credential_kind() == Some(CredentialKind::SshKey);
        if key {
            if let Some(path) = login.key_path.take() {
                row.key_path = filled(path);
            }
        }
        let mut change = if key {
            login.passphrase.take()
        } else {
            login.password.take()
        };
        match change.take() {
            SecretChange::Keep => {}
            SecretChange::Set { value } => {
                write_shared_secret(deps, &row.id, value, SHARED_SECRET_LOCKED)?;
                row.has_secret = true;
            }
            SecretChange::Clear => {
                row.has_secret = false;
                then = Then::ClearSharedSecret(row.id.clone());
            }
        }
    }
    Ok((row, then))
}

// ---- the other bodies ----------------------------------------------------------

/// The body of [`move_login_to_vault`]: steps 5 to 7 after [`move_body`].
#[allow(clippy::too_many_arguments)] // the command's arguments, one for one
pub(crate) fn move_login_body(
    deps: &Deps,
    credential_id: &str,
    provider: &str,
    target: MoveTarget,
    password_choice: Option<Choice>,
    user_name_choice: Option<Choice>,
    marker: Option<String>,
    changed: &mut Changed,
) -> Result<MoveOutcome, SignInError> {
    let moved = match move_body(
        deps,
        credential_id,
        provider,
        target,
        password_choice,
        user_name_choice,
        marker,
        now(),
    )? {
        MoveStep::NeedsChoice(choice) => return Ok(MoveOutcome::NeedsChoice(choice)),
        MoveStep::Ready(moved) => moved,
    };
    let item_id = moved.vault.item_id.clone();
    // Same id, so every host that uses it follows without being touched.
    deps.store
        .set_credential_vault(credential_id, Some(&moved.vault), None, false)
        .map_err(|e| {
            let error = SignInError::database(e);
            match &moved.marker {
                Some(marker) => error.with_created(Some(item_id.clone()), Some(marker.clone())),
                None => error,
            }
        })?;
    let mut warnings = Vec::new();
    if moved.reconciled {
        warnings.push("reconciled".to_string());
    }
    // Last, so a failure anywhere above leaves DeskVNC's copy in place.
    if let Err(e) = deps
        .credentials
        .delete(&CredentialProfile::secret_account(credential_id))
    {
        tracing::warn!(credential = %credential_id, "the moved login's old password stays: {e}");
        warnings.push("old-secret-kept".into());
    }
    changed.credential(credential_id);
    for (host_id, _) in deps
        .store
        .hosts_using_credential(credential_id)
        .unwrap_or_default()
    {
        changed.host(&host_id);
    }
    Ok(MoveOutcome::Moved {
        credential_id: credential_id.to_string(),
        item_id,
        warnings,
    })
}

/// What the Logins screen sends with a row (`save_saved_credential`): the
/// login as typed for a row kept in DeskVNC, or the change to write to the
/// item for a row kept in a vault. Both absent is the older request.
#[derive(Debug, Default)]
pub(crate) struct SavedChanges {
    pub secret: Option<Secret>,
    pub login: Option<LoginInput>,
    pub vault_update: Option<VaultUpdateInput>,
}

const MOVE_INSTEAD: &str =
    "DeskVNC keeps this login's password; use Move to Bitwarden to keep it in the password manager instead.";

/// The body of `save_saved_credential`, in the order of
/// [`save_sign_in_body`]: a new secret first, then the vault, then the row,
/// then a secret that is no longer used. Errors are sentences, as the Logins
/// screen has always read them.
pub(crate) fn save_saved_body(
    deps: &Deps,
    credential: CredentialProfile,
    changes: SavedChanges,
    changed: &mut Changed,
) -> Result<CredentialProfile, SignInError> {
    let SavedChanges {
        mut secret,
        login,
        vault_update,
    } = changes;
    let existing = deps
        .store
        .get_credential(&credential.id)
        .map_err(SignInError::database)?;
    // A re-point would drop the password DeskVNC keeps without its hosts
    // being told; the move says so first, and checks the item.
    if credential.vault.is_some()
        && existing
            .as_ref()
            .is_some_and(|e| e.vault.is_none() && e.has_secret)
    {
        return Err(SignInError::invalid(MOVE_INSTEAD));
    }
    let saved = match (login, vault_update) {
        (Some(_), Some(_)) => {
            return Err(SignInError::invalid(
                "A login is kept in DeskVNC or in a password manager, not both.",
            ))
        }
        (Some(login), None) => {
            if credential.vault.is_some() {
                return Err(SignInError::invalid(
                    "A login kept in a password manager is changed in the password manager.",
                ));
            }
            if secret.as_ref().is_some_and(|s| !s.as_str().is_empty()) {
                return Err(SignInError::invalid(
                    "The password goes in the login, not beside it.",
                ));
            }
            save_kept_row(deps, credential, existing, login)?
        }
        (None, Some(update)) => save_vault_row(deps, credential, existing, update)?,
        (None, None) => {
            // A new row for an item that already has one is that row, as a
            // pick in the editor is.
            if let (None, Some(v)) = (&existing, &credential.vault) {
                if let Some(row) = deps
                    .store
                    .find_vault_credential(v.provider.trim(), v.item_id.trim())
                    .map_err(SignInError::database)?
                {
                    return Ok(row);
                }
            }
            let secret = secret.take();
            vnc_store::save_credential_profile(
                deps.store,
                deps.credentials,
                &credential,
                secret.as_ref().map(Secret::as_str),
            )
            .map_err(|e| SignInError::new(Stage::Database, "db", e.to_string()))?
        }
    };
    changed.credential(&saved.id);
    Ok(saved)
}

/// A row kept in DeskVNC, with the login as typed: the user name whole, the
/// legacy domain folded in or dropped with it, as the editor writes one.
fn save_kept_row(
    deps: &Deps,
    mut row: CredentialProfile,
    existing: Option<CredentialProfile>,
    mut login: LoginInput,
) -> Result<CredentialProfile, SignInError> {
    check_user_name(login.user_name.as_deref())?;
    let kind = row
        .credential_kind()
        .ok_or_else(|| SignInError::invalid("That kind of login is not known."))?;
    let kind_changed = existing.as_ref().is_some_and(|e| e.kind != row.kind);
    // As in the editor: a new user name is stored whole with no domain of
    // its own, a kept one keeps the legacy domain beside it.
    match (login.user_name.take(), &existing) {
        (Some(user), _) => {
            row.username = filled(user);
            row.domain = None;
        }
        (None, Some(e)) => {
            row.username = e.username.clone();
            row.domain = e.domain.clone();
        }
        (None, None) => {
            row.username = join_domain(row.username.as_deref(), row.domain.as_deref());
            row.domain = None;
        }
    }
    row.vault = None;
    if kind == CredentialKind::SshKey {
        if let Some(path) = login.key_path.take() {
            row.key_path = filled(path);
        }
    } else {
        row.key_path = None;
    }
    let mut change = if kind == CredentialKind::SshKey {
        login.passphrase.take()
    } else {
        login.password.take()
    };
    let mut forget = false;
    match change.take() {
        SecretChange::Set { value } => {
            write_shared_secret(deps, &row.id, value, SHARED_SECRET_LOCKED)?;
            row.has_secret = true;
        }
        SecretChange::Clear => {
            row.has_secret = false;
            forget = true;
        }
        // A password is not a passphrase: a kind change forgets the old one.
        SecretChange::Keep => {
            row.has_secret = !kind_changed
                && existing
                    .as_ref()
                    .is_some_and(|e| e.has_secret && e.vault.is_none());
            forget = kind_changed;
        }
    }
    if let Some(e) = &existing {
        row.created_at = e.created_at;
    } else if row.created_at <= 0 {
        row.created_at = now();
    }
    deps.store
        .save_credential(&row)
        .map_err(SignInError::database)?;
    if forget {
        // The row no longer claims it, so a failure leaves only an orphan.
        if let Err(e) = deps
            .credentials
            .delete(&CredentialProfile::secret_account(&row.id))
        {
            tracing::warn!(credential = %row.id, "the old secret stays: {e}");
        }
    }
    load_row(deps, &row.id)
}

/// A row kept in a vault: the item's change first, then the row and its
/// caches. Re-pointing the row at another item is allowed; the Logins screen
/// says so before Save.
fn save_vault_row(
    deps: &Deps,
    mut row: CredentialProfile,
    existing: Option<CredentialProfile>,
    mut update: VaultUpdateInput,
) -> Result<CredentialProfile, SignInError> {
    // A new row for an item that already has one is that row, as in the
    // branch with no change: the item is changed and that row's caches
    // follow, rather than a second row naming the item until the next
    // open's dedupe deletes one of them.
    let found = match (&existing, &row.vault) {
        (None, Some(v)) => deps
            .store
            .find_vault_credential(v.provider.trim(), v.item_id.trim())
            .map_err(SignInError::database)?,
        _ => None,
    };
    let (mut row, existing) = match found {
        Some(found) => (
            CredentialProfile {
                vault: row.vault.take(),
                ..found.clone()
            },
            Some(found),
        ),
        None => (row, existing),
    };
    let Some(mut vault) = row.vault.take() else {
        return Err(SignInError::invalid(
            "Only a login kept in a password manager has an item to change.",
        ));
    };
    if update.add_host_address {
        return Err(SignInError::invalid(
            "No host is being saved here, so there is no address to add.",
        ));
    }
    let password = update.password.take();
    if password.is_clear() {
        return Err(SignInError::invalid(
            "A password manager item keeps a password; type one, or leave the box as it is.",
        ));
    }
    let user = update.user_name.take();
    check_user_name(user.as_deref())?;
    let p = provider_of(deps, vault.provider.trim())?;
    if user.is_some() || !password.is_keep() {
        if !p.caps().update {
            return Err(SignInError::unsupported(p.name(), "change an item"));
        }
        let change = LoginUpdate {
            username: user.clone(),
            password: match password {
                SecretChange::Set { value } => Some(value.into_string().into()),
                _ => None,
            },
            add_uris: Vec::new(),
            expected_revision: update.expected_revision.take(),
        };
        p.update_login(vault.item_id.trim(), &change)
            .map_err(SignInError::vault)?;
        if let Some(user) = user {
            vault.username = filled(user);
        }
    }
    // The caches the webview sent are display only: checked again here.
    let targets: Vec<VaultTarget> = vault
        .uris
        .iter()
        .filter_map(|u| VaultTarget::parse(u))
        .collect();
    vault.uris = checked_uris(&targets);
    vault.seen_at = Some(now());
    let row = CredentialProfile {
        vault: Some(vault),
        created_at: existing.as_ref().map_or(row.created_at, |e| e.created_at),
        ..row
    };
    vnc_store::save_credential_profile(deps.store, deps.credentials, &row, None)
        .map_err(SignInError::database)
}

/// What [`copy_login_from_vault`] and [`share_host_login`] answer.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialRef {
    pub credential_id: String,
}

/// The body of [`copy_login_from_vault`].
pub(crate) fn copy_login_body(
    deps: &Deps,
    credential_id: &str,
    changed: &mut Changed,
) -> Result<CredentialRef, SignInError> {
    let row = load_row(deps, credential_id)?;
    let Some(vault) = row.vault.clone() else {
        return Err(SignInError::invalid(
            "This login is already kept in DeskVNC.",
        ));
    };
    let p = provider_of(deps, &vault.provider)?;
    if !p.caps().describe {
        return Err(SignInError::unsupported(p.name(), "describe an item"));
    }
    let desc = p.describe(&vault.item_id).map_err(SignInError::vault)?;
    // A copy in the keychain or the credential file could be read with the
    // operating system's tools, which would undo the hiding.
    refuse_unusable(&desc, p.name(), false, &hidden_message(p.name(), "copy it"))?;
    if deps.credentials.is_locked() {
        return Err(SignInError::store_locked(COPY_WHILE_LOCKED));
    }
    let login = p.login(&vault.item_id).map_err(SignInError::vault)?;
    let user = login.username.clone();
    let password = login.password.clone().and_then(filled).map(Secret);
    drop(login);
    let has_secret = password.is_some();
    if let Some(password) = password {
        write_shared_secret(deps, credential_id, password, COPY_WHILE_LOCKED)?;
    }
    deps.store
        .set_credential_vault(credential_id, None, user.as_deref(), has_secret)
        .map_err(SignInError::database)?;
    changed.credential(credential_id);
    Ok(CredentialRef {
        credential_id: credential_id.to_string(),
    })
}

/// The body of [`describe_vault_item`].
pub(crate) fn describe_body(
    deps: &Deps,
    provider: &str,
    item_id: &str,
    credential_id: Option<&str>,
    changed: &mut Changed,
) -> Result<ItemDescription, SignInError> {
    let p = provider_of(deps, provider)?;
    let desc = p.describe(item_id).map_err(SignInError::vault)?;
    if let Some(credential_id) = credential_id {
        match deps.store.update_vault_cache(
            credential_id,
            item_id,
            desc.username.as_deref(),
            &desc.uris,
            (desc.state != ItemState::Missing).then_some(desc.name.as_str()),
            now(),
        ) {
            Ok(true) => changed.credential(credential_id),
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(credential = %credential_id, "could not refresh the item's cache: {e}")
            }
        }
    }
    Ok(desc)
}

/// The body of [`share_host_login`]: the editor's "share this login" plan
/// (`NewCredential` with `copy_from_host`) run through
/// [`save_sign_in_body`], so the secret is moved by one sequence only.
pub(crate) fn share_host_body(
    deps: &Deps,
    host_id: &str,
    name: &str,
    changed: &mut Changed,
) -> Result<CredentialRef, SignInError> {
    let host = deps
        .store
        .get_host(host_id)
        .map_err(SignInError::database)?
        .ok_or_else(|| {
            SignInError::new(
                Stage::Validate,
                "host-missing",
                "That host is no longer there.",
            )
        })?;
    let protocol = host
        .protocol_kind()
        .filter(|p| matches!(p, ProtocolKind::Vnc | ProtocolKind::Rdp | ProtocolKind::Ssh))
        .ok_or_else(|| {
            SignInError::new(
                Stage::Validate,
                "does-not-fit",
                "This kind of host has no login to share.",
            )
        })?;
    // Read only to choose the kind (an SSH host on a key file makes a key
    // login) and to refuse a host with nothing to share; the plan reads the
    // login again itself.
    let mut blob = read_own(deps, host_id, OWN_LOGIN_LOCKED)?;
    let own = own_login(&host, protocol, &blob);
    wipe_blob(&mut blob);
    if own.user.is_none() && own.secret.is_none() {
        return Err(SignInError::invalid(
            "This host has no saved login to share.",
        ));
    }
    let request = SaveRequest {
        host,
        sign_in: SignInPlan::NewCredential {
            name: name.to_string(),
            kind: own.kind.as_str().to_string(),
            login: LoginInput::default(),
            copy_from_host: true,
        },
        gateway_password: SecretChange::Keep,
        tunnel_passphrase: SecretChange::Keep,
        delete_own_login: false,
    };
    drop(own);
    match save_sign_in_body(deps, request, changed)? {
        SaveOutcome::Saved {
            credential_id: Some(credential_id),
            ..
        } => Ok(CredentialRef { credential_id }),
        other => Err(SignInError::new(
            Stage::Database,
            "db",
            format!("The login was not shared: {other:?}"),
        )),
    }
}

/// A password manager item picked for several hosts at once.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultPick {
    pub provider: String,
    pub item_id: String,
    pub item_name: Option<String>,
    pub username: Option<String>,
    #[serde(default)]
    pub targets: Vec<VaultTarget>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Skipped {
    pub host_id: String,
    pub reason: SkipReason,
}

/// Why a host was left out. A code, so the webview says it in the person's
/// language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SkipReason {
    /// The host is no longer there.
    Missing,
    /// The login is a key file, and the host does not sign in with one.
    KeyOnly,
    /// The host cannot use a saved login at all.
    DoesNotFit,
}

/// What [`assign_sign_in`] did.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AssignOutcome {
    pub assigned: Vec<String>,
    pub skipped: Vec<Skipped>,
    pub credential_id: Option<String>,
}

/// The body of [`assign_sign_in`].
pub(crate) fn assign_body(
    deps: &Deps,
    host_ids: &[String],
    credential_id: Option<String>,
    vault_item: Option<VaultPick>,
    changed: &mut Changed,
) -> Result<AssignOutcome, SignInError> {
    let (row, pick) = match (credential_id.and_then(filled), vault_item) {
        (Some(_), Some(_)) => {
            return Err(SignInError::invalid(
                "Choose a shared login or a password manager item, not both.",
            ))
        }
        (Some(id), None) => (Some(load_row(deps, &id)?), None),
        (None, pick) => (None, pick),
    };
    // What the hosts are checked against. A picked item's row, found or
    // made, is a password login; it is made only once a host takes it.
    let probe = match (&row, &pick) {
        (Some(row), _) => Some(row.clone()),
        (None, Some(_)) => Some(CredentialProfile {
            kind: CredentialKind::Password.as_str().to_string(),
            ..CredentialProfile::default()
        }),
        (None, None) => None,
    };
    let mut fit = Vec::new();
    let mut skipped = Vec::new();
    for host_id in host_ids {
        let host = deps
            .store
            .get_host(host_id)
            .map_err(SignInError::database)?;
        let reason = match (&host, &probe) {
            (None, _) => Some(SkipReason::Missing),
            (Some(host), Some(row)) => match host.protocol_kind() {
                Some(protocol) if row.fits(protocol) => None,
                _ if row.credential_kind() == Some(CredentialKind::SshKey) => {
                    Some(SkipReason::KeyOnly)
                }
                _ => Some(SkipReason::DoesNotFit),
            },
            (Some(_), None) => None,
        };
        match reason {
            Some(reason) => skipped.push(Skipped {
                host_id: host_id.clone(),
                reason,
            }),
            None => fit.push(host_id.clone()),
        }
    }
    let credential = match (row, pick) {
        (Some(row), _) => Some(row),
        // No host can take it: no row is made for nobody to use.
        (None, Some(_)) if fit.is_empty() => {
            return Ok(AssignOutcome {
                assigned: fit,
                skipped,
                credential_id: None,
            })
        }
        (None, Some(pick)) => Some(find_or_create_vault_row(deps, pick)?),
        (None, None) => None,
    };
    let credential_id = credential.map(|c| c.id);
    let changed_hosts = deps
        .store
        .assign_credential(&fit, credential_id.as_deref())
        .map_err(SignInError::database)?;
    for host_id in &changed_hosts {
        changed.host(host_id);
    }
    if let Some(id) = &credential_id {
        changed.credential(id);
    }
    Ok(AssignOutcome {
        assigned: fit,
        skipped,
        credential_id,
    })
}

/// The oldest row naming the item, or a new one that follows the item's
/// name. Under `sign_in_writes`, so two windows cannot both create one.
fn find_or_create_vault_row(
    deps: &Deps,
    pick: VaultPick,
) -> Result<CredentialProfile, SignInError> {
    deps.providers
        .get(&pick.provider)
        .map_err(SignInError::vault)?;
    if let Some(row) = deps
        .store
        .find_vault_credential(&pick.provider, &pick.item_id)
        .map_err(SignInError::database)?
    {
        return Ok(row);
    }
    let item_name = pick.item_name.and_then(filled);
    let row = CredentialProfile {
        id: new_id(),
        name: item_name.clone().unwrap_or_else(|| "Bitwarden item".into()),
        kind: CredentialKind::Password.as_str().to_string(),
        vault: Some(VaultRef {
            provider: pick.provider,
            item_id: pick.item_id,
            item_name,
            username: pick.username.and_then(filled),
            uris: checked_uris(&pick.targets),
            seen_at: Some(now()),
        }),
        name_follows_item: true,
        ..CredentialProfile::default()
    };
    deps.store
        .save_credential(&row)
        .map_err(SignInError::database)?;
    Ok(row)
}

/// How a session's host signs in, for the prompt. No secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum TargetKind {
    Own,
    Shared,
    Vault,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignInTarget {
    pub kind: TargetKind,
    pub credential_id: Option<String>,
    pub name: Option<String>,
    pub host_count: usize,
    pub user_name: Option<String>,
    pub provider: Option<String>,
    /// The item's organization, None for a personal item. Also None, with
    /// `state` None, when the item could not be described: the prompt then
    /// treats it as an organization's item.
    pub organization: Option<String>,
    pub read_only: bool,
    pub password_hidden: bool,
    pub state: Option<ItemState>,
}

/// The body of [`sign_in_target`]. `host_id` is the session's saved host,
/// None for a session that has none.
pub(crate) fn sign_in_target_body(deps: &Deps, host_id: Option<&str>) -> SignInTarget {
    let mut target = SignInTarget {
        kind: TargetKind::Own,
        credential_id: None,
        name: None,
        host_count: 1,
        user_name: None,
        provider: None,
        organization: None,
        read_only: false,
        password_hidden: false,
        state: None,
    };
    let Some(host) = host_id.and_then(|id| deps.store.get_host(id).ok().flatten()) else {
        return target;
    };
    let Some(protocol) = host.protocol_kind() else {
        return target;
    };
    let Some(row) = host
        .credential_id
        .as_deref()
        .filter(|id| !id.is_empty())
        .and_then(|id| deps.store.get_credential(id).ok().flatten())
        .filter(|row| row.fits(protocol))
    else {
        return target;
    };
    target.credential_id = Some(row.id.clone());
    target.name = Some(row.name.clone());
    target.host_count = deps
        .store
        .hosts_using_credential(&row.id)
        .map(|h| h.len())
        .unwrap_or(1);
    match &row.vault {
        None => {
            target.kind = TargetKind::Shared;
            target.user_name = join_domain(row.username.as_deref(), row.domain.as_deref());
        }
        Some(vault) => {
            target.kind = TargetKind::Vault;
            target.provider = Some(vault.provider.clone());
            target.user_name = vault.username.clone();
            let described = deps
                .providers
                .get(&vault.provider)
                .ok()
                .filter(|p| p.caps().describe)
                .and_then(|p| p.describe(&vault.item_id).ok());
            if let Some(desc) = described {
                target.organization = desc.organization.map(|o| o.name.unwrap_or(o.id));
                target.read_only = desc.read_only;
                target.password_hidden = desc.hide_passwords;
                target.state = Some(desc.state);
                target.user_name = desc.username;
            }
        }
    }
    target
}

// ---- the commands -------------------------------------------------------------

/// Run a body on a blocking thread with the app's store, keychain and
/// providers, and hand back what it changed.
async fn run<T, F>(
    state: &AppState,
    providers: &Providers,
    body: F,
) -> Result<(Result<T, SignInError>, Changed), SignInError>
where
    F: FnOnce(&Deps<'_>, &mut Changed) -> Result<T, SignInError> + Send + 'static,
    T: Send + 'static,
{
    let store = state.store.clone();
    let credentials = state.credentials.clone();
    let registry = providers.0.clone();
    tokio::task::spawn_blocking(move || {
        let deps = Deps {
            store: &store,
            credentials: &credentials,
            providers: &registry,
        };
        let mut changed = Changed::default();
        let result = body(&deps, &mut changed);
        (result, changed)
    })
    .await
    .map_err(|e| SignInError::new(Stage::Validate, "error", e.to_string()))
}

/// [`run`] for a body that writes: holds `sign_in_writes` for the whole of
/// it, and tells every window what changed.
async fn writing<T, F>(
    app: &AppHandle,
    state: &AppState,
    providers: &Providers,
    body: F,
) -> Result<T, SignInError>
where
    F: FnOnce(&Deps<'_>, &mut Changed) -> Result<T, SignInError> + Send + 'static,
    T: Send + 'static,
{
    let _writes = state.sign_in_writes.clone().lock_owned().await;
    let (result, changed) = run(state, providers, body).await?;
    announce(app, &changed);
    result
}

/// `save_saved_credential`'s run, under `sign_in_writes` and announced like
/// the commands here. The Logins screen reads its errors as sentences.
pub(crate) async fn save_saved(
    app: &AppHandle,
    state: &AppState,
    providers: &Providers,
    credential: CredentialProfile,
    changes: SavedChanges,
) -> Result<CredentialProfile, String> {
    writing(app, state, providers, move |deps, changed| {
        save_saved_body(deps, credential, changes, changed)
    })
    .await
    .map_err(|e| e.to_string())
}

/// Save a host and how it signs in, in one go. See the module docs for the
/// order; `IPC_CONTRACT.md` has the shapes.
#[allow(clippy::too_many_arguments)] // the command's arguments, one for one
#[tauri::command]
pub async fn save_host_sign_in(
    app: AppHandle,
    state: State<'_, AppState>,
    providers: State<'_, Providers>,
    host: HostProfile,
    sign_in: SignInPlan,
    gateway_password: Option<SecretChange>,
    tunnel_passphrase: Option<SecretChange>,
    delete_own_login: Option<bool>,
) -> Result<SaveOutcome, SignInError> {
    let request = SaveRequest {
        host,
        sign_in,
        gateway_password: gateway_password.unwrap_or_default(),
        tunnel_passphrase: tunnel_passphrase.unwrap_or_default(),
        delete_own_login: delete_own_login.unwrap_or(false),
    };
    writing(
        &app,
        state.inner(),
        providers.inner(),
        move |deps, changed| save_sign_in_body(deps, request, changed),
    )
    .await
}

/// What a password manager item is, never its password. With
/// `credentialId`, the row's display caches are refreshed from it. Never
/// emits `secret-provider-locked`: the editor unlocks inline.
#[tauri::command]
pub async fn describe_vault_item(
    app: AppHandle,
    state: State<'_, AppState>,
    providers: State<'_, Providers>,
    provider: String,
    item_id: String,
    credential_id: Option<String>,
) -> Result<ItemDescription, SignInError> {
    let (result, changed) = run(state.inner(), providers.inner(), move |deps, changed| {
        describe_body(deps, &provider, &item_id, credential_id.as_deref(), changed)
    })
    .await?;
    announce(&app, &changed);
    result
}

/// Where a new item can go.
#[tauri::command]
pub async fn vault_destinations(
    state: State<'_, AppState>,
    providers: State<'_, Providers>,
    provider: String,
) -> Result<Destinations, SignInError> {
    run(state.inner(), providers.inner(), move |deps, _| {
        provider_of(deps, &provider)?
            .destinations()
            .map_err(SignInError::vault)
    })
    .await?
    .0
}

/// Move a shared DeskVNC login into a password manager item, for the
/// Logins screen. The editor does the same through `save_host_sign_in`.
#[allow(clippy::too_many_arguments)] // the command's arguments, one for one
#[tauri::command]
pub async fn move_login_to_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    providers: State<'_, Providers>,
    credential_id: String,
    provider: String,
    target: MoveTarget,
    password_choice: Option<Choice>,
    user_name_choice: Option<Choice>,
    marker: Option<String>,
) -> Result<MoveOutcome, SignInError> {
    writing(
        &app,
        state.inner(),
        providers.inner(),
        move |deps, changed| {
            move_login_body(
                deps,
                &credential_id,
                &provider,
                target,
                password_choice,
                user_name_choice,
                marker,
                changed,
            )
        },
    )
    .await
}

/// Copy a password manager login into DeskVNC; the item is not touched.
#[tauri::command]
pub async fn copy_login_from_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    providers: State<'_, Providers>,
    credential_id: String,
) -> Result<CredentialRef, SignInError> {
    writing(
        &app,
        state.inner(),
        providers.inner(),
        move |deps, changed| copy_login_body(deps, &credential_id, changed),
    )
    .await
}

/// Turn a host's own saved login into a shared one, without retyping it.
#[tauri::command]
pub async fn share_host_login(
    app: AppHandle,
    state: State<'_, AppState>,
    providers: State<'_, Providers>,
    host_id: String,
    name: String,
) -> Result<CredentialRef, SignInError> {
    writing(
        &app,
        state.inner(),
        providers.inner(),
        move |deps, changed| share_host_body(deps, &host_id, &name, changed),
    )
    .await
}

/// Point several hosts at one login: a shared one, a password manager item
/// (found or created), or with neither, each host's own. The hosts' own
/// saved logins stay where they are.
#[tauri::command]
pub async fn assign_sign_in(
    app: AppHandle,
    state: State<'_, AppState>,
    providers: State<'_, Providers>,
    host_ids: Vec<String>,
    credential_id: Option<String>,
    vault_item: Option<VaultPick>,
) -> Result<AssignOutcome, SignInError> {
    writing(
        &app,
        state.inner(),
        providers.inner(),
        move |deps, changed| assign_body(deps, &host_ids, credential_id, vault_item, changed),
    )
    .await
}

/// Where a password typed at this session's prompt would be kept, so the
/// prompt can offer the right choices.
#[tauri::command]
pub async fn sign_in_target(
    state: State<'_, AppState>,
    providers: State<'_, Providers>,
    session_id: String,
) -> Result<SignInTarget, SignInError> {
    let host_id = state
        .sessions
        .lock()
        .get(&session_id)
        .map(|entry| entry.profile_id.clone())
        .ok_or_else(|| SignInError::invalid("the session has ended"))?;
    run(state.inner(), providers.inner(), move |deps, _| {
        Ok(sign_in_target_body(deps, host_id.as_deref()))
    })
    .await?
    .0
}

/// A fake password manager and a throwaway library, for the tests here and
/// for the prompt's save in `session.rs`. Never the real `bw`, never the
/// person's keychain: the credential store is the encrypted file in a temp
/// directory.
#[cfg(test)]
pub(crate) mod test_support {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use vnc_store::{
        Created, CredentialProfile, CredentialStore, Destinations, Error, HostProfile,
        ItemDescription, ItemState, LoginUpdate, NewLogin, ProtocolKind, ProviderCaps,
        ProviderCode, ProviderRegistry, ProviderState, ProviderStatus, SecretProvider, Store,
        StoredCredentials, VaultItem, VaultLogin, VaultRef, VaultTarget,
    };

    use super::Deps;

    /// The password the fake's items hold.
    pub(crate) const VAULT_PASSWORD: &str = "S3cret-from-vault";

    /// One create or update, as the fake saw it.
    #[derive(Debug, Clone, Default)]
    pub(crate) struct Seen {
        pub item: String,
        pub name: Option<String>,
        pub username: Option<String>,
        pub password: Option<String>,
        pub uris: Vec<String>,
        pub marker: Option<String>,
    }

    pub(crate) struct Fake {
        pub calls: Mutex<Vec<String>>,
        /// What `describe` answers; a usable item named "Front desk" when
        /// None.
        pub description: Mutex<Option<ItemDescription>>,
        /// What `login` answers: user name and password.
        pub item_login: Mutex<(Option<String>, Option<String>)>,
        pub created: Mutex<Vec<Seen>>,
        pub updated: Mutex<Vec<Seen>>,
        /// Item ids by marker, as the marker field would find them.
        pub markers: Mutex<HashMap<String, String>>,
        /// The next create times out without making anything.
        pub fail_create: AtomicBool,
        /// The next create makes the item, then times out.
        pub fail_after_making: AtomicBool,
        pub fail_update: AtomicBool,
    }

    impl Default for Fake {
        fn default() -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                description: Mutex::new(None),
                item_login: Mutex::new((Some("alice".into()), Some(VAULT_PASSWORD.into()))),
                created: Mutex::new(Vec::new()),
                updated: Mutex::new(Vec::new()),
                markers: Mutex::new(HashMap::new()),
                fail_create: AtomicBool::new(false),
                fail_after_making: AtomicBool::new(false),
                fail_update: AtomicBool::new(false),
            }
        }
    }

    impl Fake {
        pub(crate) fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }

        pub(crate) fn describe_as(&self, change: impl FnOnce(&mut ItemDescription)) {
            let mut desc = usable("item-1");
            change(&mut desc);
            *self.description.lock().unwrap() = Some(desc);
        }

        fn timeout(&self) -> Error {
            Error::ProviderFailed {
                provider: "Fake".into(),
                code: ProviderCode::Timeout,
                message: "Fake took too long to answer".into(),
            }
        }
    }

    pub(crate) fn usable(item_id: &str) -> ItemDescription {
        ItemDescription {
            state: ItemState::Usable,
            name: "Front desk".into(),
            username: Some("alice".into()),
            has_password: true,
            revision: Some("rev-1".into()),
            ..ItemDescription::missing(item_id)
        }
    }

    impl SecretProvider for Fake {
        fn id(&self) -> &'static str {
            "fake"
        }
        fn name(&self) -> &'static str {
            "Fake"
        }
        fn status(&self) -> ProviderStatus {
            ProviderStatus::new(ProviderState::Ready)
        }
        fn unlock(&self, _: &str) -> vnc_store::Result<()> {
            Ok(())
        }
        fn lock(&self) {}
        fn search(&self, _: &str) -> vnc_store::Result<Vec<VaultItem>> {
            Ok(Vec::new())
        }
        fn login(&self, item_id: &str) -> vnc_store::Result<VaultLogin> {
            self.calls.lock().unwrap().push(format!("login:{item_id}"));
            let (username, password) = self.item_login.lock().unwrap().clone();
            Ok(VaultLogin { username, password })
        }
        fn caps(&self) -> ProviderCaps {
            ProviderCaps {
                describe: true,
                destinations: true,
                create: true,
                update: true,
                marker: true,
            }
        }
        fn describe(&self, item_id: &str) -> vnc_store::Result<ItemDescription> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("describe:{item_id}"));
            let desc = self.description.lock().unwrap().clone();
            Ok(desc
                .map(|d| ItemDescription {
                    id: item_id.to_string(),
                    ..d
                })
                .unwrap_or_else(|| usable(item_id)))
        }
        fn destinations(&self) -> vnc_store::Result<Destinations> {
            Ok(Destinations::default())
        }
        fn create_login(&self, login: &NewLogin) -> vnc_store::Result<Created> {
            self.calls.lock().unwrap().push("create".into());
            if let Some(item) = self.markers.lock().unwrap().get(&login.marker) {
                return Ok(Created {
                    item_id: item.clone(),
                    reconciled: true,
                });
            }
            if self.fail_create.swap(false, Ordering::SeqCst) {
                return Err(self.timeout());
            }
            let mut created = self.created.lock().unwrap();
            let item = format!("item-{}", created.len() + 100);
            created.push(Seen {
                item: item.clone(),
                name: Some(login.name.clone()),
                username: login.username.clone(),
                password: Some(login.password.to_string()),
                uris: login.uris.iter().map(VaultTarget::to_uri).collect(),
                marker: Some(login.marker.clone()),
            });
            self.markers
                .lock()
                .unwrap()
                .insert(login.marker.clone(), item.clone());
            if self.fail_after_making.swap(false, Ordering::SeqCst) {
                return Err(self.timeout());
            }
            Ok(Created {
                item_id: item,
                reconciled: false,
            })
        }
        fn update_login(&self, item_id: &str, update: &LoginUpdate) -> vnc_store::Result<()> {
            self.calls.lock().unwrap().push(format!("update:{item_id}"));
            if self.fail_update.swap(false, Ordering::SeqCst) {
                return Err(Error::ProviderFailed {
                    provider: "Fake".into(),
                    code: ProviderCode::NoEditPermission,
                    message: "Fake lets you view this item but not change it".into(),
                });
            }
            self.updated.lock().unwrap().push(Seen {
                item: item_id.to_string(),
                name: None,
                username: update.username.clone(),
                password: update.password.as_ref().map(|p| p.to_string()),
                uris: update.add_uris.iter().map(VaultTarget::to_uri).collect(),
                marker: None,
            });
            Ok(())
        }
        fn find_by_marker(&self, _: &str, marker: &str) -> vnc_store::Result<Option<String>> {
            Ok(self.markers.lock().unwrap().get(marker).cloned())
        }
    }

    pub(crate) struct Env {
        _dir: tempfile::TempDir,
        pub store: Arc<Store>,
        pub credentials: Arc<CredentialStore>,
        pub fake: Arc<Fake>,
        pub registry: Arc<ProviderRegistry>,
    }

    impl Env {
        /// A library whose saved passwords are unlocked.
        pub(crate) fn new() -> Self {
            let env = Self::locked();
            env.credentials.unlock("test master password").unwrap();
            env
        }

        /// A library whose saved passwords are locked.
        pub(crate) fn locked() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::open(Some(dir.path().to_path_buf())).unwrap();
            let credentials = CredentialStore::new_with_file_backend(dir.path().to_path_buf());
            let fake = Arc::new(Fake::default());
            let registry = ProviderRegistry::new(vec![fake.clone()]);
            Self {
                _dir: dir,
                store: Arc::new(store),
                credentials: Arc::new(credentials),
                fake,
                registry: Arc::new(registry),
            }
        }

        pub(crate) fn deps(&self) -> Deps<'_> {
            Deps {
                store: &self.store,
                credentials: &self.credentials,
                providers: &self.registry,
            }
        }

        /// A saved host for `address` on the protocol's default port.
        pub(crate) fn host(&self, protocol: ProtocolKind, address: &str) -> HostProfile {
            let host = HostProfile {
                friendly_name: address.into(),
                address: address.into(),
                ..HostProfile::for_protocol(protocol)
            };
            self.store.save_host(&host).unwrap();
            host
        }

        pub(crate) fn reload(&self, host: &HostProfile) -> HostProfile {
            self.store.get_host(&host.id).unwrap().unwrap()
        }

        pub(crate) fn point(&self, host: &HostProfile, credential_id: &str) -> HostProfile {
            let host = HostProfile {
                credential_id: Some(credential_id.into()),
                ..self.reload(host)
            };
            self.store.save_host(&host).unwrap();
            host
        }

        /// A shared DeskVNC password login, with its secret saved.
        pub(crate) fn shared(&self, name: &str, user: Option<&str>, secret: &str) -> String {
            let row = CredentialProfile {
                name: name.into(),
                username: user.map(str::to_string),
                has_secret: true,
                ..CredentialProfile::default()
            };
            self.store.save_credential(&row).unwrap();
            self.credentials
                .save(
                    &CredentialProfile::secret_account(&row.id),
                    &StoredCredentials {
                        secret: Some(secret.into()),
                        ..Default::default()
                    },
                )
                .unwrap();
            row.id
        }

        /// A shared login kept in the fake.
        pub(crate) fn vault_row(&self, item_id: &str) -> String {
            let row = CredentialProfile {
                name: "Front desk".into(),
                vault: Some(VaultRef {
                    provider: "fake".into(),
                    item_id: item_id.into(),
                    ..Default::default()
                }),
                ..CredentialProfile::default()
            };
            self.store.save_credential(&row).unwrap();
            row.id
        }

        pub(crate) fn row(&self, id: &str) -> CredentialProfile {
            self.store.get_credential(id).unwrap().unwrap()
        }

        pub(crate) fn own(&self, host: &HostProfile) -> StoredCredentials {
            self.credentials.load(&host.id).unwrap().unwrap_or_default()
        }

        pub(crate) fn keep_own(&self, host: &HostProfile, blob: StoredCredentials) {
            self.credentials.save(&host.id, &blob).unwrap();
        }

        pub(crate) fn secret_of(&self, credential_id: &str) -> Option<String> {
            self.credentials
                .load(&CredentialProfile::secret_account(credential_id))
                .unwrap()
                .and_then(|b| b.secret.clone())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{Env, VAULT_PASSWORD};
    use super::*;
    use serde_json::json;

    const TYPED: &str = "S3cret-typed";
    const KEPT: &str = "S3cret-keychain";

    fn plan(value: serde_json::Value) -> SignInPlan {
        serde_json::from_value(value).unwrap()
    }

    fn change(value: serde_json::Value) -> SecretChange {
        serde_json::from_value(value).unwrap()
    }

    fn request(host: &HostProfile, sign_in: SignInPlan) -> SaveRequest {
        SaveRequest {
            host: host.clone(),
            sign_in,
            gateway_password: SecretChange::Keep,
            tunnel_passphrase: SecretChange::Keep,
            delete_own_login: false,
        }
    }

    fn save(env: &Env, request: SaveRequest) -> Result<SaveOutcome, SignInError> {
        save_sign_in_body(&env.deps(), request, &mut Changed::default())
    }

    /// The saved host, its credential and the warnings, or a panic naming
    /// what came back instead.
    fn saved(
        outcome: Result<SaveOutcome, SignInError>,
    ) -> (HostProfile, Option<String>, Vec<String>) {
        match outcome {
            Ok(SaveOutcome::Saved {
                host,
                credential_id,
                warnings,
                ..
            }) => (*host, credential_id, warnings),
            other => panic!("not saved: {other:?}"),
        }
    }

    fn failed<T: std::fmt::Debug>(outcome: Result<T, SignInError>) -> SignInError {
        match outcome {
            Err(e) => e,
            Ok(other) => panic!("expected an error, got {other:?}"),
        }
    }

    fn legacy_rdp() -> StoredCredentials {
        StoredCredentials {
            rdp_user: Some("alice".into()),
            rdp_domain: Some("CORP".into()),
            rdp_password: Some(KEPT.into()),
            ..Default::default()
        }
    }

    // ---- the host's own login ----------------------------------------------

    #[test]
    fn host_plan_writes_the_host_blob_and_clears_domain() {
        let env = Env::new();
        let host = env.host(ProtocolKind::Rdp, "srv01.corp");
        env.keep_own(&host, legacy_rdp());
        let mut changed = Changed::default();
        let outcome = save_sign_in_body(
            &env.deps(),
            request(
                &host,
                plan(json!({ "source": "host", "login": {
                    "userName": "CORP\\bob",
                    "password": { "action": "set", "value": TYPED },
                }})),
            ),
            &mut changed,
        );
        let (host, credential_id, warnings) = saved(outcome);
        assert_eq!(credential_id, None);
        assert!(warnings.is_empty());
        assert!(host.has_password);
        let own = env.own(&host);
        assert_eq!(own.rdp_user.as_deref(), Some("CORP\\bob"));
        assert_eq!(own.rdp_domain, None);
        assert_eq!(own.rdp_password.as_deref(), Some(TYPED));
        assert_eq!(changed.host_ids, vec![host.id.clone()]);
    }

    /// The legacy domain belongs to the user name beside it: a save that
    /// keeps the user name keeps the domain.
    #[test]
    fn rdp_domain_is_cleared_only_with_the_user() {
        let env = Env::new();
        let host = env.host(ProtocolKind::Rdp, "srv01.corp");
        env.keep_own(&host, legacy_rdp());
        saved(save(
            &env,
            request(
                &host,
                plan(json!({ "source": "host", "login": {
                    "password": { "action": "set", "value": TYPED },
                }})),
            ),
        ));
        let own = env.own(&host);
        assert_eq!(own.rdp_user.as_deref(), Some("alice"));
        assert_eq!(own.rdp_domain.as_deref(), Some("CORP"));
        assert_eq!(own.rdp_password.as_deref(), Some(TYPED));
    }

    #[test]
    fn vnc_password_only_clears_the_vencrypt_pair() {
        let env = Env::new();
        let host = env.host(ProtocolKind::Vnc, "mac.local");
        env.keep_own(
            &host,
            StoredCredentials {
                vencrypt_user: Some("alex".into()),
                vencrypt_pass: Some(KEPT.into()),
                ..Default::default()
            },
        );
        saved(save(
            &env,
            request(
                &host,
                plan(json!({ "source": "host", "login": {
                    "password": { "action": "set", "value": TYPED },
                    "vncSlot": "password-only",
                }})),
            ),
        ));
        let own = env.own(&host);
        assert_eq!(own.vnc_password.as_deref(), Some(TYPED));
        assert_eq!((own.vencrypt_user, own.vencrypt_pass), (None, None));
    }

    #[test]
    fn vnc_account_clears_vnc_password() {
        let env = Env::new();
        let host = env.host(ProtocolKind::Vnc, "mac.local");
        env.keep_own(
            &host,
            StoredCredentials {
                vnc_password: Some(KEPT.into()),
                ..Default::default()
            },
        );
        saved(save(
            &env,
            request(
                &host,
                plan(json!({ "source": "host", "login": {
                    "userName": "alex",
                    "password": { "action": "set", "value": TYPED },
                    "vncSlot": "account",
                }})),
            ),
        ));
        let own = env.own(&host);
        assert_eq!(own.vnc_password, None);
        assert_eq!(own.vencrypt_user.as_deref(), Some("alex"));
        assert_eq!(own.vencrypt_pass.as_deref(), Some(TYPED));
    }

    /// With no slot said, a user name means the account pair.
    #[test]
    fn vnc_slot_picks_the_field() {
        let env = Env::new();
        let named = env.host(ProtocolKind::Vnc, "mac.local");
        saved(save(
            &env,
            request(
                &named,
                plan(json!({ "source": "host", "login": {
                    "userName": "alex",
                    "password": { "action": "set", "value": TYPED },
                }})),
            ),
        ));
        assert_eq!(env.own(&named).vencrypt_pass.as_deref(), Some(TYPED));

        let bare = env.host(ProtocolKind::Vnc, "pi.local");
        saved(save(
            &env,
            request(
                &bare,
                plan(json!({ "source": "host", "login": {
                    "password": { "action": "set", "value": TYPED },
                }})),
            ),
        ));
        assert_eq!(env.own(&bare).vnc_password.as_deref(), Some(TYPED));
        assert_eq!(env.own(&bare).vencrypt_pass, None);
    }

    #[test]
    fn keychain_locked_is_a_warning() {
        let env = Env::locked();
        let host = env.host(ProtocolKind::Rdp, "srv01.corp");
        let (_, _, warnings) = saved(save(
            &env,
            request(
                &host,
                plan(json!({ "source": "host", "login": {
                    "userName": "alice",
                    "password": { "action": "set", "value": TYPED },
                }})),
            ),
        ));
        assert_eq!(warnings, ["keychain-parked"]);
    }

    // ---- the host's other secrets ----------------------------------------------

    #[test]
    fn gateway_password_is_written_for_a_linked_host() {
        let env = Env::new();
        let host = env.host(ProtocolKind::Rdp, "srv01.corp");
        let shared = env.shared("Office admin", Some("CORP\\admin"), KEPT);
        let mut req = request(
            &host,
            plan(json!({ "source": "credential", "credentialId": shared })),
        );
        req.gateway_password = change(json!({ "action": "set", "value": TYPED }));
        let (host, credential_id, _) = saved(save(&env, req));
        assert_eq!(credential_id.as_deref(), Some(shared.as_str()));
        assert_eq!(host.credential_id.as_deref(), Some(shared.as_str()));
        assert_eq!(env.own(&host).rdg_password.as_deref(), Some(TYPED));
    }

    #[test]
    fn delete_own_login_keeps_rdg_password() {
        let env = Env::new();
        let host = env.host(ProtocolKind::Rdp, "srv01.corp");
        env.keep_own(
            &host,
            StoredCredentials {
                rdg_password: Some("gateway".into()),
                ..legacy_rdp()
            },
        );
        let shared = env.shared("Office admin", Some("admin"), KEPT);
        let mut req = request(
            &host,
            plan(json!({ "source": "credential", "credentialId": shared })),
        );
        req.delete_own_login = true;
        saved(save(&env, req));
        let own = env.own(&host);
        assert_eq!(
            (own.rdp_user, own.rdp_domain, own.rdp_password),
            (None, None, None)
        );
        assert_eq!(own.rdg_password.as_deref(), Some("gateway"));
    }

    #[test]
    fn tunnel_passphrase_is_written_for_rdp_and_vnc() {
        let env = Env::new();
        for protocol in [ProtocolKind::Rdp, ProtocolKind::Vnc] {
            let host = env.host(protocol, "behind.tunnel");
            let shared = env.shared("Office admin", Some("admin"), KEPT);
            let mut req = request(
                &host,
                plan(json!({ "source": "credential", "credentialId": shared })),
            );
            req.tunnel_passphrase = change(json!({ "action": "set", "value": TYPED }));
            req.delete_own_login = true;
            saved(save(&env, req));
            // Not one of the host's sign in fields, so the delete keeps it.
            assert_eq!(
                env.own(&host).ssh_passphrase.as_deref(),
                Some(TYPED),
                "{protocol:?}"
            );
        }

        let ssh = env.host(ProtocolKind::Ssh, "box");
        let mut req = request(&ssh, plan(json!({ "source": "keep" })));
        req.tunnel_passphrase = change(json!({ "action": "set", "value": TYPED }));
        let e = failed(save(&env, req));
        assert_eq!((e.stage, e.code.as_str()), (Stage::Validate, "invalid"));
        assert_eq!(env.own(&ssh).ssh_passphrase, None);
    }

    // ---- shared logins ------------------------------------------------------------

    #[test]
    fn secret_is_written_before_the_row() {
        let env = Env::locked();
        let host = env.host(ProtocolKind::Rdp, "srv01.corp");
        let e = failed(save(
            &env,
            request(
                &host,
                plan(json!({ "source": "newCredential", "name": "Office admin",
                "kind": "password", "login": {
                    "userName": "admin",
                    "password": { "action": "set", "value": TYPED },
                }})),
            ),
        ));
        assert_eq!(e.code, "store-locked");
        assert!(env.store.list_credentials().unwrap().is_empty());
        assert_eq!(env.reload(&host).credential_id, None);
    }

    /// "Share this login": the host's own saved login becomes the shared
    /// one, and the host keeps no copy of its own.
    #[test]
    fn share_from_editor_clears_the_own_login() {
        let env = Env::new();
        let host = env.host(ProtocolKind::Rdp, "srv01.corp");
        env.keep_own(&host, legacy_rdp());
        let (host, credential_id, warnings) = saved(save(
            &env,
            request(
                &host,
                plan(json!({ "source": "newCredential", "name": "Office admin",
                    "kind": "password", "copyFromHost": true })),
            ),
        ));
        assert!(warnings.is_empty());
        let id = credential_id.unwrap();
        let row = env.row(&id);
        assert_eq!(row.username.as_deref(), Some("CORP\\alice"));
        assert_eq!(row.domain, None);
        assert!(row.has_secret);
        assert_eq!(env.secret_of(&id).as_deref(), Some(KEPT));
        let own = env.own(&host);
        assert_eq!(
            (own.rdp_user, own.rdp_domain, own.rdp_password),
            (None, None, None)
        );
    }

    /// A shared login saved by an older build keeps its domain apart. An
    /// edit that keeps the user name (a rename, a new password) keeps both
    /// fields as they are, so an SSH host using the row does not start
    /// signing in as `CORP\admin`. Only a new user name is stored whole,
    /// with no domain of its own.
    #[test]
    fn an_edit_that_keeps_the_user_name_keeps_the_legacy_domain() {
        let env = Env::new();
        let host = env.host(ProtocolKind::Ssh, "box");
        let id = env.shared("Office admin", Some("admin"), KEPT);
        env.store
            .save_credential(&CredentialProfile {
                domain: Some("CORP".into()),
                ..env.row(&id)
            })
            .unwrap();
        let legacy = |env: &Env| {
            let row = env.row(&id);
            (row.username, row.domain)
        };
        for edit in [
            json!({ "name": "Front desk" }),
            json!({ "name": null, "login": {
                "password": { "action": "set", "value": TYPED } } }),
            json!({ "name": null, "login": {} }),
        ] {
            saved(save(
                &env,
                request(
                    &host,
                    plan(json!({ "source": "credential", "credentialId": id, "edit": edit })),
                ),
            ));
            assert_eq!(
                legacy(&env),
                (Some("admin".into()), Some("CORP".into())),
                "{edit}"
            );
        }
        assert_eq!(env.secret_of(&id).as_deref(), Some(TYPED));

        saved(save(
            &env,
            request(
                &host,
                plan(json!({ "source": "credential", "credentialId": id,
                    "edit": { "name": null, "login": { "userName": "ops" } } })),
            ),
        ));
        assert_eq!(legacy(&env), (Some("ops".into()), None));
    }

    #[test]
    fn share_host_login_moves_the_secret_without_retyping() {
        let env = Env::new();
        let host = env.host(ProtocolKind::Rdp, "srv01.corp");
        env.keep_own(&host, legacy_rdp());
        let mut changed = Changed::default();
        let got = share_host_body(&env.deps(), &host.id, "Office admin", &mut changed).unwrap();
        let row = env.row(&got.credential_id);
        assert_eq!(row.username.as_deref(), Some("CORP\\alice"));
        assert_eq!(env.secret_of(&got.credential_id).as_deref(), Some(KEPT));
        assert_eq!(
            env.reload(&host).credential_id.as_deref(),
            Some(got.credential_id.as_str())
        );
        assert_eq!(env.own(&host).rdp_password, None);
        assert_eq!(changed.credential_ids, vec![got.credential_id.clone()]);
    }

    #[test]
    fn assign_skips_hosts_that_do_not_fit() {
        let env = Env::new();
        let rdp = env.host(ProtocolKind::Rdp, "srv01.corp");
        let ssh = env.host(ProtocolKind::Ssh, "box");
        let key = CredentialProfile {
            name: "Deploy key".into(),
            kind: CredentialKind::SshKey.as_str().to_string(),
            key_path: Some("/home/me/.ssh/id_ed25519".into()),
            ..CredentialProfile::default()
        };
        env.store.save_credential(&key).unwrap();
        let mut changed = Changed::default();
        let got = assign_body(
            &env.deps(),
            &[rdp.id.clone(), ssh.id.clone(), "gone".into()],
            Some(key.id.clone()),
            None,
            &mut changed,
        )
        .unwrap();
        assert_eq!(got.assigned, vec![ssh.id.clone()]);
        let skipped: Vec<(&str, SkipReason)> = got
            .skipped
            .iter()
            .map(|s| (s.host_id.as_str(), s.reason))
            .collect();
        assert_eq!(
            skipped,
            [
                (rdp.id.as_str(), SkipReason::KeyOnly),
                ("gone", SkipReason::Missing)
            ]
        );
        assert_eq!(
            serde_json::to_value(&got.skipped[0]).unwrap(),
            json!({ "hostId": rdp.id, "reason": "key-only" })
        );
        assert_eq!(
            env.reload(&ssh).credential_id.as_deref(),
            Some(key.id.as_str())
        );
        assert_eq!(env.reload(&rdp).credential_id, None);
    }

    /// A picked item no host can take makes no row: nothing would use it.
    #[test]
    fn assign_of_an_item_no_host_fits_makes_no_row() {
        let env = Env::new();
        let boundary = env.host(ProtocolKind::Boundary, "boundary.corp");
        let pick: VaultPick = serde_json::from_value(json!({
            "provider": "fake", "itemId": "item-1", "itemName": "Front desk" }))
        .unwrap();
        let got = assign_body(
            &env.deps(),
            &[boundary.id.clone(), "gone".into()],
            None,
            Some(pick),
            &mut Changed::default(),
        )
        .unwrap();
        assert!(got.assigned.is_empty());
        assert_eq!(got.credential_id, None);
        let reasons: Vec<SkipReason> = got.skipped.iter().map(|s| s.reason).collect();
        assert_eq!(reasons, [SkipReason::DoesNotFit, SkipReason::Missing]);
        assert!(env.store.list_credentials().unwrap().is_empty());
    }

    // ---- password manager items --------------------------------------------------

    #[test]
    fn vault_pick_finds_the_existing_row() {
        let env = Env::new();
        let existing = env.vault_row("item-1");
        let host = env.host(ProtocolKind::Rdp, "srv01.corp");
        let (host, credential_id, _) = saved(save(
            &env,
            request(
                &host,
                plan(
                    json!({ "source": "vaultItem", "provider": "fake", "itemId": "item-1",
                    "itemName": "Front desk" }),
                ),
            ),
        ));
        assert_eq!(credential_id.as_deref(), Some(existing.as_str()));
        assert_eq!(host.credential_id.as_deref(), Some(existing.as_str()));
        assert_eq!(env.store.list_credentials().unwrap().len(), 1);
    }

    /// The picker's targets only fill a display cache, and a target the
    /// webview sends back with a user in it is stored without one.
    #[test]
    fn vault_pick_with_targets_fills_the_cache_sanitized() {
        let env = Env::new();
        let host = env.host(ProtocolKind::Rdp, "srv01.corp");
        let (_, credential_id, _) = saved(save(
            &env,
            request(
                &host,
                plan(
                    json!({ "source": "vaultItem", "provider": "fake", "itemId": "item-1",
                    "itemName": "Front desk", "username": "alice",
                    "targets": [
                        { "scheme": "rdp", "address": "u@srv01.corp", "port": 3389 },
                        { "scheme": "rdp", "address": "u:S3cret-from-vault@srv01.corp", "port": 3389 },
                    ] }),
                ),
            ),
        ));
        let vault = env.row(&credential_id.unwrap()).vault.unwrap();
        assert_eq!(vault.uris, ["rdp://srv01.corp:3389"]);
        assert!(!vault.uris.iter().any(|u| u.contains('@')));
        assert_eq!(vault.username.as_deref(), Some("alice"));
        assert!(
            env.fake.calls().is_empty(),
            "a pick changes nothing in the vault"
        );
    }

    #[test]
    fn add_host_address_builds_the_uri_in_rust() {
        let env = Env::new();
        let host = env.host(ProtocolKind::Rdp, "SRV01.corp.");
        saved(save(
            &env,
            request(
                &host,
                plan(
                    json!({ "source": "vaultItem", "provider": "fake", "itemId": "item-1",
                    "update": { "addHostAddress": true } }),
                ),
            ),
        ));
        let updated = env.fake.updated.lock().unwrap().clone();
        assert_eq!(updated.len(), 1);
        assert_eq!(updated[0].uris, ["rdp://srv01.corp:3389"]);
        assert_eq!(updated[0].password, None);

        let other = env.host(ProtocolKind::Ssh, "box");
        saved(save(
            &env,
            request(
                &other,
                plan(
                    json!({ "source": "newVaultItem", "provider": "fake", "itemName": "Box",
                    "login": { "userName": "root",
                        "password": { "action": "set", "value": TYPED } } }),
                ),
            ),
        ));
        let created = env.fake.created.lock().unwrap().clone();
        assert_eq!(created[0].uris, ["ssh://box:22"]);
        assert_eq!(created[0].password.as_deref(), Some(TYPED));
    }

    #[test]
    fn vault_failure_changes_nothing_local() {
        let env = Env::new();
        let host = env.host(ProtocolKind::Rdp, "srv01.corp");
        env.keep_own(&host, legacy_rdp());
        env.fake
            .fail_create
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let e = failed(save(
            &env,
            request(
                &host,
                plan(json!({ "source": "newVaultItem", "provider": "fake",
                    "itemName": "Front desk", "copyFromHost": true })),
            ),
        ));
        assert_eq!((e.stage, e.code.as_str()), (Stage::Vault, "timeout"));
        assert!(e.marker.is_some());
        assert_eq!(e.created_item_id, None);
        assert!(env.store.list_credentials().unwrap().is_empty());
        assert_eq!(env.reload(&host).credential_id, None);
        assert_eq!(env.own(&host).rdp_password.as_deref(), Some(KEPT));
    }

    #[test]
    fn create_error_carries_the_marker() {
        let env = Env::new();
        let host = env.host(ProtocolKind::Rdp, "srv01.corp");
        env.fake
            .fail_after_making
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let e = failed(save(
            &env,
            request(
                &host,
                plan(
                    json!({ "source": "newVaultItem", "provider": "fake", "itemName": "Front desk",
                    "login": { "userName": "alice",
                        "password": { "action": "set", "value": TYPED } } }),
                ),
            ),
        ));
        let made = env.fake.created.lock().unwrap()[0].clone();
        assert_eq!(e.marker, made.marker);
    }

    /// The create above timed out after making the item. Resent with its
    /// marker, the item is found and linked, not made twice.
    #[test]
    fn resend_with_marker_finds_the_item_and_does_not_create() {
        let env = Env::new();
        let host = env.host(ProtocolKind::Rdp, "srv01.corp");
        env.fake
            .fail_after_making
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let new_item = |marker: Option<String>| {
            plan(
                json!({ "source": "newVaultItem", "provider": "fake", "itemName": "Front desk",
                "marker": marker,
                "login": { "userName": "alice",
                    "password": { "action": "set", "value": TYPED } } }),
            )
        };
        let e = failed(save(&env, request(&host, new_item(None))));
        let marker = e.marker.clone().unwrap();
        let (host, credential_id, warnings) =
            saved(save(&env, request(&host, new_item(Some(marker.clone())))));
        assert_eq!(warnings, ["reconciled"]);
        assert_eq!(env.fake.created.lock().unwrap().len(), 1);
        let id = credential_id.unwrap();
        assert_eq!(id, marker, "the row is the one the item names");
        assert_eq!(host.credential_id.as_deref(), Some(id.as_str()));
        assert_eq!(env.row(&id).vault.unwrap().item_id, "item-100");
    }

    #[test]
    fn db_failure_after_create_returns_the_item_id() {
        let env = Env::new();
        let host = env.host(ProtocolKind::Rdp, "srv01.corp");
        // A group that is not there: the database refuses the host.
        let broken = HostProfile {
            group_id: Some("no-such-group".into()),
            ..host.clone()
        };
        let e = failed(save(
            &env,
            request(
                &broken,
                plan(
                    json!({ "source": "newVaultItem", "provider": "fake", "itemName": "Front desk",
                    "login": { "userName": "alice",
                        "password": { "action": "set", "value": TYPED } } }),
                ),
            ),
        ));
        assert_eq!(e.stage, Stage::Database);
        assert_eq!(e.created_item_id.as_deref(), Some("item-100"));
        assert!(e.marker.is_some());
    }

    #[test]
    fn resend_with_created_item_id_skips_the_vault() {
        let env = Env::new();
        let host = env.host(ProtocolKind::Rdp, "srv01.corp");
        let (_, credential_id, _) = saved(save(
            &env,
            request(
                &host,
                plan(
                    json!({ "source": "newVaultItem", "provider": "fake", "itemName": "Front desk",
                    "marker": "m-1", "createdItemId": "item-7",
                    "login": { "userName": "alice" } }),
                ),
            ),
        ));
        assert!(env.fake.calls().is_empty());
        let id = credential_id.unwrap();
        assert_eq!(id, "m-1");
        assert_eq!(env.row(&id).vault.unwrap().item_id, "item-7");
    }

    // ---- moving and copying -----------------------------------------------------

    fn move_to(
        env: &Env,
        id: &str,
        target: serde_json::Value,
        password: Option<Choice>,
        user: Option<Choice>,
    ) -> Result<MoveOutcome, SignInError> {
        move_login_body(
            &env.deps(),
            id,
            "fake",
            serde_json::from_value(target).unwrap(),
            password,
            user,
            None,
            &mut Changed::default(),
        )
    }

    #[test]
    fn move_creates_then_points_then_deletes_last() {
        let env = Env::new();
        let host = env.host(ProtocolKind::Rdp, "srv01.corp");
        let id = env.shared("Office admin", Some("CORP\\admin"), KEPT);
        env.point(&host, &id);
        let got = move_to(
            &env,
            &id,
            json!({ "create": { "itemName": "Office admin" } }),
            None,
            None,
        )
        .unwrap();
        let MoveOutcome::Moved { item_id, .. } = got else {
            panic!("not moved: {got:?}")
        };
        let made = env.fake.created.lock().unwrap()[0].clone();
        assert_eq!(made.name.as_deref(), Some("Office admin"));
        assert_eq!(made.password.as_deref(), Some(KEPT));
        assert_eq!(made.username.as_deref(), Some("CORP\\admin"));
        assert_eq!(made.uris, ["rdp://srv01.corp:3389"]);
        assert!(made.marker.is_some_and(|m| !m.is_empty() && m != id));
        let row = env.row(&id);
        assert_eq!(row.vault.unwrap().item_id, item_id);
        assert_eq!((row.username, row.has_secret), (None, false));
        assert_eq!(env.secret_of(&id), None);
        assert_eq!(
            env.reload(&host).credential_id.as_deref(),
            Some(id.as_str()),
            "every host follows the row"
        );
    }

    /// Another saved login already names the item: refused before the
    /// item's login is read, with that login's name, and nothing written.
    #[test]
    fn move_into_an_item_another_login_names_is_refused() {
        let env = Env::new();
        env.vault_row("item-1");
        let id = env.shared("Office admin", Some("alice"), KEPT);
        let e = failed(move_to(
            &env,
            &id,
            json!({ "itemId": "item-1" }),
            Some(Choice::KeepItem),
            Some(Choice::KeepItem),
        ));
        assert_eq!((e.stage, e.code.as_str()), (Stage::Validate, "invalid"));
        assert!(e.message.contains("\"Front desk\""), "{}", e.message);
        assert!(!env.fake.calls().iter().any(|c| c.starts_with("login:")));
        assert!(env.fake.updated.lock().unwrap().is_empty());
        assert_eq!(env.row(&id).vault, None);
        assert_eq!(env.secret_of(&id).as_deref(), Some(KEPT));
    }

    #[test]
    fn move_existing_item_with_different_password_needs_a_choice_and_writes_nothing() {
        let env = Env::new();
        let id = env.shared("Office admin", Some("alice"), KEPT);
        let got = move_to(&env, &id, json!({ "itemId": "item-1" }), None, None).unwrap();
        let MoveOutcome::NeedsChoice(choice) = got else {
            panic!("no choice asked: {got:?}")
        };
        assert!(choice.password_differs);
        assert!(!choice.user_name_differs);
        assert!(env.fake.updated.lock().unwrap().is_empty());
        assert_eq!(env.row(&id).vault, None);
        assert_eq!(env.secret_of(&id).as_deref(), Some(KEPT));
    }

    /// The same through the editor's Save: nothing anywhere, the host
    /// included.
    #[test]
    fn move_needs_choice_writes_nothing_anywhere() {
        let env = Env::new();
        let host = env.host(ProtocolKind::Rdp, "srv01.corp");
        let id = env.shared("Office admin", Some("alice"), KEPT);
        let renamed = HostProfile {
            friendly_name: "renamed".into(),
            ..host.clone()
        };
        let got = save(
            &env,
            request(
                &renamed,
                plan(
                    json!({ "source": "moveCredential", "credentialId": id, "provider": "fake",
                    "target": { "itemId": "item-1" } }),
                ),
            ),
        )
        .unwrap();
        assert!(matches!(got, SaveOutcome::NeedsChoice(_)), "{got:?}");
        assert_eq!(env.reload(&host).friendly_name, "srv01.corp");
        assert_eq!(env.row(&id).vault, None);
    }

    /// The host's own keychain write fails after the item was made and the
    /// row moved: the error is still reported, but only after the moved
    /// login's old secret is gone, and it names the item made so a resend
    /// links it rather than making another.
    #[test]
    fn a_keychain_error_after_a_move_still_removes_the_old_secret() {
        let env = Env::new();
        let host = env.host(ProtocolKind::Rdp, "srv01.corp");
        let id = env.shared("Office admin", Some("alice"), KEPT);
        env.point(&host, &id);
        let too_big = "x".repeat(vnc_store::MAX_CREDENTIAL_BLOB + 1);
        let e = failed(save(
            &env,
            SaveRequest {
                gateway_password: change(json!({ "action": "set", "value": too_big })),
                ..request(
                    &host,
                    plan(
                        json!({ "source": "moveCredential", "credentialId": id, "provider": "fake",
                        "target": { "create": { "itemName": "Office admin" } } }),
                    ),
                )
            },
        ));
        assert_eq!((e.stage, e.code.as_str()), (Stage::Keychain, "too-large"));
        assert_eq!(serde_json::to_value(&e).unwrap()["hostSaved"], json!(true));
        let made = env.fake.created.lock().unwrap().clone();
        assert_eq!(made.len(), 1);
        assert_eq!(e.created_item_id.as_deref(), Some(made[0].item.as_str()));
        assert_eq!(e.marker, made[0].marker);
        assert!(env.row(&id).vault.is_some(), "the move stands");
        assert_eq!(env.secret_of(&id), None, "the old secret went anyway");
    }

    #[test]
    fn move_with_keep_item_only_adds_uris() {
        let env = Env::new();
        let host = env.host(ProtocolKind::Rdp, "srv01.corp");
        let id = env.shared("Office admin", Some("bob"), KEPT);
        env.point(&host, &id);
        let got = move_to(
            &env,
            &id,
            json!({ "itemId": "item-1" }),
            Some(Choice::KeepItem),
            Some(Choice::KeepItem),
        )
        .unwrap();
        assert!(matches!(got, MoveOutcome::Moved { .. }), "{got:?}");
        let updated = env.fake.updated.lock().unwrap().clone();
        assert_eq!(updated.len(), 1);
        assert_eq!(
            (updated[0].username.clone(), updated[0].password.clone()),
            (None, None)
        );
        assert_eq!(updated[0].uris, ["rdp://srv01.corp:3389"]);
        let vault = env.row(&id).vault.unwrap();
        assert_eq!(
            vault.username.as_deref(),
            Some("alice"),
            "the item's user name stays"
        );
    }

    #[test]
    fn move_user_name_choice_replaces_the_item_user() {
        let env = Env::new();
        let id = env.shared("Office admin", Some("bob"), VAULT_PASSWORD);
        let got = move_to(
            &env,
            &id,
            json!({ "itemId": "item-1" }),
            None,
            Some(Choice::ReplaceWithDeskvnc),
        )
        .unwrap();
        assert!(matches!(got, MoveOutcome::Moved { .. }), "{got:?}");
        let updated = env.fake.updated.lock().unwrap().clone();
        assert_eq!(updated[0].username.as_deref(), Some("bob"));
        assert_eq!(updated[0].password, None, "the passwords were the same");
        assert_eq!(env.row(&id).vault.unwrap().username.as_deref(), Some("bob"));
    }

    #[test]
    fn move_refuses_when_the_store_is_locked() {
        let env = Env::locked();
        let row = CredentialProfile {
            name: "Office admin".into(),
            has_secret: true,
            ..CredentialProfile::default()
        };
        env.store.save_credential(&row).unwrap();
        let e = failed(move_to(
            &env,
            &row.id,
            json!({ "create": { "itemName": "Office admin" } }),
            None,
            None,
        ));
        assert_eq!(e.code, "store-locked");
        assert_eq!(e.message, MOVE_WHILE_LOCKED);
        assert!(env.fake.calls().is_empty());
    }

    #[test]
    fn move_into_hidden_item_is_refused_before_reading_the_password() {
        let env = Env::new();
        let id = env.shared("Office admin", Some("alice"), KEPT);
        env.fake.describe_as(|d| d.hide_passwords = true);
        let e = failed(move_to(
            &env,
            &id,
            json!({ "itemId": "item-1" }),
            None,
            None,
        ));
        assert_eq!(e.code, "password-hidden");
        assert_eq!(
            e.message,
            "Fake hides this item's password from you, so DeskVNC cannot move a login into it."
        );
        assert!(!env.fake.calls().iter().any(|c| c.starts_with("login:")));
    }

    #[test]
    fn move_into_read_only_item_is_refused() {
        let env = Env::new();
        let id = env.shared("Office admin", Some("alice"), KEPT);
        env.fake.describe_as(|d| d.read_only = true);
        let e = failed(move_to(
            &env,
            &id,
            json!({ "itemId": "item-1" }),
            None,
            None,
        ));
        assert_eq!(e.code, "no-edit-permission");
        assert!(env.fake.updated.lock().unwrap().is_empty());
    }

    #[test]
    fn move_credential_plan_saves_host_and_moves_in_one_save() {
        let env = Env::new();
        let host = env.host(ProtocolKind::Rdp, "srv01.corp");
        let id = env.shared("Office admin", Some("admin"), KEPT);
        env.point(&host, &id);
        let renamed = HostProfile {
            friendly_name: "renamed".into(),
            ..env.reload(&host)
        };
        let (saved_host, credential_id, _) = saved(save(
            &env,
            request(
                &renamed,
                plan(
                    json!({ "source": "moveCredential", "credentialId": id, "provider": "fake",
                    "target": { "create": { "itemName": "Office admin" } } }),
                ),
            ),
        ));
        assert_eq!(credential_id.as_deref(), Some(id.as_str()));
        assert_eq!(saved_host.friendly_name, "renamed");
        assert!(env.row(&id).vault.is_some());
        assert_eq!(env.secret_of(&id), None);
    }

    /// A move whose create timed out after making the item links that item
    /// when tried again with the marker the error reported.
    #[test]
    fn move_retry_links_the_item_made_before() {
        let env = Env::new();
        let id = env.shared("Office admin", Some("admin"), KEPT);
        env.fake
            .fail_after_making
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let target = json!({ "create": { "itemName": "Office admin" } });
        let e = failed(move_to(&env, &id, target.clone(), None, None));
        let marker = e.marker.clone().unwrap();
        assert_ne!(marker, id, "a fresh marker, not the row id");
        assert_eq!(
            env.secret_of(&id).as_deref(),
            Some(KEPT),
            "nothing local yet"
        );
        let got = move_login_body(
            &env.deps(),
            &id,
            "fake",
            serde_json::from_value(target).unwrap(),
            None,
            None,
            Some(marker),
            &mut Changed::default(),
        )
        .unwrap();
        let MoveOutcome::Moved {
            warnings, item_id, ..
        } = got
        else {
            panic!("not moved: {got:?}")
        };
        assert_eq!(warnings, ["reconciled"]);
        assert_eq!(item_id, "item-100");
        assert_eq!(env.fake.created.lock().unwrap().len(), 1);
    }

    /// Moved, copied back, then moved again: the second move makes a new
    /// item rather than relinking the first by the row id it still has.
    #[test]
    fn a_second_move_after_a_copy_back_makes_a_new_item() {
        let env = Env::new();
        let id = env.shared("Office admin", Some("alice"), VAULT_PASSWORD);
        let target = json!({ "create": { "itemName": "Office admin" } });
        let first = move_to(&env, &id, target.clone(), None, None).unwrap();
        copy_login_body(&env.deps(), &id, &mut Changed::default()).unwrap();
        assert!(env.row(&id).vault.is_none());
        let second = move_to(&env, &id, target, None, None).unwrap();
        let (
            MoveOutcome::Moved { item_id: a, .. },
            MoveOutcome::Moved {
                item_id: b,
                warnings,
                ..
            },
        ) = (first, second)
        else {
            panic!("not moved")
        };
        assert_ne!(a, b);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(env.fake.created.lock().unwrap().len(), 2);
    }

    #[test]
    fn copy_writes_the_keychain_before_the_row() {
        let env = Env::new();
        let id = env.vault_row("item-1");
        copy_login_body(&env.deps(), &id, &mut Changed::default()).unwrap();
        assert_eq!(env.secret_of(&id).as_deref(), Some(VAULT_PASSWORD));
        let row = env.row(&id);
        assert_eq!(row.vault, None);
        assert_eq!(row.username.as_deref(), Some("alice"));
        assert!(row.has_secret);

        // Locked: refused before the item is read, and the row stays.
        let locked = Env::locked();
        let id = locked.vault_row("item-1");
        let e = failed(copy_login_body(
            &locked.deps(),
            &id,
            &mut Changed::default(),
        ));
        assert_eq!(e.code, "store-locked");
        assert!(locked.row(&id).vault.is_some());
        assert!(!locked.fake.calls().iter().any(|c| c.starts_with("login:")));
    }

    #[test]
    fn copy_from_hidden_item_is_refused() {
        let env = Env::new();
        let id = env.vault_row("item-1");
        env.fake.describe_as(|d| d.hide_passwords = true);
        let e = failed(copy_login_body(&env.deps(), &id, &mut Changed::default()));
        assert_eq!(e.code, "password-hidden");
        assert_eq!(
            e.message,
            "Fake hides this item's password from you, so DeskVNC cannot copy it."
        );
        assert!(!env.fake.calls().iter().any(|c| c.starts_with("login:")));
        assert!(env.row(&id).vault.is_some());
    }

    /// The item is read through the provider, whose own describe syncs first
    /// when the last sync is old (`describe_syncs_when_stale` in
    /// `vnc_store`); here, the cache follows what it answers.
    #[test]
    fn describe_refreshes_the_cache() {
        let env = Env::new();
        let id = env.vault_row("item-1");
        env.fake.describe_as(|d| {
            d.username = Some("CORP\\alice".into());
            d.uris = vec!["rdp://srv01.corp:3389".into()];
        });
        let mut changed = Changed::default();
        let desc = describe_body(&env.deps(), "fake", "item-1", Some(&id), &mut changed).unwrap();
        assert_eq!(desc.username.as_deref(), Some("CORP\\alice"));
        let vault = env.row(&id).vault.unwrap();
        assert_eq!(vault.username.as_deref(), Some("CORP\\alice"));
        assert_eq!(vault.uris, ["rdp://srv01.corp:3389"]);
        assert_eq!(changed.credential_ids, [id]);
    }

    // ---- the prompt's view ---------------------------------------------------------

    #[test]
    fn sign_in_target_reports_kind_and_flags() {
        let env = Env::new();
        let own = env.host(ProtocolKind::Rdp, "own.corp");
        let got = sign_in_target_body(&env.deps(), Some(&own.id));
        assert_eq!(got.kind, TargetKind::Own);
        assert_eq!(sign_in_target_body(&env.deps(), None).kind, TargetKind::Own);

        let shared = env.host(ProtocolKind::Rdp, "shared.corp");
        let other = env.host(ProtocolKind::Rdp, "other.corp");
        let id = env.shared("Office admin", Some("admin"), KEPT);
        env.point(&shared, &id);
        env.point(&other, &id);
        let got = sign_in_target_body(&env.deps(), Some(&shared.id));
        assert_eq!(got.kind, TargetKind::Shared);
        assert_eq!(got.host_count, 2);
        assert_eq!(got.user_name.as_deref(), Some("admin"));
        assert_eq!(got.credential_id.as_deref(), Some(id.as_str()));

        let vaulted = env.host(ProtocolKind::Rdp, "vault.corp");
        let item = env.vault_row("item-1");
        env.point(&vaulted, &item);
        env.fake.describe_as(|d| {
            d.read_only = true;
            d.organization = Some(vnc_store::NamedRef {
                id: "org-1".into(),
                name: Some("Acme".into()),
            });
        });
        let got = sign_in_target_body(&env.deps(), Some(&vaulted.id));
        assert_eq!(got.kind, TargetKind::Vault);
        assert_eq!(got.provider.as_deref(), Some("fake"));
        assert_eq!(got.organization.as_deref(), Some("Acme"));
        assert!(got.read_only);
        assert!(!got.password_hidden);
        assert_eq!(got.state, Some(ItemState::Usable));
    }

    // ---- the zero password invariant -------------------------------------------------

    /// No answer of any command here, error or not, and no
    /// `typed-login-not-saved` payload, carries a password: not one read
    /// from the vault, not one read from the keychain, not one typed.
    #[test]
    fn no_response_or_error_carries_a_password() {
        let env = Env::new();
        let mut out: Vec<String> = Vec::new();
        let mut keep = |v: serde_json::Result<String>| out.push(v.unwrap());

        let host = env.host(ProtocolKind::Rdp, "srv01.corp");
        env.keep_own(&host, legacy_rdp());
        let id = env.shared("Office admin", Some("alice"), KEPT);
        env.point(&host, &id);
        env.fake.describe_as(|d| {
            d.targets = VaultTarget::parse("rdp://u:S3cret-from-vault@srv01")
                .into_iter()
                .collect();
            d.uris = d.targets.iter().map(VaultTarget::to_uri).collect();
        });

        // needsChoice: the passwords differ, and only that is said.
        let needs = move_to(&env, &id, json!({ "itemId": "item-1" }), None, None).unwrap();
        keep(serde_json::to_string(&needs));
        // A refusal after the item was read.
        env.fake.describe_as(|d| d.hide_passwords = true);
        keep(serde_json::to_string(&failed(move_to(
            &env,
            &id,
            json!({ "itemId": "item-1" }),
            None,
            None,
        ))));
        *env.fake.description.lock().unwrap() = None;
        // A save with a typed password, and its error on a locked store.
        keep(serde_json::to_string(
            &save(
                &env,
                request(
                    &host,
                    plan(json!({ "source": "host", "login": {
                        "password": { "action": "set", "value": TYPED } } })),
                ),
            )
            .unwrap(),
        ));
        let locked = Env::locked();
        let locked_host = locked.host(ProtocolKind::Rdp, "srv01.corp");
        keep(serde_json::to_string(&failed(save(
            &locked,
            request(
                &locked_host,
                plan(
                    json!({ "source": "newCredential", "name": "x", "kind": "password",
                    "login": { "password": { "action": "set", "value": TYPED } } }),
                ),
            ),
        ))));
        // Describe, destinations, the prompt's view, copy.
        keep(serde_json::to_string(
            &describe_body(&env.deps(), "fake", "item-1", None, &mut Changed::default()).unwrap(),
        ));
        keep(serde_json::to_string(&failed(describe_body(
            &env.deps(),
            "nope",
            "item-1",
            None,
            &mut Changed::default(),
        ))));
        keep(serde_json::to_string(&env.fake.destinations().unwrap()));
        keep(serde_json::to_string(&sign_in_target_body(
            &env.deps(),
            Some(&host.id),
        )));
        let item = env.vault_row("item-1");
        keep(serde_json::to_string(
            &copy_login_body(&env.deps(), &item, &mut Changed::default()).unwrap(),
        ));
        // A failed typed save, as the prompt's windows hear it.
        let refused = Error::ProviderFailed {
            provider: "Fake".into(),
            code: ProviderCode::NoEditPermission,
            message: "Fake lets you view this item but not change it".into(),
        };
        keep(serde_json::to_string(&TypedLoginNotSaved {
            session_id: "s1".into(),
            host_id: host.id.clone(),
            code: provider_code_name(&refused),
            message: refused.to_string(),
        }));

        for json in &out {
            for secret in [VAULT_PASSWORD, KEPT, TYPED] {
                assert!(!json.contains(secret), "{secret} in {json}");
            }
        }
    }

    // ---- the Logins screen ----------------------------------------------------------

    fn save_saved(
        env: &Env,
        row: CredentialProfile,
        changes: SavedChanges,
    ) -> Result<CredentialProfile, SignInError> {
        save_saved_body(&env.deps(), row, changes, &mut Changed::default())
    }

    fn login(value: serde_json::Value) -> Option<LoginInput> {
        Some(serde_json::from_value(value).unwrap())
    }

    #[test]
    fn saved_login_writes_the_secret_before_the_row() {
        let locked = Env::locked();
        let row = CredentialProfile {
            name: "Office admin".into(),
            ..CredentialProfile::default()
        };
        let e = failed(save_saved(
            &locked,
            row,
            SavedChanges {
                login: login(json!({ "userName": "CORP\\admin",
                    "password": { "action": "set", "value": TYPED } })),
                ..SavedChanges::default()
            },
        ));
        assert_eq!(e.code, "store-locked");
        assert!(locked.store.list_credentials().unwrap().is_empty());

        let env = Env::new();
        let id = env.shared("Office admin", Some("admin"), KEPT);
        env.store
            .save_credential(&CredentialProfile {
                domain: Some("CORP".into()),
                ..env.row(&id)
            })
            .unwrap();
        let saved = save_saved(
            &env,
            env.row(&id),
            SavedChanges {
                login: login(json!({ "password": { "action": "set", "value": TYPED } })),
                ..SavedChanges::default()
            },
        )
        .unwrap();
        assert_eq!(
            (saved.username.as_deref(), saved.domain.as_deref()),
            (Some("admin"), Some("CORP")),
            "a kept user name keeps its legacy domain"
        );
        assert_eq!(env.secret_of(&id).as_deref(), Some(TYPED));
        let renamed = save_saved(
            &env,
            env.row(&id),
            SavedChanges {
                login: login(json!({ "userName": "CORP\\ops" })),
                ..SavedChanges::default()
            },
        )
        .unwrap();
        assert_eq!(
            (renamed.username.as_deref(), renamed.domain),
            (Some("CORP\\ops"), None),
            "a new user name is stored whole"
        );
    }

    #[test]
    fn saved_row_with_a_secret_is_moved_not_repointed() {
        let env = Env::new();
        let id = env.shared("Office admin", Some("admin"), KEPT);
        let repointed = CredentialProfile {
            vault: Some(VaultRef {
                provider: "fake".into(),
                item_id: "item-1".into(),
                ..Default::default()
            }),
            ..env.row(&id)
        };
        let e = failed(save_saved(&env, repointed, SavedChanges::default()));
        assert_eq!(e.message, MOVE_INSTEAD);
        assert_eq!(env.row(&id).vault, None);
        assert_eq!(env.secret_of(&id).as_deref(), Some(KEPT));
    }

    #[test]
    fn saved_vault_update_changes_the_item_then_the_row() {
        let env = Env::new();
        let id = env.vault_row("item-1");
        let update = |value: serde_json::Value| SavedChanges {
            vault_update: Some(serde_json::from_value(value).unwrap()),
            ..SavedChanges::default()
        };
        let e = failed(save_saved(
            &env,
            env.row(&id),
            update(json!({ "addHostAddress": true })),
        ));
        assert_eq!(e.code, "invalid");
        assert!(env.fake.calls().is_empty());

        let saved = save_saved(
            &env,
            env.row(&id),
            update(json!({ "userName": "CORP\\bob",
                "password": { "action": "set", "value": TYPED } })),
        )
        .unwrap();
        let updated = env.fake.updated.lock().unwrap().clone();
        assert_eq!(updated[0].username.as_deref(), Some("CORP\\bob"));
        assert_eq!(updated[0].password.as_deref(), Some(TYPED));
        assert!(updated[0].uris.is_empty());
        assert_eq!(saved.vault.unwrap().username.as_deref(), Some("CORP\\bob"));
        assert!(!saved.has_secret);
        assert_eq!(
            env.secret_of(&id),
            None,
            "nothing of the password in DeskVNC"
        );
    }

    #[test]
    fn saved_new_vault_row_finds_the_existing_one() {
        let env = Env::new();
        let id = env.vault_row("item-1");
        let again = CredentialProfile {
            name: "Another".into(),
            vault: Some(VaultRef {
                provider: "fake".into(),
                item_id: "item-1".into(),
                ..Default::default()
            }),
            ..CredentialProfile::default()
        };
        let saved = save_saved(&env, again.clone(), SavedChanges::default()).unwrap();
        assert_eq!(saved.id, id);
        assert_eq!(env.store.list_credentials().unwrap().len(), 1);

        // The same with a change to the item: the item is changed and the
        // row it already has follows.
        let saved = save_saved(
            &env,
            CredentialProfile {
                id: "fresh".into(),
                ..again
            },
            SavedChanges {
                vault_update: Some(
                    serde_json::from_value(json!({ "userName": "CORP\\bob" })).unwrap(),
                ),
                ..SavedChanges::default()
            },
        )
        .unwrap();
        assert_eq!(saved.id, id);
        assert_eq!(saved.name, "Front desk", "the row it already has");
        assert_eq!(
            saved.vault.and_then(|v| v.username).as_deref(),
            Some("CORP\\bob")
        );
        assert_eq!(env.fake.updated.lock().unwrap().len(), 1);
        assert_eq!(env.store.list_credentials().unwrap().len(), 1);
    }

    #[test]
    fn a_secret_never_prints() {
        let change = change(json!({ "action": "set", "value": TYPED }));
        assert!(!format!("{change:?}").contains(TYPED));
        // An empty box is a clear, never a saved empty password.
        let mut empty = super::SecretChange::Set {
            value: Secret(String::new()),
        };
        assert!(empty.take().is_clear());
    }

    // ---- the webview's shapes ------------------------------------------------------

    // Arguments Tauri cannot read reject with its own string, not a
    // `SignInError`, and only at run time. These fixtures are written as
    // the types in `ui/src/lib/types.ts` declare them, every field present,
    // so a rename on one side fails here instead.

    fn ts_login() -> serde_json::Value {
        json!({ "userName": "CORP\\alice", "password": { "action": "set", "value": TYPED },
            "keyPath": null, "passphrase": { "action": "keep" }, "vncSlot": "account" })
    }

    fn ts_destination() -> serde_json::Value {
        json!({ "organizationId": "org-1", "collectionIds": ["col-1"], "folderId": null })
    }

    #[test]
    fn every_sign_in_plan_reads_as_the_webview_sends_it() {
        let plans = [
            json!({ "source": "keep" }),
            json!({ "source": "host", "login": ts_login() }),
            json!({ "source": "credential", "credentialId": "c-1", "edit": null }),
            json!({ "source": "credential", "credentialId": "c-1",
                "edit": { "name": null, "login": ts_login() } }),
            json!({ "source": "newCredential", "name": "Office admin", "kind": "password",
                "login": ts_login(), "copyFromHost": false }),
            json!({ "source": "vaultItem", "provider": "bitwarden", "itemId": "item-1",
                "itemName": null, "username": null,
                "targets": [{ "scheme": "rdp", "address": "srv01.corp", "port": 3389 }],
                "update": { "userName": null, "password": { "action": "keep" },
                    "addHostAddress": true, "expectedRevision": "rev-1" } }),
            json!({ "source": "newVaultItem", "provider": "bitwarden", "itemName": "Front desk",
                "destination": ts_destination(),
                "login": { "userName": null, "password": { "action": "keep" } },
                "addHostAddress": true, "copyFromHost": true, "marker": null,
                "createdItemId": null }),
            json!({ "source": "moveCredential", "credentialId": "c-1", "provider": "bitwarden",
                "target": { "create": { "itemName": "Office admin",
                    "destination": ts_destination() } },
                "passwordChoice": null, "userNameChoice": "replaceWithDeskvnc",
                "marker": "m-1" }),
            json!({ "source": "moveCredential", "credentialId": "c-1", "provider": "bitwarden",
                "target": { "itemId": "item-1" }, "passwordChoice": "keepItem",
                "userNameChoice": null, "marker": null }),
        ];
        for value in plans {
            let got: Result<SignInPlan, _> = serde_json::from_value(value.clone());
            assert!(got.is_ok(), "{value}: {:?}", got.err());
        }

        let SignInPlan::NewVaultItem {
            destination,
            login,
            copy_from_host,
            ..
        } = plan(json!({ "source": "newVaultItem", "provider": "bitwarden",
            "itemName": "Front desk", "destination": ts_destination(),
            "login": { "userName": null, "password": { "action": "keep" } },
            "addHostAddress": false, "copyFromHost": true, "marker": null,
            "createdItemId": null }))
        else {
            panic!("not a newVaultItem")
        };
        assert!(copy_from_host);
        assert!(login.password.is_keep());
        assert_eq!(destination.organization_id.as_deref(), Some("org-1"));
        assert_eq!(destination.collection_ids, ["col-1"]);
        let SignInPlan::Credential {
            edit: Some(edit), ..
        } = plan(json!({ "source": "credential", "credentialId": "c-1",
            "edit": { "name": null, "login": ts_login() } }))
        else {
            panic!("not a credential edit")
        };
        assert!(edit.name.is_none());
        let login = edit.login.unwrap();
        assert_eq!(login.user_name.as_deref(), Some("CORP\\alice"));
        assert_eq!(login.vnc_slot, Some(VncSlot::Account));
    }

    #[test]
    fn both_move_targets_read_as_the_webview_sends_them() {
        let create: MoveTarget = serde_json::from_value(
            json!({ "create": { "itemName": "Office admin", "destination": ts_destination() } }),
        )
        .unwrap();
        assert!(
            matches!(&create, MoveTarget::Create { item_name, destination }
                if item_name == "Office admin" && destination.folder_id.is_none()),
            "{create:?}"
        );
        let existing: MoveTarget = serde_json::from_value(json!({ "itemId": "item-1" })).unwrap();
        assert!(
            matches!(&existing, MoveTarget::ItemId(id) if id == "item-1"),
            "{existing:?}"
        );
    }

    #[test]
    fn every_save_typed_login_reads_as_the_webview_sends_it() {
        use crate::state::SaveTypedLogin;
        for (value, want) in [
            ("none", SaveTypedLogin::None),
            ("host", SaveTypedLogin::Host),
            ("credential", SaveTypedLogin::Credential),
            ("vault", SaveTypedLogin::Vault),
        ] {
            assert_eq!(
                serde_json::from_value::<SaveTypedLogin>(json!(value)).unwrap(),
                want
            );
        }
    }

    /// The answers' keys, as `SaveOutcome`, `MoveLoginResult` and
    /// `AssignResult` in `types.ts` read them.
    #[test]
    fn answers_carry_the_keys_the_webview_reads() {
        fn keys(value: serde_json::Value) -> Vec<String> {
            let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
            keys.sort();
            keys
        }
        let choice = ChoiceNeeded {
            password_differs: true,
            user_name_differs: false,
            item_user_name: Some("alice".into()),
            login_user_name: None,
        };
        let saved = SaveOutcome::Saved {
            host: Box::new(HostProfile::default()),
            credential_id: None,
            created_item_id: None,
            warnings: Vec::new(),
        };
        assert_eq!(
            keys(serde_json::to_value(&saved).unwrap()),
            [
                "createdItemId",
                "credentialId",
                "host",
                "status",
                "warnings"
            ]
        );
        assert_eq!(serde_json::to_value(&saved).unwrap()["status"], "saved");
        let needs = serde_json::to_value(SaveOutcome::NeedsChoice(choice.clone())).unwrap();
        assert_eq!(
            keys(needs.clone()),
            [
                "itemUserName",
                "loginUserName",
                "passwordDiffers",
                "status",
                "userNameDiffers"
            ]
        );
        assert_eq!(needs["status"], "needsChoice");

        let moved = serde_json::to_value(MoveOutcome::Moved {
            credential_id: "c-1".into(),
            item_id: "item-1".into(),
            warnings: Vec::new(),
        })
        .unwrap();
        assert_eq!(
            keys(moved.clone()),
            ["credentialId", "itemId", "status", "warnings"]
        );
        assert_eq!(moved["status"], "moved");
        let needs = serde_json::to_value(MoveOutcome::NeedsChoice(choice)).unwrap();
        assert_eq!(needs["status"], "needsChoice");
        assert!(needs.get("passwordDiffers").is_some());

        let assigned = serde_json::to_value(AssignOutcome {
            assigned: Vec::new(),
            skipped: vec![Skipped {
                host_id: "h-1".into(),
                reason: SkipReason::DoesNotFit,
            }],
            credential_id: None,
        })
        .unwrap();
        assert_eq!(
            keys(assigned.clone()),
            ["assigned", "credentialId", "skipped"]
        );
        assert_eq!(
            assigned["skipped"][0],
            json!({ "hostId": "h-1", "reason": "does-not-fit" })
        );

        let error = SignInError::new(Stage::Vault, "timeout", "slow")
            .with_created(Some("item-1".into()), Some("m-1".into()));
        assert_eq!(
            keys(serde_json::to_value(&error).unwrap()),
            ["code", "createdItemId", "marker", "message", "stage"]
        );
    }
}
