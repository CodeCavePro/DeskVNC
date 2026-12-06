//! Password managers a saved credential can keep its login in.
//!
//! The keychain ([`crate::CredentialStore`]) is where DeskVNC keeps a secret
//! somebody typed into it. A provider is the other direction: the secret
//! already lives in a password manager, and a saved credential only says which
//! item it is ([`VaultRef`]). Nothing from the vault is written to the
//! profile database or to the keychain; the login is fetched when a session
//! connects and dropped when the handshake has it.
//!
//! One trait, [`SecretProvider`], and a [`ProviderRegistry`] that holds every
//! implementation this build ships:
//!
//! - [`Bitwarden`], through the official `bw` command line client.
//!
//! The list in Preferences, the picker in the credential editor and the stored
//! `provider` id are written against more than one provider, so adding one
//! is one file implementing the trait and one line in
//! [`ProviderRegistry::with_defaults`].
//!
//! All calls block (a provider usually runs a child process or talks to a
//! local agent). Callers on an async runtime wrap them in
//! `tokio::task::spawn_blocking`, like every other call into this crate.

mod bitwarden;

use std::sync::Arc;

use remote_core::ProtocolKind;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    normalize_address, CredentialKind, Error, HostProfile, Result, Store, StoredCredentials,
};

pub use bitwarden::{Bitwarden, BwOutput, BwRunner};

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

/// The most items one search hands to the webview, cut after ranking so a
/// login for the host being edited is never lost behind 50 others.
pub const MAX_RESULTS: usize = 50;

/// The most machines one item lists. An item with more login URIs than this
/// is not one machine's login anyway. Applied after ranking, so the URI that
/// matched is always among them.
pub const MAX_TARGETS: usize = 10;

/// Longest login URI read as a machine. Anything longer is not an address.
const MAX_URI_BYTES: usize = 512;

/// One machine a login item's URI names. Not a secret: an address, and the
/// port and scheme when the URI has them.
///
/// Deserialize is for display caches the webview sends back; such a target
/// is checked again with [`VaultTarget::checked`] before it is used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultTarget {
    /// Lower case, `"rdp"` or `"https"`; `None` when the URI had no `://`.
    pub scheme: Option<String>,
    /// The host as written (case kept), with no brackets and no user info.
    pub address: String,
    pub port: Option<u16>,
}

impl VaultTarget {
    /// Reads one login URI as the machine it names, or `None` when it names
    /// none: blank, with spaces in it, an app id (`androidapp://`,
    /// `iosapp://`), no host, or a port that is not a port.
    ///
    /// Also `None` whenever the URI cannot be read without guessing where a
    /// `user:password@` ends, so no part of a password can survive as a
    /// scheme, an address or a port (invariant 11): a text before `://` that
    /// is not an RFC 3986 scheme (`u:pw@h/?r=https://x`), an `@` past the
    /// first `/`, `?` or `#` (`rdp://admin:Pa:ss/w0rd@srv`, whose authority
    /// cannot be told apart from a password with a `/` in it), an address
    /// with a `:` that is not an IPv6 address, and an address with a bracket
    /// or any other character a host name cannot have.
    pub fn parse(uri: &str) -> Option<VaultTarget> {
        let uri = uri.trim();
        if uri.is_empty() || uri.len() > MAX_URI_BYTES || uri.contains(char::is_whitespace) {
            return None;
        }
        let (scheme, rest) = match uri.split_once("://") {
            Some((scheme, rest)) => {
                // No scheme-less fallback: text before `://` that is not a
                // scheme is most likely a user name and a password.
                if !is_scheme(scheme) {
                    return None;
                }
                let scheme = scheme.to_ascii_lowercase();
                if scheme == "androidapp" || scheme == "iosapp" {
                    return None;
                }
                (Some(scheme), rest)
            }
            None => (None, uri),
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        // An `@` past the authority may be the end of a password that has a
        // `/`, `?` or `#` in it; cut at that character, the rest of the
        // password would become the host. Dropping a rare `?email=a@b` is the
        // price.
        if rest[authority.len()..].contains('@') {
            return None;
        }
        let hostport = match authority.rfind('@') {
            Some(at) => &authority[at + 1..],
            None => authority,
        };
        let (address, port) = if let Some(inner) = hostport.strip_prefix('[') {
            let (address, after) = inner.split_once(']')?;
            let port = match after {
                "" => None,
                p => Some(p.strip_prefix(':')?),
            };
            (address, port)
        } else if hostport.matches(':').count() == 1 {
            let (address, port) = hostport.split_once(':')?;
            (address, Some(port))
        } else {
            // No colon, or a bare IPv6 address that cannot carry a port.
            (hostport, None)
        };
        let port = match port {
            Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => {
                Some(p.parse::<u16>().ok().filter(|p| *p != 0)?)
            }
            Some(_) => return None,
            None => None,
        };
        if address.is_empty() || address.contains(['[', ']', '@', '/', '?', '#']) {
            return None;
        }
        // A colon is only ever part of an IPv6 address. Anything else with
        // one is a user name and a password the cuts above left behind
        // (`admin:Pa:ss`), not a machine.
        if address.contains(':') && !is_ipv6(address) {
            return None;
        }
        Some(VaultTarget {
            scheme,
            address: address.to_string(),
            port,
        })
    }

    /// The target as a URI: `scheme://host[:port]`, or `host[:port]` with no
    /// scheme, an IPv6 address in brackets. The only way a URI string leaves
    /// Rust or reaches the database or a vault: an item's own URI may carry
    /// `user:password@`, a path or a query, and this has none of them.
    pub fn to_uri(&self) -> String {
        let host = if self.address.contains(':') {
            format!("[{}]", self.address)
        } else {
            self.address.clone()
        };
        let hostport = match self.port {
            Some(port) => format!("{host}:{port}"),
            None => host,
        };
        match &self.scheme {
            Some(scheme) => format!("{scheme}://{hostport}"),
            None => hostport,
        }
    }

    /// The target a host row names, for writing into a vault item: scheme
    /// by protocol, the normalized address with any `user@` or
    /// `user:password@` dropped, the port. None for a protocol that has no
    /// URI scheme (Boundary) and for an address [`checked`] refuses.
    ///
    /// [`checked`]: VaultTarget::checked
    pub fn for_host(protocol: ProtocolKind, address: &str, port: u16) -> Option<VaultTarget> {
        let scheme = match protocol {
            ProtocolKind::Rdp => "rdp",
            ProtocolKind::Ssh => "ssh",
            ProtocolKind::Vnc => "vnc",
            _ => return None,
        };
        let address = normalize_address(strip_brackets(strip_userinfo(address.trim())));
        VaultTarget {
            scheme: Some(scheme.to_string()),
            address,
            port: Some(port).filter(|p| *p != 0),
        }
        .checked()
    }

    /// This target with any `user@` or `user:password@` before its address
    /// dropped, when [`parse`] reads its URI back as exactly that; None
    /// otherwise. How a target from outside Rust (a display cache the
    /// webview sent back) is checked before it is used.
    ///
    /// The userinfo is dropped here rather than refused so that every
    /// caller gets it for free; it never reaches [`to_uri`]. Anything else
    /// that does not read back as itself (`srv01.corp]`, `srv:22`, a bracket
    /// left over from a userinfo cut) is refused, never rewritten into
    /// another machine.
    ///
    /// [`parse`]: VaultTarget::parse
    /// [`to_uri`]: VaultTarget::to_uri
    pub fn checked(&self) -> Option<VaultTarget> {
        let bare = VaultTarget {
            address: strip_userinfo(&self.address).to_string(),
            ..self.clone()
        };
        Self::parse(&bare.to_uri()).filter(|back| *back == bare)
    }

    /// Scheme, normalized address and port: two targets with the same key
    /// name the same machine the same way.
    fn key(&self) -> (Option<String>, String, Option<u16>) {
        (
            self.scheme.clone(),
            normalize_address(&self.address),
            self.port,
        )
    }

    /// Whether both name the same machine the same way: same scheme, same
    /// normalized address, same port.
    pub(crate) fn same_as(&self, other: &VaultTarget) -> bool {
        self.key() == other.key()
    }
}

/// The address after the last `@`: a user name, or a user name and a
/// password, typed in front of a host never names the machine.
fn strip_userinfo(address: &str) -> &str {
    address.rsplit('@').next().unwrap_or(address)
}

/// An RFC 3986 scheme: a letter, then letters, digits, `+`, `-` or `.`.
fn is_scheme(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// An IPv6 address, with or without a `%zone` suffix.
fn is_ipv6(address: &str) -> bool {
    let bare = address.split_once('%').map_or(address, |(a, _)| a);
    bare.parse::<std::net::Ipv6Addr>().is_ok()
}

fn strip_brackets(address: &str) -> &str {
    address
        .strip_prefix('[')
        .and_then(|a| a.strip_suffix(']'))
        .unwrap_or(address)
}

/// URIs as a display cache keeps them: each parsed and rendered again by
/// [`VaultTarget::to_uri`], the ones that do not parse dropped, duplicates
/// dropped, at most [`MAX_TARGETS`].
pub(crate) fn sanitize_uris(uris: &[String]) -> Vec<String> {
    let mut seen = Vec::new();
    let mut out = Vec::new();
    for uri in uris {
        let Some(target) = VaultTarget::parse(uri) else {
            continue;
        };
        let key = target.key();
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        out.push(target.to_uri());
        if out.len() == MAX_TARGETS {
            break;
        }
    }
    out
}

/// One login in a vault, as the picker shows it. Never carries the password,
/// so it is safe to hand to the webview.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultItem {
    pub id: String,
    pub name: String,
    pub username: Option<String>,
    /// Machines the item's login URIs name, deduplicated. Every one of them
    /// as the provider read the item; after [`rank_near`], at most
    /// [`MAX_TARGETS`] with the one that matched first.
    pub targets: Vec<VaultTarget>,
    /// Set by ranking: a target names the `near` host (rank 0 to 2).
    pub matches_host: bool,
    /// Set by ranking: the best [`host_rank`] of any target.
    pub match_rank: Option<u8>,
    /// Set by ranking: index into `targets` of the target that matched.
    pub matched_target: Option<usize>,
    /// How many usable, distinct targets the item has before `targets` is
    /// cut, so the picker can say how many more there are.
    pub uri_count: usize,
}

/// The host a search is for: the one being edited, so its logins come first.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultNear {
    pub address: String,
    #[serde(default)]
    pub port: Option<u16>,
    /// The host's protocol, lower case (`"rdp"`, `"ssh"`, `"vnc"`), so a URI
    /// for another protocol on the same machine ranks below one for this.
    #[serde(default)]
    pub scheme: Option<String>,
}

/// Whether a URI scheme is this protocol's. rdp: rdp. ssh: ssh, sftp. vnc:
/// vnc. Case-insensitive.
pub fn scheme_fits(uri_scheme: &str, protocol: &str) -> bool {
    let uri_scheme = uri_scheme.trim().to_ascii_lowercase();
    match protocol.trim().to_ascii_lowercase().as_str() {
        "rdp" => uri_scheme == "rdp",
        "ssh" => uri_scheme == "ssh" || uri_scheme == "sftp",
        "vnc" => uri_scheme == "vnc",
        _ => false,
    }
}

/// An IP literal, with or without brackets.
fn is_ip(host: &str) -> bool {
    strip_brackets(host).parse::<std::net::IpAddr>().is_ok()
}

/// One side is a single DNS label equal to the other side's first label:
/// `srv01` and `srv01.corp.example`. Both already normalized.
fn short_name_match(a: &str, b: &str) -> bool {
    let one_way = |short: &str, long: &str| {
        !short.contains('.')
            && long
                .split_once('.')
                .is_some_and(|(first, _)| first == short)
    };
    one_way(a, b) || one_way(b, a)
}

/// How well one item URI names the host. 0 same host and port (or the
/// host's port is unknown); 1 same host, the URI names no port; 2 same host
/// on another port, or for another protocol (`https://.../rdweb` on an RDP
/// host); 3 short name: one side is a single label equal to the other's
/// first DNS label. Never 3 when either side is an IP literal (`10` is not
/// `10.0.0.5`). None: another machine.
///
/// Rank 3 is a guess, so it is only ever offered: it never fills or changes
/// a host's Address.
pub fn host_rank(t: &VaultTarget, near: &VaultNear) -> Option<u8> {
    let a = normalize_address(strip_brackets(t.address.trim()));
    let b = normalize_address(strip_brackets(near.address.trim()));
    if a.is_empty() || b.is_empty() {
        return None;
    }
    if a != b {
        return (!is_ip(&a) && !is_ip(&b) && short_name_match(&a, &b)).then_some(3);
    }
    if let (Some(scheme), Some(protocol)) = (t.scheme.as_deref(), near.scheme.as_deref()) {
        if !scheme_fits(scheme, protocol) {
            return Some(2);
        }
    }
    Some(match (t.port, near.port) {
        (Some(a), Some(b)) if a == b => 0,
        (Some(_), None) => 0,
        (None, _) => 1,
        _ => 2,
    })
}

/// Search results with the `near` host's logins first, by [`host_rank`]
/// (0, 1, 2, then the short name matches of 3, then the rest), each group in
/// the order the provider gave. An item ranks by the best of all its
/// targets, and its targets are then cut to [`MAX_TARGETS`] with that one
/// first, so an item matched by its twelfth URI still shows the match.
/// `matches_host` is set for ranks 0 to 2. With `only_matches` items with no
/// rank are dropped. Cut to [`MAX_RESULTS`] last. With no `near` host the
/// targets and the list are only cut.
pub fn rank_near(
    items: Vec<VaultItem>,
    near: Option<&VaultNear>,
    only_matches: bool,
) -> Vec<VaultItem> {
    let mut ranked: Vec<(Option<u8>, VaultItem)> = items
        .into_iter()
        .map(|mut item| {
            // The first target with the best rank.
            let best = near.and_then(|near| {
                item.targets
                    .iter()
                    .enumerate()
                    .filter_map(|(i, t)| host_rank(t, near).map(|rank| (rank, i)))
                    .min()
            });
            item.uri_count = item.uri_count.max(item.targets.len());
            if let Some((_, i)) = best {
                let matched = item.targets.remove(i);
                item.targets.insert(0, matched);
            }
            item.targets.truncate(MAX_TARGETS);
            let rank = best.map(|(rank, _)| rank);
            item.match_rank = rank;
            item.matched_target = best.map(|_| 0);
            item.matches_host = rank.is_some_and(|r| r <= 2);
            (rank, item)
        })
        .filter(|(rank, _)| near.is_none() || !only_matches || rank.is_some())
        .collect();
    // Stable, so each group keeps the provider's order.
    ranked.sort_by_key(|(rank, _)| rank.unwrap_or(u8::MAX));
    ranked
        .into_iter()
        .map(|(_, item)| item)
        .take(MAX_RESULTS)
        .collect()
}

/// Whether two secrets are equal, compared in Rust and in time that does not
/// depend on where they first differ. Only the lengths can be told apart by
/// timing. For a caller that must decide whether a typed password and a
/// vault one are the same without either leaving Rust.
pub fn same_secret(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// What a provider can do beyond reading. Sent to the webview, which hides
/// what the provider cannot do.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderCaps {
    pub describe: bool,
    pub destinations: bool,
    pub create: bool,
    pub update: bool,
    pub marker: bool,
}

/// Whether an item can back a host's sign in, and what DeskVNC may change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ItemState {
    Usable,
    ReadOnly,
    Archived,
    PasswordHidden,
    NotALogin,
    Missing,
    InTrash,
}

/// An organization, collection or folder: its id, and its name when known.
/// The webview shows the id when the name is None.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NamedRef {
    pub id: String,
    pub name: Option<String>,
}

/// What DeskVNC may know about an item: never its password, TOTP or passkey
/// material, only whether it has them.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemDescription {
    pub state: ItemState,
    pub id: String,
    pub name: String,
    pub username: Option<String>,
    /// `targets` rendered by [`VaultTarget::to_uri`]; never the item's raw URI.
    pub uris: Vec<String>,
    /// Usable, distinct URIs before the cap, for "+N more".
    pub uri_count: usize,
    /// Parsed, deduplicated, at most [`MAX_TARGETS`].
    pub targets: Vec<VaultTarget>,
    /// The name is None when it is not cached and the provider could not
    /// name it.
    pub organization: Option<NamedRef>,
    pub collections: Vec<NamedRef>,
    pub folder_id: Option<String>,
    pub read_only: bool,
    pub hide_passwords: bool,
    pub has_password: bool,
    /// A flag only, so the editor can say an edit keeps it.
    pub has_totp: bool,
    /// A count only.
    pub passkeys: usize,
    /// Carries the [`MARKER_FIELD`] field: DeskVNC made it.
    pub marked: bool,
    /// The item's revision, for [`LoginUpdate::expected_revision`].
    pub revision: Option<String>,
    /// The sync before the read failed, so this is the provider's local
    /// copy as it was last synced.
    pub stale: bool,
}

impl ItemDescription {
    /// An item that is not there, for the editor to say so.
    pub fn missing(item_id: &str) -> Self {
        Self {
            state: ItemState::Missing,
            id: item_id.to_string(),
            name: String::new(),
            username: None,
            uris: Vec::new(),
            uri_count: 0,
            targets: Vec::new(),
            organization: None,
            collections: Vec::new(),
            folder_id: None,
            read_only: false,
            hide_passwords: false,
            has_password: false,
            has_totp: false,
            passkeys: 0,
            marked: false,
            revision: None,
            stale: false,
        }
    }
}

/// An organization a new item can go into, with only the collections the
/// person can add to.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OrgDestination {
    pub id: String,
    pub name: String,
    pub collections: Vec<NamedRef>,
}

/// Where a new item can go.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Destinations {
    pub folders: Vec<NamedRef>,
    pub organizations: Vec<OrgDestination>,
}

/// Where to put a new item. No organization: the person's own vault.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Destination {
    pub organization_id: Option<String>,
    #[serde(default)]
    pub collection_ids: Vec<String>,
    pub folder_id: Option<String>,
}

/// The name of the hidden custom field DeskVNC puts on an item it creates,
/// holding the id of the credential row the item backs, so a create that
/// timed out can be found rather than made twice.
pub const MARKER_FIELD: &str = "DeskVNC id";

/// A login to create. Not Serialize, and Debug hides the password.
pub struct NewLogin {
    pub name: String,
    pub username: Option<String>,
    pub password: Zeroizing<String>,
    /// Built by the caller in Rust from host rows with
    /// [`VaultTarget::for_host`], never from webview strings.
    pub uris: Vec<VaultTarget>,
    pub destination: Destination,
    /// Value of the [`MARKER_FIELD`] field: the credential row id the item
    /// will back.
    pub marker: String,
}

impl std::fmt::Debug for NewLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewLogin")
            .field("name", &self.name)
            .field("username", &self.username)
            .field("password", &"***")
            .field("uris", &self.uris)
            .field("destination", &self.destination)
            .field("marker", &self.marker)
            .finish()
    }
}

/// A change to an existing login. Only these fields are ever touched.
#[derive(Default)]
pub struct LoginUpdate {
    /// The whole user name wanted. Written only when it differs from the
    /// item's `login.username` as read just before the write. `Some("")`
    /// clears it.
    pub username: Option<String>,
    pub password: Option<Zeroizing<String>>,
    /// Built in Rust from host rows; each is added when no URI of the item
    /// names the same machine the same way.
    pub add_uris: Vec<VaultTarget>,
    /// Refuse when the item's revision is not this one (it changed since it
    /// was described).
    pub expected_revision: Option<String>,
}

impl std::fmt::Debug for LoginUpdate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginUpdate")
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "***"))
            .field("add_uris", &self.add_uris)
            .field("expected_revision", &self.expected_revision)
            .finish()
    }
}

/// An item [`SecretProvider::create_login`] made, or found it had made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Created {
    pub item_id: String,
    /// The item was found by its marker rather than created by this call.
    pub reconciled: bool,
}

/// The refusal of a provider method this provider does not have.
pub(crate) fn unsupported(provider: &str, action: &'static str) -> Error {
    Error::ProviderUnsupported {
        provider: provider.to_string(),
        action,
    }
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
    /// The stable id stored in a credential's [`VaultRef`]. Lower case,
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

    /// What this provider can do beyond reading. Nothing, unless it says.
    fn caps(&self) -> ProviderCaps {
        ProviderCaps::default()
    }

    /// What DeskVNC may know about one item, never its secrets.
    fn describe(&self, _item_id: &str) -> Result<ItemDescription> {
        Err(unsupported(self.name(), "describe items"))
    }

    /// Where a new item can go.
    fn destinations(&self) -> Result<Destinations> {
        Err(unsupported(self.name(), "list where items can be saved"))
    }

    /// Make a login item, or find the one an earlier call with the same
    /// marker made.
    fn create_login(&self, _login: &NewLogin) -> Result<Created> {
        Err(unsupported(self.name(), "create items"))
    }

    /// Change the user name, password or URIs of a login item.
    fn update_login(&self, _item_id: &str, _update: &LoginUpdate) -> Result<()> {
        Err(unsupported(self.name(), "change items"))
    }

    /// The id of the login item named `name` whose marker field is `marker`.
    fn find_by_marker(&self, _name: &str, _marker: &str) -> Result<Option<String>> {
        Err(unsupported(self.name(), "find items it made"))
    }
}

/// Which vault item a saved credential signs in with: the typed form of the
/// `credentials.vault_*` columns.
///
/// Holds an item's id and, for display only, what DeskVNC last saw of it:
/// its name, user name and URIs. No secret, so it is stored in the profile
/// database in clear. Connect reads the item itself, never these.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultRef {
    /// A [`SecretProvider::id`].
    pub provider: String,
    pub item_id: String,
    #[serde(default)]
    pub item_name: Option<String>,
    /// The item's user name as last seen. Display only.
    #[serde(default)]
    pub username: Option<String>,
    /// The item's URIs as last seen, rendered by [`VaultTarget::to_uri`]
    /// (no user info, path, query or fragment), at most [`MAX_TARGETS`].
    /// Display only.
    #[serde(default)]
    pub uris: Vec<String>,
    /// When they were seen, unix seconds.
    #[serde(default)]
    pub seen_at: Option<i64>,
}

/// The password manager item `host` signs in with: its saved credential's,
/// when that credential fits the protocol (so never Boundary) and is kept in
/// a vault. A non-password credential with a vault (a hand edit) signs in
/// with what it has and the vault is ignored, with a warning. None for every
/// other host, including one with no credential, a dangling id, or a
/// DeskVNC credential.
///
/// The one rule every connect path asks (the desktop session, the SSH
/// terminal, the Files panel, an agent's sidecar), so a host signs in the
/// same way from each of them. A vault credential is a password credential,
/// so an SSH host that picks one signs in with a password
/// ([`crate::CredentialProfile::apply_ssh_options`]), as it does with a
/// password credential kept in DeskVNC.
pub fn linked_vault_item(store: &Store, host: &HostProfile) -> Result<Option<VaultRef>> {
    let Some(cred) = crate::linked_credential(store, host)? else {
        return Ok(None);
    };
    if cred.vault.is_some() && cred.credential_kind() != Some(CredentialKind::Password) {
        tracing::warn!(host = %host.id, "the saved credential this host names is not a password but names a password manager item; ignoring the item");
        return Ok(None);
    }
    Ok(cred.vault)
}

/// Every provider this build knows, in the order they are listed.
pub struct ProviderRegistry {
    providers: Vec<Arc<dyn SecretProvider>>,
}

impl ProviderRegistry {
    /// The providers DeskVNC ships.
    pub fn with_defaults() -> Self {
        Self::new(vec![Arc::new(Bitwarden::new())])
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

    /// The login a credential's [`VaultRef`] points at.
    pub fn resolve(&self, item: &VaultRef) -> Result<VaultLogin> {
        self.get(&item.provider)?.login(&item.item_id)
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
    use crate::CredentialProfile;

    fn login(user: Option<&str>, password: Option<&str>) -> VaultLogin {
        VaultLogin {
            username: user.map(str::to_string),
            password: password.map(str::to_string),
        }
    }

    fn temp_store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(Some(dir.path().to_path_buf())).unwrap();
        (dir, store)
    }

    fn item_ref() -> VaultRef {
        VaultRef {
            provider: "bitwarden".into(),
            item_id: "0e9a1c2e-1111-4222-8333-444455556666".into(),
            item_name: Some("Front desk".into()),
            ..Default::default()
        }
    }

    /// A password credential kept in a vault, saved in `store`.
    fn vault_credential(store: &Store) -> CredentialProfile {
        let cred = CredentialProfile {
            name: "Front desk".into(),
            vault: Some(item_ref()),
            ..Default::default()
        };
        store.save_credential(&cred).unwrap();
        cred
    }

    fn host(protocol: &str, credential_id: Option<&str>) -> HostProfile {
        HostProfile {
            protocol: protocol.into(),
            credential_id: credential_id.map(str::to_string),
            ..HostProfile::default()
        }
    }

    fn vault_item(store: &Store, host: &HostProfile) -> Option<VaultRef> {
        linked_vault_item(store, host).unwrap()
    }

    #[test]
    fn no_credential_means_no_vault_item() {
        let (_dir, store) = temp_store();
        vault_credential(&store);
        for protocol in ["vnc", "rdp", "ssh"] {
            assert_eq!(
                vault_item(&store, &host(protocol, None)),
                None,
                "{protocol}"
            );
            assert_eq!(
                vault_item(&store, &host(protocol, Some(""))),
                None,
                "{protocol}"
            );
        }
    }

    #[test]
    fn a_vault_credential_gives_its_item_for_vnc_rdp_and_ssh() {
        let (_dir, store) = temp_store();
        let cred = vault_credential(&store);
        for protocol in ["vnc", "rdp", "ssh"] {
            assert_eq!(
                vault_item(&store, &host(protocol, Some(&cred.id))),
                Some(item_ref()),
                "{protocol}"
            );
        }
        // An SSH host left on agent auth in its own settings still signs in
        // with a password once it picks a password credential, so the item
        // is the sign in, as a DeskVNC password credential would be.
        let ssh = HostProfile {
            ssh_settings: Some(r#"{"v":1,"auth":"agent"}"#.into()),
            ..host("ssh", Some(&cred.id))
        };
        assert_eq!(vault_item(&store, &ssh), Some(item_ref()));
    }

    #[test]
    fn a_deskvnc_credential_gives_no_vault_item() {
        let (_dir, store) = temp_store();
        let cred = CredentialProfile {
            name: "Office admin".into(),
            username: Some("admin".into()),
            ..Default::default()
        };
        store.save_credential(&cred).unwrap();
        for protocol in ["vnc", "rdp", "ssh"] {
            assert_eq!(
                vault_item(&store, &host(protocol, Some(&cred.id))),
                None,
                "{protocol}"
            );
        }
    }

    /// Writes a credential row by hand, as an older build or a hand edit
    /// could leave it, past the checks [`Store::save_credential`] makes.
    fn hand_written_row(dir: &tempfile::TempDir, id: &str, kind: &str, key_path: Option<&str>) {
        let conn = rusqlite::Connection::open(dir.path().join("deskvnc.db")).unwrap();
        conn.execute(
            "INSERT INTO credentials (id, name, kind, username, key_path, has_secret,
                                      vault_provider, vault_item_id, vault_item_name)
             VALUES (?1, 'Hand edit', ?2, 'ops', ?3, 0, 'bitwarden', 'item-1', 'Item')",
            rusqlite::params![id, kind, key_path],
        )
        .unwrap();
    }

    #[test]
    fn a_dangling_or_misfit_credential_gives_no_vault_item() {
        let (dir, store) = temp_store();
        for protocol in ["vnc", "rdp", "ssh"] {
            assert_eq!(
                vault_item(&store, &host(protocol, Some("no-such-credential"))),
                None,
                "{protocol}"
            );
        }
        // A key credential does not fit a VNC or RDP host, so it is ignored
        // there, item and all.
        hand_written_row(&dir, "key-1", "ssh-key", Some("/keys/k"));
        assert_eq!(vault_item(&store, &host("vnc", Some("key-1"))), None);
        assert_eq!(vault_item(&store, &host("rdp", Some("key-1"))), None);
    }

    #[test]
    fn a_boundary_host_never_uses_a_vault_item() {
        let (_dir, store) = temp_store();
        let cred = vault_credential(&store);
        assert_eq!(vault_item(&store, &host("boundary", Some(&cred.id))), None);
        assert_eq!(vault_item(&store, &host("spice", Some(&cred.id))), None);
    }

    /// A key credential that also names an item (a hand edit: the store
    /// refuses to save one) signs in with its key, never offering the vault
    /// password as the key's passphrase.
    #[test]
    fn a_key_credential_with_a_vault_signs_in_with_its_key() {
        use remote_core::options::{SshAuthKind, SshOptions};
        let (dir, store) = temp_store();
        hand_written_row(&dir, "key-1", "ssh-key", Some("/keys/k"));
        let ssh = host("ssh", Some("key-1"));
        assert_eq!(vault_item(&store, &ssh), None);
        let cred = crate::linked_credential(&store, &ssh).unwrap().unwrap();
        let mut options = SshOptions::default();
        cred.apply_ssh_options(&mut options);
        assert_eq!(options.auth, SshAuthKind::KeyFile);
        assert_eq!(options.key_path.as_deref(), Some("/keys/k"));
    }

    fn target(scheme: Option<&str>, address: &str, port: Option<u16>) -> VaultTarget {
        VaultTarget {
            scheme: scheme.map(str::to_string),
            address: address.into(),
            port,
        }
    }

    #[test]
    fn a_uri_names_its_host_whatever_its_scheme() {
        let cases = [
            ("rdp://srv01:3390", target(Some("rdp"), "srv01", Some(3390))),
            (
                "ssh://Box.Example.com",
                target(Some("ssh"), "Box.Example.com", None),
            ),
            (
                "HTTPS://portal.example.com/login?next=/",
                target(Some("https"), "portal.example.com", None),
            ),
            (
                "vnc://10.0.0.7:5901",
                target(Some("vnc"), "10.0.0.7", Some(5901)),
            ),
            ("srv02", target(None, "srv02", None)),
            ("srv02:2222", target(None, "srv02", Some(2222))),
            ("  srv03.corp  ", target(None, "srv03.corp", None)),
        ];
        for (uri, want) in cases {
            assert_eq!(VaultTarget::parse(uri), Some(want), "{uri}");
        }
    }

    #[test]
    fn bracketed_ipv6_userinfo_paths_and_bad_ports_are_read() {
        assert_eq!(
            VaultTarget::parse("ssh://[fe80::1]:2222/x"),
            Some(target(Some("ssh"), "fe80::1", Some(2222)))
        );
        assert_eq!(
            VaultTarget::parse("[2001:db8::7]"),
            Some(target(None, "2001:db8::7", None))
        );
        assert_eq!(
            VaultTarget::parse("2001:db8::7"),
            Some(target(None, "2001:db8::7", None)),
            "a bare IPv6 address has no port"
        );
        assert_eq!(
            VaultTarget::parse("ssh://alice:p@ss@box.example:22"),
            Some(target(Some("ssh"), "box.example", Some(22))),
            "user info goes, up to the last @"
        );
        assert_eq!(
            VaultTarget::parse("https://host#frag"),
            Some(target(Some("https"), "host", None))
        );
        for bad in [
            "srv:0",
            "srv:65536",
            "srv:http",
            "srv:+80",
            "srv:",
            "[fe80::1]x",
            "[fe80::1",
        ] {
            assert_eq!(VaultTarget::parse(bad), None, "{bad}");
        }
    }

    /// A URI whose user info cannot be cut off without guessing is no
    /// target, so no piece of a password survives as a scheme, an address
    /// or a port.
    #[test]
    fn userinfo_that_cannot_be_cut_cleanly_is_no_target() {
        for bad in [
            // Text before a later `://` is not a scheme.
            "admin:Hunter2@srv01/?next=https://x",
            "u:pw@h/?r=https://x",
            "alice:p://w@srv",
            "1rdp://srv",
            "://srv",
            // An `@` past the first `/`, `?` or `#`.
            "rdp://admin:Pa:ss/w0rd@srv01",
            "rdp://admin:a:b#c@srv",
            "ssh://root:2024#Fall@box",
            "https://portal.example/?email=a@b",
            // A colon that is not IPv6, bracketed or bare.
            "rdp://[admin:pw]",
            "rdp://a:b:c",
            "[srv01:3389]",
            // A bracket or another character no host name has.
            "rdp://srv01.corp]",
            "rdp://srv01.corp]:3389",
            "rdp://[[::1]",
        ] {
            assert_eq!(VaultTarget::parse(bad), None, "{bad}");
        }
        // Still read: a zone on a link-local address, a scheme with `+`.
        assert_eq!(
            VaultTarget::parse("ssh://[fe80::1%eth0]:22"),
            Some(target(Some("ssh"), "fe80::1%eth0", Some(22)))
        );
        assert_eq!(
            VaultTarget::parse("svn+ssh://box"),
            Some(target(Some("svn+ssh"), "box", None))
        );
    }

    #[test]
    fn checked_drops_userinfo_and_refuses_what_does_not_read_back() {
        // A user name, or a user name and a password, in front of the host
        // is dropped, so it never reaches to_uri.
        for address in ["u:pw@srv01.corp", "u@srv01.corp", "a@b:c@srv01.corp"] {
            let got = target(Some("rdp"), address, Some(3389)).checked().unwrap();
            assert_eq!(
                got,
                target(Some("rdp"), "srv01.corp", Some(3389)),
                "{address}"
            );
            assert_eq!(got.to_uri(), "rdp://srv01.corp:3389");
        }
        // Anything else that does not read back as itself is refused, not
        // turned into another machine.
        for address in [
            "x]:1@[::1",
            "srv01.corp]",
            "srv:22",
            "srv/path",
            "a b",
            "",
            "u:pw@",
        ] {
            assert_eq!(
                target(Some("rdp"), address, Some(3389)).checked(),
                None,
                "{address}"
            );
        }
        assert_eq!(target(Some("RDP"), "srv", None).checked(), None);
        assert_eq!(
            target(None, "fe80::1", Some(22)).checked(),
            Some(target(None, "fe80::1", Some(22)))
        );
    }

    #[test]
    fn app_and_hostless_uris_are_no_target() {
        let long = format!("https://{}.example", "a".repeat(600));
        for uri in [
            "",
            "   ",
            "androidapp://com.example.app",
            "IOSAPP://com.example.app",
            "https://",
            "https:///path",
            "user@",
            "two words",
            long.as_str(),
        ] {
            assert_eq!(VaultTarget::parse(uri), None, "{uri}");
        }
    }

    fn near(address: &str, port: Option<u16>) -> VaultNear {
        VaultNear {
            address: address.into(),
            port,
            ..Default::default()
        }
    }

    fn near_as(address: &str, port: Option<u16>, scheme: &str) -> VaultNear {
        VaultNear {
            scheme: Some(scheme.into()),
            ..near(address, port)
        }
    }

    #[test]
    fn host_comparison_ignores_case_and_a_trailing_dot() {
        let t = target(None, "Srv01.Corp.Example.", None);
        assert_eq!(host_rank(&t, &near("srv01.corp.example", None)), Some(1));
        assert_eq!(host_rank(&t, &near(" SRV01.corp.example ", None)), Some(1));
        // A short name is only a likely match (rank 3): the picker offers
        // it, and it never fills or changes the host's Address.
        assert_eq!(host_rank(&t, &near("srv01", None)), Some(3));
        let v6 = target(None, "fe80::1", Some(22));
        assert_eq!(host_rank(&v6, &near("[fe80::1]", Some(22))), Some(0));
        // The host's port unknown: any port in the URI is as good as the same.
        assert_eq!(host_rank(&v6, &near("fe80::1", None)), Some(0));
        assert_eq!(host_rank(&v6, &near("fe80::1", Some(2222))), Some(2));
    }

    fn item(id: &str, targets: Vec<VaultTarget>) -> VaultItem {
        VaultItem {
            id: id.into(),
            name: id.into(),
            targets,
            ..Default::default()
        }
    }

    fn ids(items: &[VaultItem]) -> Vec<&str> {
        items.iter().map(|i| i.id.as_str()).collect()
    }

    #[test]
    fn items_rank_same_port_then_no_port_then_other_port_and_keep_order() {
        let items = vec![
            item("other-host", vec![target(None, "elsewhere", Some(3389))]),
            item("other-port", vec![target(Some("rdp"), "srv", Some(3390))]),
            item("no-port-a", vec![target(Some("https"), "SRV", None)]),
            item("same", vec![target(Some("rdp"), "srv", Some(3389))]),
            item("none", vec![]),
            item("no-port-b", vec![target(None, "srv.", None)]),
            item(
                "best-of-two",
                vec![
                    target(None, "srv", Some(1)),
                    target(None, "srv", Some(3389)),
                ],
            ),
            item("short-name", vec![target(Some("rdp"), "srv.corp", None)]),
            item("web-portal", vec![target(Some("https"), "srv", Some(3389))]),
        ];
        let got = rank_near(items, Some(&near_as("srv", Some(3389), "rdp")), false);
        assert_eq!(
            ids(&got),
            [
                "same",
                "best-of-two",
                "no-port-b",
                "other-port",
                "no-port-a",
                "web-portal",
                "short-name",
                "other-host",
                "none"
            ]
        );
        let matched: Vec<bool> = got.iter().map(|i| i.matches_host).collect();
        assert_eq!(
            matched,
            [true, true, true, true, true, true, false, false, false],
            "a short name is not a match of this host"
        );
        let ranks: Vec<Option<u8>> = got.iter().map(|i| i.match_rank).collect();
        assert_eq!(
            ranks,
            [
                Some(0),
                Some(0),
                Some(1),
                Some(2),
                Some(2),
                Some(2),
                Some(3),
                None,
                None
            ]
        );
        assert_eq!(
            got[1].targets[0],
            target(None, "srv", Some(3389)),
            "the matched target first"
        );
        assert_eq!(got[1].matched_target, Some(0));
        assert_eq!(got[7].matched_target, None);
    }

    #[test]
    fn only_matches_drops_the_rest() {
        let items = vec![
            item("other-host", vec![target(None, "elsewhere", None)]),
            item("short-name", vec![target(None, "srv.corp.example", None)]),
            item("same", vec![target(None, "srv", None)]),
            item("ssh-on-it", vec![target(Some("ssh"), "srv", None)]),
            item("none", vec![]),
        ];
        let got = rank_near(items.clone(), Some(&near_as("srv", None, "rdp")), true);
        assert_eq!(
            ids(&got),
            ["same", "ssh-on-it", "short-name"],
            "ranks 0 to 3 stay"
        );
        assert!(got[0].matches_host && got[1].matches_host);
        assert!(!got[2].matches_host);

        // With no host to rank by, nothing is ranked or dropped.
        let got = rank_near(items, None, true);
        assert_eq!(
            ids(&got),
            ["other-host", "short-name", "same", "ssh-on-it", "none"]
        );
        assert!(got.iter().all(|i| !i.matches_host));
    }

    #[test]
    fn results_are_cut_after_ranking() {
        let items: Vec<VaultItem> = (0..60)
            .map(|n| {
                let host = if n == 55 { "srv" } else { "elsewhere" };
                item(&format!("item-{n}"), vec![target(None, host, None)])
            })
            .collect();
        let got = rank_near(items.clone(), Some(&near("srv", None)), false);
        assert_eq!(got.len(), MAX_RESULTS);
        assert_eq!(got[0].id, "item-55", "the match survives the cut");
        assert_eq!(rank_near(items.clone(), None, false).len(), MAX_RESULTS);

        // A short name match also comes before the rest.
        let got = rank_near(items, Some(&near("srv.corp", None)), false);
        assert_eq!(got[0].id, "item-55");
        assert_eq!(got[0].match_rank, Some(3));
    }

    #[test]
    fn rank_vectors() {
        // The same table is in ui/src/lib/secretProviders.test.ts.
        // (item URI, host address, host port, host scheme, rank)
        type Case<'a> = (&'a str, &'a str, Option<u16>, &'a str, Option<u8>);
        let cases: &[Case] = &[
            (
                "rdp://srv01.corp:3389",
                "srv01.corp",
                Some(3389),
                "rdp",
                Some(0),
            ),
            ("srv01.corp:3389", "srv01.corp", Some(3389), "rdp", Some(0)),
            (
                "rdp://SRV01.corp.:3389",
                "srv01.corp",
                Some(3389),
                "rdp",
                Some(0),
            ),
            ("rdp://srv01.corp:3389", "srv01.corp", None, "rdp", Some(0)),
            ("rdp://srv01.corp", "srv01.corp", Some(3389), "rdp", Some(1)),
            ("srv01.corp", "srv01.corp", Some(3389), "rdp", Some(1)),
            ("sftp://srv01.corp", "srv01.corp", Some(22), "ssh", Some(1)),
            ("rdp://srv01", "srv01", Some(3389), "rdp", Some(1)),
            (
                "rdp://srv01.corp:3390",
                "srv01.corp",
                Some(3389),
                "rdp",
                Some(2),
            ),
            (
                "https://srv01.corp/rdweb",
                "srv01.corp",
                Some(3389),
                "rdp",
                Some(2),
            ),
            (
                "ssh://srv01.corp:22",
                "srv01.corp",
                Some(3389),
                "rdp",
                Some(2),
            ),
            (
                "rdp://srv01.corp.example:3389",
                "srv01",
                Some(3389),
                "rdp",
                Some(3),
            ),
            (
                "rdp://srv01",
                "srv01.corp.example",
                Some(3389),
                "rdp",
                Some(3),
            ),
            (
                "rdp://srv01.other.example",
                "srv01.corp.example",
                Some(3389),
                "rdp",
                None,
            ),
            ("rdp://srv012.corp", "srv01", Some(3389), "rdp", None),
            ("10.0.0.5", "10.0.0.5", Some(3389), "rdp", Some(1)),
            ("rdp://10.0.0.5:3389", "10", Some(3389), "rdp", None),
            ("rdp://10.0.0.5", "10.0.0.50", Some(3389), "rdp", None),
            ("rdp://10", "10.0.0.5", Some(3389), "rdp", None),
            (
                "rdp://10.0.0.5:3389",
                "10.corp.example",
                Some(3389),
                "rdp",
                None,
            ),
            (
                "rdp://[fe80::1]:3389",
                "fe80::1",
                Some(3389),
                "rdp",
                Some(0),
            ),
            (
                "vnc://mac.local:5900",
                "mac.local.",
                Some(5900),
                "vnc",
                Some(0),
            ),
        ];
        for (uri, address, port, scheme, want) in cases {
            let t = VaultTarget::parse(uri).unwrap();
            assert_eq!(
                host_rank(&t, &near_as(address, *port, scheme)),
                *want,
                "{uri} against {address} {port:?} {scheme}"
            );
        }
    }

    #[test]
    fn scheme_fits_its_protocol_only() {
        assert!(scheme_fits("rdp", "rdp"));
        assert!(scheme_fits("SFTP", "ssh"));
        assert!(scheme_fits("ssh", "ssh"));
        assert!(scheme_fits("vnc", "vnc"));
        assert!(!scheme_fits("https", "rdp"));
        assert!(!scheme_fits("ssh", "vnc"));
        assert!(!scheme_fits("rdp", "boundary"));
    }

    #[test]
    fn item_matched_by_its_twelfth_uri_is_listed() {
        let mut targets: Vec<VaultTarget> = (0..11)
            .map(|n| target(Some("rdp"), &format!("other{n}.corp"), Some(3389)))
            .collect();
        targets.push(target(Some("rdp"), "srv01.corp", Some(3389)));
        let got = rank_near(
            vec![item("many", targets)],
            Some(&near_as("srv01.corp", Some(3389), "rdp")),
            true,
        );
        assert_eq!(got.len(), 1);
        let got = &got[0];
        assert_eq!(got.match_rank, Some(0));
        assert!(got.matches_host);
        assert_eq!(got.matched_target, Some(0));
        assert_eq!(got.targets.len(), MAX_TARGETS);
        assert_eq!(got.targets[0].address, "srv01.corp");
        assert_eq!(got.targets[1].address, "other0.corp", "then item order");
        assert_eq!(got.uri_count, 12);

        // With no host to rank by the targets are cut all the same.
        let many: Vec<VaultTarget> = (0..12)
            .map(|n| target(None, &format!("h{n}"), None))
            .collect();
        let got = rank_near(vec![item("many", many)], None, false);
        assert_eq!(got[0].targets.len(), MAX_TARGETS);
        assert_eq!(got[0].uri_count, 12);
        assert_eq!(got[0].matched_target, None);
    }

    #[test]
    fn to_uri_strips_userinfo() {
        let t = VaultTarget::parse("rdp://u:S3cret-from-vault@srv01").unwrap();
        assert_eq!(t.to_uri(), "rdp://srv01");
        let t = VaultTarget::parse("https://u:pw@portal.example:8443/login?next=/#x").unwrap();
        assert_eq!(t.to_uri(), "https://portal.example:8443");
        let t = VaultTarget::parse("[fe80::1]:22").unwrap();
        assert_eq!(t.to_uri(), "[fe80::1]:22");
        assert_eq!(target(None, "srv", None).to_uri(), "srv");
        assert_eq!(
            sanitize_uris(&[
                "rdp://u:S3cret-from-vault@srv01".into(),
                "rdp://srv01".into(),
                "androidapp://x".into(),
                "u:pw@h/?r=https://x".into(),
                "alice:p://w@srv".into(),
                "rdp://admin:Pa:ss/w0rd@srv01".into(),
                "ssh://root:2024#Fall@box".into(),
            ]),
            ["rdp://srv01"]
        );
    }

    #[test]
    fn for_host_builds_scheme_address_port() {
        assert_eq!(
            VaultTarget::for_host(ProtocolKind::Rdp, " SRV01.Corp. ", 3389)
                .unwrap()
                .to_uri(),
            "rdp://srv01.corp:3389"
        );
        assert_eq!(
            VaultTarget::for_host(ProtocolKind::Ssh, "[fe80::1]", 22)
                .unwrap()
                .to_uri(),
            "ssh://[fe80::1]:22"
        );
        assert_eq!(
            VaultTarget::for_host(ProtocolKind::Vnc, "mac.local", 5900)
                .unwrap()
                .to_uri(),
            "vnc://mac.local:5900"
        );
        assert_eq!(
            VaultTarget::for_host(ProtocolKind::Boundary, "srv", 1),
            None
        );
        // A user name typed in front of the host is not part of the machine.
        for address in ["u@srv", "u:S3cret@srv", "U@SRV."] {
            assert_eq!(
                VaultTarget::for_host(ProtocolKind::Ssh, address, 22)
                    .unwrap()
                    .to_uri(),
                "ssh://srv:22",
                "{address}"
            );
        }
        for bad in ["", "a b", "u@", "srv/path", "srv:22", "srv]"] {
            assert_eq!(
                VaultTarget::for_host(ProtocolKind::Rdp, bad, 3389),
                None,
                "{bad}"
            );
        }
    }

    struct ReadOnlyProvider;

    impl SecretProvider for ReadOnlyProvider {
        fn id(&self) -> &'static str {
            "read-only"
        }
        fn name(&self) -> &'static str {
            "Read only"
        }
        fn status(&self) -> ProviderStatus {
            ProviderStatus::new(ProviderState::Ready)
        }
        fn unlock(&self, _master_password: &str) -> Result<()> {
            Ok(())
        }
        fn lock(&self) {}
        fn search(&self, _query: &str) -> Result<Vec<VaultItem>> {
            Ok(Vec::new())
        }
        fn login(&self, _item_id: &str) -> Result<VaultLogin> {
            Ok(VaultLogin::default())
        }
    }

    #[test]
    fn default_trait_methods_are_unsupported() {
        let p = ReadOnlyProvider;
        assert_eq!(p.caps(), ProviderCaps::default());
        let login = NewLogin {
            name: "n".into(),
            username: None,
            password: Zeroizing::new("pw".into()),
            uris: Vec::new(),
            destination: Destination::default(),
            marker: "m".into(),
        };
        let errors = [
            p.describe("x").unwrap_err(),
            p.destinations().unwrap_err(),
            p.create_login(&login).unwrap_err(),
            p.update_login("x", &LoginUpdate::default()).unwrap_err(),
            p.find_by_marker("n", "m").unwrap_err(),
        ];
        let shown: Vec<String> = errors.iter().map(|e| e.to_string()).collect();
        assert_eq!(
            shown,
            [
                "Read only cannot describe items",
                "Read only cannot list where items can be saved",
                "Read only cannot create items",
                "Read only cannot change items",
                "Read only cannot find items it made",
            ]
        );
        assert!(errors
            .iter()
            .all(|e| e.provider_code() == Some(crate::ProviderCode::Unsupported)));
    }

    #[test]
    fn item_description_serializes_without_secrets() {
        let d = ItemDescription {
            state: ItemState::PasswordHidden,
            name: "Front desk".into(),
            username: Some("CORP\\alice".into()),
            uris: vec!["rdp://srv01".into()],
            uri_count: 1,
            targets: vec![target(Some("rdp"), "srv01", None)],
            organization: Some(NamedRef {
                id: "org-1".into(),
                name: None,
            }),
            hide_passwords: true,
            has_password: true,
            has_totp: true,
            passkeys: 2,
            ..ItemDescription::missing("item-1")
        };
        let json = serde_json::to_value(&d).unwrap();
        assert_eq!(json["state"], "password-hidden");
        assert_eq!(json["hidePasswords"], true);
        assert_eq!(json["hasTotp"], true);
        assert_eq!(json["passkeys"], 2);
        assert_eq!(json["uriCount"], 1);
        let keys: Vec<&String> = json.as_object().unwrap().keys().collect();
        for secret in ["password", "totp", "fido2Credentials", "passwordHistory"] {
            assert!(
                !keys.iter().any(|k| k.as_str() == secret),
                "{secret} in {keys:?}"
            );
        }
        let new_login = NewLogin {
            name: "n".into(),
            username: None,
            password: Zeroizing::new("S3cret-typed".into()),
            uris: Vec::new(),
            destination: Destination::default(),
            marker: "m".into(),
        };
        assert!(!format!("{new_login:?}").contains("S3cret-typed"));
        let update = LoginUpdate {
            password: Some(Zeroizing::new("S3cret-typed".into())),
            ..Default::default()
        };
        assert!(!format!("{update:?}").contains("S3cret-typed"));
    }

    #[test]
    fn same_secret_compares_whole_values() {
        assert!(same_secret("hunter2", "hunter2"));
        assert!(!same_secret("hunter2", "hunter3"));
        assert!(!same_secret("hunter2", "hunter22"));
        assert!(same_secret("", ""));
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
    fn a_vault_ref_round_trips_in_camel_case() {
        let item = item_ref();
        let json = serde_json::to_string(&item).unwrap();
        assert!(
            json.contains(r#""itemId""#) && json.contains(r#""itemName""#),
            "camelCase, as the webview writes it: {json}"
        );
        assert_eq!(serde_json::from_str::<VaultRef>(&json).unwrap(), item);

        // The name is display only, so a reference without one still reads.
        let bare: VaultRef =
            serde_json::from_str(r#"{"provider":"bitwarden","itemId":"abc"}"#).unwrap();
        assert_eq!(bare.item_name, None);
        assert_eq!(bare.username, None);
        assert!(bare.uris.is_empty());
        assert_eq!(bare.seen_at, None);
    }

    #[test]
    fn the_default_registry_lists_bitwarden_and_refuses_an_unknown_provider() {
        let registry = ProviderRegistry::with_defaults();
        let ids: Vec<&str> = registry.all().iter().map(|p| p.id()).collect();
        assert_eq!(ids, ["bitwarden"]);
        assert!(matches!(
            registry.get("not-shipped"),
            Err(Error::UnknownProvider(id)) if id == "not-shipped"
        ));

        // An item in a provider this build does not ship (a credential from a
        // newer version) is an error at connect, not a silent fallback.
        let item = VaultRef {
            provider: "not-shipped".into(),
            item_id: "x".into(),
            ..Default::default()
        };
        assert!(matches!(
            registry.resolve(&item),
            Err(Error::UnknownProvider(_))
        ));
    }
}
