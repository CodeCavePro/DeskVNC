//! Dial, verify, authenticate. The front half of every SSH feature.
//!
//! Host-key verification happens in [`ClientHandler::check_server_key`] and is
//! strictly trust-on-first-use: an unknown key aborts the connect with
//! [`Error::HostKeyUnknown`] so the shell can prompt, and a *changed* key
//! aborts with [`Error::HostKeyChanged`], which is a hard stop with no
//! "continue anyway" path.
//!
//! ## Why `check_server_key` never returns `Err`
//!
//! russh's handler reports a rejected key as a plain connect failure, which
//! on its own would reach the user as "connection closed by remote host" and
//! tell them nothing. So the handler stashes *why* it said no in a shared
//! slot, and [`connect_and_authenticate`] reads that slot back out when the
//! connect fails, turning a useless network error into the exact prompt the
//! situation calls for.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use russh::keys::key::PrivateKeyWithHashAlg;
use russh::keys::ssh_key::public::KeyData;
use russh::keys::{HashAlg, PrivateKey, PublicKey};

use crate::config::{resolver_host, SshAuth, SshConfig};
use crate::error::{Error, Result};
use crate::hostkey::{HostKeyDecision, HostKeyVerifier};

/// A `Send` future with a concrete region.
///
/// Several russh futures hold a shared reference across an await over a type
/// whose `Send`ness is not provable *higher-ranked* (`&Channel<Msg>`,
/// `&mpsc::Sender<Msg>`). Left as opaque `async fn` return types those
/// propagate outwards and make the caller's future non-`Send`, which a
/// `#[tauri::command]` rejects. Boxing at the boundary pins the region and the
/// bound becomes provable. Do not "simplify" these back into plain `async fn`s.
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// How aggressively to prove the peer is still there.
///
/// SSH over TCP will happily sit in a half-open connection for the better part
/// of an hour: if the peer's kernel never sends a FIN (it was unplugged, it
/// panicked, a NAT box silently dropped the flow) the socket stays "connected"
/// until TCP's own retransmit budget runs out. Nothing arrives, nothing
/// errors, and the session simply hangs. That is the single most annoying
/// failure mode of plain `ssh`, and the only cure is to send something
/// periodically and give up when the answers stop.
///
/// russh implements this as `SSH_MSG_GLOBAL_REQUEST` keepalives (the same
/// mechanism OpenSSH's `ServerAliveInterval` uses) and counts unanswered ones
/// against `keepalive_max`, exactly as `ServerAliveCountMax` does. Note the
/// detail from russh's own loop: *any* inbound traffic resets the counter, so
/// a busy session never pays for the probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keepalive {
    /// How often to probe when the link is otherwise silent.
    pub interval: Option<Duration>,
    /// How many probes may go unanswered before the link is declared dead.
    /// Zero means "never give up", which is almost always the wrong answer.
    pub max_missed: u32,
    /// Hard cap on total silence, independent of the probes. `None` for an
    /// interactive session: a shell sitting at a prompt overnight is idle,
    /// not broken, and the keepalives already prove the peer is alive.
    pub inactivity_timeout: Option<Duration>,
}

impl Keepalive {
    /// The sidecar profile: probe every 30 seconds and never time out on
    /// inactivity. This is byte-for-byte the behaviour the SFTP sidecar and
    /// the RFB tunnel shipped with before this crate existed, kept so the
    /// extraction changed nothing for them.
    ///
    /// `max_missed` is 3, which is russh's own default and gives a 90 second
    /// worst case. Fine for a background file transfer, far too slow for a
    /// human staring at a frozen prompt, which is what [`Self::interactive`]
    /// is for.
    pub const fn sidecar() -> Self {
        Self {
            interval: Some(Duration::from_secs(30)),
            max_missed: 3,
            inactivity_timeout: None,
        }
    }

    /// The interactive profile, for a remote shell.
    ///
    /// Five seconds between probes and three misses, so a dead link is called
    /// within about 15 seconds instead of the several minutes TCP would take
    /// on its own. That is quick enough that a reconnect feels like a hiccup
    /// rather than a hang, and slow enough that a satellite link or a laptop
    /// waking from sleep is not torn down for one late reply.
    pub const fn interactive() -> Self {
        Self {
            interval: Some(Duration::from_secs(5)),
            max_missed: 3,
            inactivity_timeout: None,
        }
    }

    /// The worst case time to notice a dead peer, for logs and for tests that
    /// need to wait it out.
    pub fn detection_window(&self) -> Option<Duration> {
        self.interval
            .map(|i| i.saturating_mul(self.max_missed.max(1)))
    }
}

impl Default for Keepalive {
    fn default() -> Self {
        Self::sidecar()
    }
}

/// The russh client handler. Its only job is the host-key decision.
pub struct ClientHandler {
    host: String,
    port: u16,
    verifier: Arc<dyn HostKeyVerifier + Send + Sync + 'static>,
    decision: Arc<Mutex<Option<HostKeyDecision>>>,
}

// russh declares `Handler` with return-position `impl Future` rather than
// `#[async_trait]`, so a plain `async fn` in the impl is what matches now.
impl russh::client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_key: &russh::keys::PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        // Since russh 0.65 a server may present a host certificate. Trust on
        // first use is about the host's own key, so the decision and the
        // fingerprint are over that key whether or not a certificate came
        // wrapped around it; a plain key is fingerprinted exactly as before.
        let server_public_key = server_key.public_key();
        let fingerprint = server_public_key.fingerprint(HashAlg::Sha256).to_string();
        let key_type = server_public_key.algorithm().as_str().to_string();
        let decision = self
            .verifier
            .verify(&self.host, self.port, &key_type, &fingerprint);
        let accept = matches!(decision, HostKeyDecision::Trusted);
        if !accept {
            tracing::warn!(
                host = %self.host, port = self.port, %key_type,
                "ssh host key not accepted: {decision:?}"
            );
        }
        *self.decision.lock() = Some(decision);
        Ok(accept)
    }
}

/// An authenticated SSH connection, ready for channels.
pub type SshHandle = russh::client::Handle<ClientHandler>;

/// Dial the SSH server, verify its host key (TOFU) and authenticate, using
/// the [`Keepalive::sidecar`] profile.
///
/// The host-key outcomes come back as the dedicated error variants
/// ([`Error::HostKeyUnknown`] / [`Error::HostKeyChanged`]) so the shell can
/// prompt or hard-stop; everything else is a plain connect failure. Boxed for
/// the region reason documented on [`BoxFuture`].
pub fn connect_and_authenticate<'a>(
    cfg: &'a SshConfig,
    verifier: Arc<dyn HostKeyVerifier + Send + Sync + 'static>,
) -> BoxFuture<'a, Result<SshHandle>> {
    connect_and_authenticate_with(cfg, verifier, Keepalive::sidecar())
}

/// As [`connect_and_authenticate`], but with an explicit liveness profile.
///
/// A remote shell wants [`Keepalive::interactive`]: a human notices a frozen
/// terminal in seconds, so waiting 90 for the transport to admit it is dead
/// is the difference between a blip and a bug report.
pub fn connect_and_authenticate_with<'a>(
    cfg: &'a SshConfig,
    verifier: Arc<dyn HostKeyVerifier + Send + Sync + 'static>,
    keepalive: Keepalive,
) -> BoxFuture<'a, Result<SshHandle>> {
    Box::pin(connect_and_authenticate_inner(cfg, verifier, keepalive))
}

/// Decide the server's host key and nothing else: dial, let the key
/// verification in the handler run, and drop the connection.
///
/// This exists so a caller can get the trust decision (and therefore the
/// fingerprint to show somebody) BEFORE it commits to a session. It stops
/// after the key exchange, which is where the host key is presented, so it
/// costs no authentication attempt: no key is decrypted, no agent is asked,
/// and no server's failed-auth counter moves. `Ok(())` means the key is
/// already trusted.
///
/// Prefer it to a throwaway [`connect_and_authenticate`] when the only
/// question is the host key.
pub fn check_host_key<'a>(
    cfg: &'a SshConfig,
    verifier: Arc<dyn HostKeyVerifier + Send + Sync + 'static>,
) -> BoxFuture<'a, Result<()>> {
    Box::pin(async move {
        // Dropping the handle tears the transport down; there is nothing to
        // close politely, the connection never got past the handshake.
        let _handle = connect_only(cfg, verifier, Keepalive::sidecar()).await?;
        Ok(())
    })
}

async fn connect_and_authenticate_inner(
    cfg: &SshConfig,
    verifier: Arc<dyn HostKeyVerifier + Send + Sync + 'static>,
    keepalive: Keepalive,
) -> Result<SshHandle> {
    if !matches!(cfg.auth, SshAuth::Agent) {
        let mut ssh = connect_only(cfg, verifier, keepalive).await?;
        authenticate(&mut ssh, cfg).await?;
        return Ok(ssh);
    }

    // Dialled before the turn at the agent is taken, not under it. The gate
    // is for the agent conversation and nothing else: held across the dial,
    // one computer that does not answer kept every other agent sign in in
    // the app waiting out its connect timeout, again on each retry, and an
    // unknown host key waited in the same queue to be asked about.
    let mut ssh = connect_only(cfg, verifier.clone(), keepalive).await?;

    // A connection that has finished its handshake is on the server's clock
    // (OpenSSH drops one that has not signed in after `LoginGraceTime`, two
    // minutes by default), and a sign in ahead of this one can take longer
    // than that while a person finds their master password. So the live
    // connection only queues for a moment. After that it is given up, the
    // place in the queue is kept, and the computer is dialled again when the
    // turn comes: the one dial left under the gate, to a machine that
    // answered seconds ago.
    let turn = AGENT_GATE.lock();
    tokio::pin!(turn);
    let _agent_turn = match tokio::time::timeout(AGENT_QUEUE_WITH_A_CONNECTION, &mut turn).await {
        Ok(guard) => guard,
        Err(_) => {
            drop(ssh);
            let guard = turn.await;
            ssh = connect_only(cfg, verifier, keepalive).await?;
            guard
        }
    };
    authenticate(&mut ssh, cfg).await?;
    Ok(ssh)
}

/// The handshake half of a connect: everything up to and including the host
/// key decision, with no authentication.
async fn connect_only(
    cfg: &SshConfig,
    verifier: Arc<dyn HostKeyVerifier + Send + Sync + 'static>,
    keepalive: Keepalive,
) -> Result<SshHandle> {
    let decision = Arc::new(Mutex::new(None));
    let handler = ClientHandler {
        host: cfg.host.clone(),
        port: cfg.port,
        verifier,
        decision: decision.clone(),
    };

    let ssh_config = Arc::new(russh::client::Config {
        inactivity_timeout: keepalive.inactivity_timeout,
        keepalive_interval: keepalive.interval,
        keepalive_max: keepalive.max_missed as usize,
        // russh defaults this to false, and a tunnelled session pays for that
        // on every keystroke and every mouse move. The direct TCP path sets
        // `TCP_NODELAY` deliberately and says why
        // (`crates/vnc-transport/src/tcp.rs`: a 40 ms Nagle delay on a
        // mouse-move packet is not something a person will forgive), but a
        // session tunnelled over SSH never goes through `vnc-transport` at
        // all: `vnc-core`'s connection path hands it this socket instead. So
        // the option has to be set again here, or the whole input path
        // silently gets Nagle back the moment somebody ticks "SSH tunnel".
        // Keep the two consistent.
        nodelay: true,
        ..Default::default()
    });

    let connecting =
        russh::client::connect(ssh_config, (resolver_host(&cfg.host), cfg.port), handler);
    let ssh = match tokio::time::timeout(cfg.connect_timeout(), connecting).await {
        Err(_) => return Err(Error::Timeout),
        Ok(Ok(handle)) => handle,
        Ok(Err(e)) => {
            // A failed connect is usually a network problem, but if the
            // handler rejected the key we have a much better answer.
            return Err(match decision.lock().take() {
                Some(HostKeyDecision::Unknown {
                    key_type,
                    fingerprint,
                }) => Error::HostKeyUnknown {
                    host: cfg.host.clone(),
                    port: cfg.port,
                    key_type,
                    fingerprint,
                },
                Some(HostKeyDecision::Changed {
                    expected, actual, ..
                }) => Error::HostKeyChanged {
                    host: cfg.host.clone(),
                    port: cfg.port,
                    expected,
                    actual,
                },
                _ => Error::Connect {
                    host: cfg.host.clone(),
                    port: cfg.port,
                    reason: e.to_string(),
                },
            });
        }
    };
    Ok(ssh)
}

/// Boxed for the region reason documented on [`BoxFuture`]: russh's
/// `authenticate_*` futures hold `&mpsc::Sender<client::Msg>` across an await,
/// which is not higher-ranked `Send`. Pinning the region here keeps the
/// caller's future `Send`, which Tauri commands require.
fn authenticate<'a>(ssh: &'a mut SshHandle, cfg: &'a SshConfig) -> BoxFuture<'a, Result<()>> {
    Box::pin(authenticate_inner(ssh, cfg))
}

async fn authenticate_inner(ssh: &mut SshHandle, cfg: &SshConfig) -> Result<()> {
    let ok = match &cfg.auth {
        // russh 0.62 returns `AuthResult` (which can also report "accepted but
        // more factors required") instead of a bare bool. Only outright
        // success counts here.
        SshAuth::Password(password) => ssh
            .authenticate_password(cfg.username.clone(), password.clone())
            .await
            .map_err(Error::ssh)?
            .success(),
        SshAuth::KeyFile { path, passphrase } => {
            let path = path.clone();
            let passphrase = passphrase.clone();
            let display = path.display().to_string();
            // Reading and decrypting a key is blocking, CPU-bound work, and
            // a v3 PPK deliberately makes it more so: Argon2 with PuTTY's
            // default parameters is tens of milliseconds of pure CPU.
            let key =
                tokio::task::spawn_blocking(move || load_key_file(&path, passphrase.as_deref()))
                    .await
                    .map_err(|e| Error::Other(e.to_string()))?
                    .map_err(|reason| Error::Key {
                        path: display,
                        reason,
                    })?;
            authenticate_with_key(ssh, &cfg.username, Arc::new(key)).await?
        }
        SshAuth::Agent => authenticate_with_agent(ssh, &cfg.username).await?,
    };
    if !ok {
        return Err(Error::Auth {
            user: cfg.username.clone(),
        });
    }
    Ok(())
}

/// Read a private key file in whichever format it is actually in.
///
/// PuTTY's `.ppk` is decided by content, not by the extension: these files
/// get renamed, and a key that works in PuTTY should not stop working here
/// because someone dropped the suffix. Everything else goes to russh, which
/// covers the OpenSSH container and the older PEM/PKCS#8 files.
///
/// Returns the reason as a plain string because the two loaders have
/// unrelated error types and the caller only ever shows this to a person.
pub fn load_key_file(
    path: &Path,
    passphrase: Option<&str>,
) -> std::result::Result<PrivateKey, String> {
    let path = expand_home(path);
    let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
    if crate::ppk::is_ppk(&bytes) {
        return crate::ppk::load(&bytes, passphrase).map_err(|e| e.to_string());
    }
    russh::keys::decode_secret_key(
        &String::from_utf8(bytes).map_err(|_| "not a text key file".to_string())?,
        passphrase,
    )
    .map_err(|e| e.to_string())
}

/// Turn a leading `~` into the home directory.
///
/// `~/.ssh/id_ed25519` is how everybody writes the path to a key, including
/// every piece of documentation and the placeholder in this app's own host
/// editor. Nothing below this expands it: a shell does that before the path
/// ever reaches a program, and a path typed into a text box has no shell in
/// front of it, so it arrives as a literal `~` directory that does not exist.
///
/// Only a leading `~/` (or a bare `~`) is expanded. `~user` is a different
/// lookup with different answers per platform, and guessing at it would turn
/// a wrong path into a *different* wrong path.
fn expand_home(path: &Path) -> PathBuf {
    let Some(text) = path.to_str() else {
        return path.to_path_buf();
    };
    let rest = if text == "~" {
        ""
    } else if let Some(rest) = text.strip_prefix("~/").or_else(|| text.strip_prefix("~\\")) {
        rest
    } else {
        return path.to_path_buf();
    };
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    match home {
        Some(home) if rest.is_empty() => home,
        Some(home) => home.join(rest),
        None => path.to_path_buf(),
    }
}

/// RSA keys need an explicit signature hash: `ssh-rsa` (SHA-1) is refused by
/// every current OpenSSH, so try SHA-512 then SHA-256 before giving up.
fn authenticate_with_key<'a>(
    ssh: &'a mut SshHandle,
    username: &'a str,
    key: Arc<russh::keys::PrivateKey>,
) -> BoxFuture<'a, Result<bool>> {
    Box::pin(authenticate_with_key_inner(ssh, username, key))
}

async fn authenticate_with_key_inner(
    ssh: &mut SshHandle,
    username: &str,
    key: Arc<russh::keys::PrivateKey>,
) -> Result<bool> {
    let hashes: &[Option<HashAlg>] = if key.algorithm().is_rsa() {
        &[Some(HashAlg::Sha512), Some(HashAlg::Sha256), None]
    } else {
        &[None]
    };
    for hash in hashes {
        // `PrivateKeyWithHashAlg::new` is infallible as of russh 0.62; it used
        // to return a Result.
        let with_hash = PrivateKeyWithHashAlg::new(key.clone(), *hash);
        match ssh
            .authenticate_publickey(username.to_string(), with_hash)
            .await
        {
            Ok(result) if result.success() => return Ok(true),
            Ok(_) => continue,
            Err(e) => return Err(Error::ssh(e)),
        }
    }
    Ok(false)
}

fn authenticate_with_agent<'a>(
    ssh: &'a mut SshHandle,
    username: &'a str,
) -> BoxFuture<'a, Result<bool>> {
    Box::pin(authenticate_with_agent_inner(ssh, username))
}

/// One agent sign in at a time, across the whole app.
///
/// Bitwarden's agent answers one request at a time and drops the one it was
/// working on when another arrives, which then waits out its full minute. Two
/// tabs opened together would do exactly that to each other. Other agents do
/// not care, and a sign in is short, so everybody queues. Held by
/// [`connect_and_authenticate_inner`] around the agent conversation only,
/// never around a dial that somebody else is waiting behind.
static AGENT_GATE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// How long a connection that has finished its handshake waits for its turn
/// at the agent before it is dropped and dialled again when the turn comes.
/// An ordinary sign in ahead of it is over in well under this; what is not is
/// a person unlocking a vault, and that must not be waited out on the
/// server's `LoginGraceTime`.
const AGENT_QUEUE_WITH_A_CONNECTION: Duration = Duration::from_secs(10);

/// How long an agent may take to list its keys. Bitwarden, asked before its
/// vault has been unlocked once, brings its window forward and waits up to a
/// minute for the person; a limit under that would report "no agent" to
/// somebody who was in the middle of typing their master password.
const AGENT_LIST_TIMEOUT: Duration = Duration::from_secs(75);

/// The same question put to an agent this went looking for, after another
/// agent's keys were already offered and refused. By then the likelier
/// reading is "this server does not want any of my keys", and a password
/// prompt is waiting behind this call, so it gets seconds rather than the
/// minute an unlock would need. An unlocked vault answers in milliseconds.
const AGENT_LIST_TIMEOUT_AFTER_REFUSAL: Duration = Duration::from_secs(5);

/// How long one signature may take. Bitwarden can wait a minute for an unlock
/// and then another for the person to approve the use of the key.
const AGENT_SIGN_TIMEOUT: Duration = Duration::from_secs(135);

/// How long to wait for `endpoint` to list its keys.
///
/// The short wait is for an agent this went looking for on its own, once
/// another agent's keys were offered and refused. On Windows that is the stock
/// OpenSSH pipe (Bitwarden's, when it owns it) and Pageant; on macOS and
/// Linux, the Bitwarden sockets. An agent the person named keeps the full
/// wait wherever it comes in the order.
fn list_timeout(after_a_refusal: bool, endpoint: &crate::agent::AgentEndpoint) -> Duration {
    if after_a_refusal && endpoint.well_known {
        AGENT_LIST_TIMEOUT_AFTER_REFUSAL
    } else {
        AGENT_LIST_TIMEOUT
    }
}

/// The server hung up in the middle of the sign in, before it had refused a
/// single key.
///
/// Only for that case, because this is an [`Error::Ssh`], which the session
/// supervisor reads as a dropped link and dials again. That is right for a
/// connection that went away while an agent was still being waited on. It is
/// wrong once keys have been refused: a server that hangs up then has had
/// enough of them (OpenSSH after `MaxAuthTries`), every new connection would
/// offer the same keys again, and the password that comes after the agent
/// would never be reached. That ending is a failed sign in, `Ok(false)`.
///
/// The wording is constrained by the webview, which still reads a failed
/// connect by the words in its reason (`diagnose.ts`): "auth", "password" or
/// "credential" make it a rejected password, "refused" a closed port, and so
/// on. The test beside this function lists them.
fn closed_during_sign_in() -> Error {
    Error::Ssh(
        "the server closed the connection during sign in, before it had turned down a key; it may have stopped waiting for the agent (LoginGraceTime)"
            .into(),
    )
}

/// Whether this offer is one the server has already refused on this
/// connection.
///
/// Every refused offer counts against the server's `MaxAuthTries` (six in
/// OpenSSH). The same key held by a second agent is the same request again
/// and the same answer, and it is usual to hold one's keys twice: imported
/// into Bitwarden and still in ssh-agent, or in the OpenSSH agent and in
/// Pageant.
fn already_refused(
    refused: &[(KeyData, Option<HashAlg>)],
    key: &PublicKey,
    hash: Option<HashAlg>,
) -> bool {
    refused
        .iter()
        .any(|(data, with)| data == key.key_data() && *with == hash)
}

/// Whether a failed key listing is only Pageant not being there.
///
/// `connect_pageant` cannot fail for a Pageant that is not running: its
/// window is looked for when a request is sent, not when the stream is made,
/// and the answer to that request is then an early end of the stream. Read as
/// an agent that "would not list its keys", it told every Windows machine
/// without Pageant to unlock a password manager it does not have.
fn pageant_is_not_there(endpoint: &crate::agent::AgentEndpoint, e: &russh::keys::Error) -> bool {
    endpoint.transport == crate::agent::Transport::Pageant
        && matches!(e, russh::keys::Error::IO(io) if io.kind() == std::io::ErrorKind::UnexpectedEof)
}

async fn authenticate_with_agent_inner(ssh: &mut SshHandle, username: &str) -> Result<bool> {
    // What an RSA key is offered with. An RSA key has to be signed with
    // SHA-2: `ssh-rsa` (SHA-1) is refused by every current OpenSSH, and
    // Bitwarden's agent refuses to produce it at all. Leaving the choice to
    // the agent, as this used to, meant SHA-1.
    //
    // A server that says what it takes is believed. One that does not say is
    // either current (and takes SHA-256) or too old to have heard of SHA-2
    // (and takes only `ssh-rsa`), so both are tried, in that order.
    //
    // Asked the first time an agent turns out to hold an RSA key and not
    // before: russh waits a second for a server that never says, and a sign
    // in with no RSA key in it has no use for the answer.
    let mut rsa_hashes: Option<Vec<Option<HashAlg>>> = None;
    const NOT_RSA: &[Option<HashAlg>] = &[None];

    // What went wrong at each agent that was there, for the error if nothing
    // signs in. Agents this went looking for and did not find are not in it.
    let mut problems: Vec<String> = Vec::new();
    // Agents that would not sign with a key the server had said yes to.
    let mut declined: Vec<String> = Vec::new();
    // Every offer the server has refused on this connection, so that none is
    // made twice; see `already_refused`.
    let mut refused: Vec<(KeyData, Option<HashAlg>)> = Vec::new();

    'agents: for endpoint in crate::agent::endpoints() {
        if ssh.is_closed() {
            if refused.is_empty() {
                return Err(closed_during_sign_in());
            }
            break 'agents;
        }
        let mut agent = match crate::agent::connect(&endpoint).await {
            Ok(agent) => agent,
            Err(crate::agent::Unreachable::Absent) => {
                tracing::debug!("{} is not there", endpoint.label);
                continue;
            }
            Err(crate::agent::Unreachable::Failed(why)) => {
                tracing::debug!("{} is unavailable: {why}", endpoint.label);
                problems.push(format!("{}: {why}", endpoint.label));
                continue;
            }
        };
        tracing::debug!("asking {} for its keys", endpoint.label);
        let list_timeout = list_timeout(!refused.is_empty(), &endpoint);
        let identities = match tokio::time::timeout(list_timeout, agent.request_identities()).await
        {
            Ok(Ok(identities)) => identities,
            // The connection to the agent broke, or what it sent could not
            // be read. A refusal does not come this way: see below.
            Ok(Err(e)) => {
                if pageant_is_not_there(&endpoint, &e) {
                    tracing::debug!("{} is not there", endpoint.label);
                    continue;
                }
                problems.push(format!(
                    "{} would not list its keys (if it is a password manager, unlock it): {e}",
                    endpoint.label
                ));
                continue;
            }
            Err(_) => {
                problems.push(format!("{} did not answer", endpoint.label));
                continue;
            }
        };
        if identities.is_empty() {
            // russh reads every answer that is not a list of keys as a list
            // of none, a refusal (SSH_AGENT_FAILURE) included, and a refusal
            // is what a locked vault answers once its unlock prompt was
            // dismissed or timed out. So "no keys" cannot be told from
            // "locked" here, and the sentence has to be true of both.
            problems.push(format!(
                "{} listed no keys (it holds none, or it is locked and has to be unlocked first)",
                endpoint.label
            ));
            continue;
        }
        // Whether this agent's refusal to sign has been written down yet:
        // once is enough, however many of its keys it says no to.
        let mut said_declined = false;
        for identity in identities {
            // russh 0.62 hands back `AgentIdentity`, which may wrap a
            // certificate rather than a bare key, and
            // `authenticate_publickey_with` takes the public key plus an
            // explicit signature hash.
            let key = identity.public_key().into_owned();
            let hashes: &[Option<HashAlg>] = if key.algorithm().is_rsa() {
                if rsa_hashes.is_none() {
                    rsa_hashes = Some(match ssh.best_supported_rsa_hash().await {
                        Ok(Some(hash)) => vec![hash],
                        _ => vec![Some(HashAlg::Sha256), None],
                    });
                }
                rsa_hashes.as_deref().unwrap_or(NOT_RSA)
            } else {
                NOT_RSA
            };
            for &hash in hashes {
                if already_refused(&refused, &key, hash) {
                    continue;
                }
                // Boxed for the region reason documented on `BoxFuture`.
                let attempt: BoxFuture<
                    '_,
                    std::result::Result<russh::client::AuthResult, russh::AgentAuthError>,
                > = Box::pin(ssh.authenticate_publickey_with(
                    username.to_string(),
                    key.clone(),
                    hash,
                    &mut agent,
                ));
                // Bound first, so the borrow of `ssh` has ended by the time
                // it is asked whether it is still open.
                let outcome = tokio::time::timeout(AGENT_SIGN_TIMEOUT, attempt).await;
                match outcome {
                    Ok(Ok(russh::client::AuthResult::Success)) => return Ok(true),
                    Ok(Ok(russh::client::AuthResult::Failure {
                        remaining_methods, ..
                    })) => {
                        refused.push((key.key_data().clone(), hash));
                        // A closed connection reads as a refusal with nothing
                        // left to try, so it is told apart first. Hanging up
                        // on a key is a refusal too, and the last one this
                        // connection will get: see `closed_during_sign_in`
                        // for why it is not reported as a dropped link.
                        if ssh.is_closed() {
                            tracing::warn!(
                                "the server closed the connection on a key from {}; it may allow fewer keys than it was offered (MaxAuthTries)",
                                endpoint.label
                            );
                            break 'agents;
                        }
                        // The server has said no key will do (a host that
                        // only takes a password, say). Asking another agent,
                        // which may put an unlock prompt on the screen, would
                        // only delay the password prompt that comes next.
                        if !remaining_methods.contains(&russh::MethodKind::PublicKey) {
                            return Ok(false);
                        }
                    }
                    Ok(Err(e)) => {
                        tracing::debug!("{} would not sign: {e}", endpoint.label);
                        if ssh.is_closed() {
                            if refused.is_empty() {
                                return Err(closed_during_sign_in());
                            }
                            break 'agents;
                        }
                        // The agent is only asked to sign once the server
                        // has said yes to the key, so this is the agent's no
                        // (not approved, or not in the unlocked vault), and
                        // it is reported as that rather than as a sign in
                        // the server refused.
                        if !said_declined {
                            declined.push(format!(
                                "{} would not sign with a key the server accepted (approve the request, or unlock it): {e}",
                                endpoint.label
                            ));
                            said_declined = true;
                        }
                        // Another hash would be the same answer and, for an
                        // agent that asks, the same question to the person
                        // again.
                        break;
                    }
                    // Abandoning a signature leaves both the agent and the
                    // SSH connection in the middle of an exchange, so this
                    // attempt ends here rather than moving on to another key.
                    Err(_) => {
                        return Err(Error::AgentDeclined(format!(
                            "{} did not sign in time; it may be waiting for you to unlock it or to approve the use of the key",
                            endpoint.label
                        )));
                    }
                }
            }
        }
    }

    if !declined.is_empty() {
        // The server would have taken a key and the agent holding it said
        // no. That is the agent's doing, and no password typed into a prompt
        // is the answer to it.
        declined.append(&mut problems);
        return Err(Error::AgentDeclined(declined.join("; ")));
    }
    if !refused.is_empty() {
        // Keys were offered and the server took none of them: that is a
        // failed sign in, not a missing agent.
        return Ok(false);
    }
    Err(Error::Agent(if problems.is_empty() {
        no_agent_found().to_string()
    } else {
        problems.join("; ")
    }))
}

/// What to say when there was no agent anywhere this looked.
fn no_agent_found() -> &'static str {
    if cfg!(windows) {
        "neither the OpenSSH agent pipe nor Pageant answered. For Bitwarden, switch on its SSH agent and disable the Windows service \"OpenSSH Authentication Agent\", which otherwise holds the pipe"
    } else {
        "SSH_AUTH_SOCK is not set and the Bitwarden desktop app's SSH agent is not running"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Finding: on Windows the short wait after a refusal never applied,
    /// because no Windows endpoint was marked as one this module went looking
    /// for. A locked Bitwarden behind the stock pipe then held the password
    /// prompt for the full 75 seconds.
    #[test]
    fn after_a_refusal_the_stock_windows_agents_get_the_short_wait() {
        use crate::agent::{candidates, AgentEnv, Desktop};
        let env = AgentEnv {
            ssh_auth_sock: Some(r"\\.\pipe\my-agent".into()),
            ..AgentEnv::default()
        };
        let list = candidates(Desktop::Windows, &env);
        let [chosen, stock, pageant] = &list[..] else {
            panic!("expected the chosen pipe, the stock pipe and Pageant: {list:?}");
        };
        // Nothing refused yet: everybody gets the full minute and more.
        for endpoint in [chosen, stock, pageant] {
            assert_eq!(list_timeout(false, endpoint), AGENT_LIST_TIMEOUT);
        }
        // After a refusal, only the agent the person named keeps it.
        assert_eq!(list_timeout(true, chosen), AGENT_LIST_TIMEOUT);
        assert_eq!(list_timeout(true, stock), AGENT_LIST_TIMEOUT_AFTER_REFUSAL);
        assert_eq!(
            list_timeout(true, pageant),
            AGENT_LIST_TIMEOUT_AFTER_REFUSAL
        );
    }

    /// The same rule on the other platforms, where the agents this went
    /// looking for are the Bitwarden sockets.
    #[test]
    fn after_a_refusal_the_bitwarden_sockets_get_the_short_wait() {
        use crate::agent::{candidates, AgentEnv, Desktop};
        let env = AgentEnv {
            ssh_auth_sock: Some("/run/user/1000/keyring/ssh".into()),
            home: Some("/home/ana".into()),
            ..AgentEnv::default()
        };
        let list = candidates(Desktop::Linux, &env);
        assert_eq!(list_timeout(true, &list[0]), AGENT_LIST_TIMEOUT);
        for bitwarden in &list[1..] {
            assert_eq!(
                list_timeout(true, bitwarden),
                AGENT_LIST_TIMEOUT_AFTER_REFUSAL
            );
        }
        assert!(AGENT_LIST_TIMEOUT_AFTER_REFUSAL < AGENT_LIST_TIMEOUT);
    }

    /// The sidecar profile must stay exactly what the SFTP and tunnel code
    /// used before this crate existed, or the extraction silently changed the
    /// behaviour of a shipping feature.
    #[test]
    fn the_sidecar_profile_is_the_pre_extraction_behaviour() {
        let k = Keepalive::sidecar();
        assert_eq!(k.interval, Some(Duration::from_secs(30)));
        assert_eq!(k.inactivity_timeout, None);
    }

    /// The whole point of the interactive profile: a human must not sit in
    /// front of a frozen terminal for a minute and a half.
    #[test]
    fn an_interactive_link_is_declared_dead_within_twenty_seconds() {
        let window = Keepalive::interactive()
            .detection_window()
            .expect("interactive keepalive must probe");
        assert!(
            window <= Duration::from_secs(20),
            "detection window {window:?} is too slow for a shell"
        );
    }

    /// An idle shell at a prompt overnight is not a broken shell. Only the
    /// unanswered probes may end a session, never mere silence.
    #[test]
    fn neither_profile_tears_down_a_merely_idle_session() {
        assert_eq!(Keepalive::sidecar().inactivity_timeout, None);
        assert_eq!(Keepalive::interactive().inactivity_timeout, None);
    }

    /// A key path typed into a text box never met a shell, so the `~` that
    /// every piece of SSH documentation writes has to be expanded here.
    #[test]
    fn a_leading_tilde_becomes_the_home_directory() {
        let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
            return;
        };
        assert_eq!(
            expand_home(Path::new("~/.ssh/id_ed25519")),
            home.join(".ssh/id_ed25519")
        );
        assert_eq!(expand_home(Path::new("~")), home);
    }

    /// Everything else is left exactly as written: an absolute path is
    /// already an answer, and `~user` is a lookup this deliberately does not
    /// guess at.
    #[test]
    fn other_paths_are_left_alone() {
        for path in ["/etc/keys/id_rsa", "keys/id_rsa", "~someone/.ssh/id_rsa"] {
            assert_eq!(expand_home(Path::new(path)), PathBuf::from(path));
        }
    }

    /// One computer that does not answer must not keep an agent sign in to
    /// another computer waiting. The turn at the agent used to be taken
    /// before the dial, so it did, for the whole connect timeout and again
    /// on every retry.
    #[tokio::test]
    async fn a_dial_that_is_not_answered_does_not_hold_up_another_agent_sign_in() {
        use crate::hostkey::TrustAll;
        use tokio::net::TcpListener;

        // Accepts and never says a word: a sign in to it sits in its
        // handshake until the connect timeout.
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_port = silent.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = silent.accept().await {
                held.push(stream);
            }
        });
        // Accepts and hangs up: a sign in to it is over at once.
        let abrupt = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let abrupt_port = abrupt.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = abrupt.accept().await {
                drop(stream);
            }
        });

        // `SshConfig::new` signs in with an agent.
        let config = |port: u16| SshConfig {
            port,
            connect_timeout_ms: 20_000,
            ..SshConfig::new("127.0.0.1", "nobody")
        };
        let verifier: Arc<dyn HostKeyVerifier + Send + Sync + 'static> = Arc::new(TrustAll);

        let unanswered = config(silent_port);
        let its_verifier = verifier.clone();
        let waiting = tokio::spawn(async move {
            connect_and_authenticate(&unanswered, its_verifier)
                .await
                .map(|_| ())
        });
        // Long enough for that sign in to be in the middle of its dial.
        tokio::time::sleep(Duration::from_millis(300)).await;

        let hung_up_on = config(abrupt_port);
        let began = std::time::Instant::now();
        let outcome = connect_and_authenticate(&hung_up_on, verifier).await;
        assert!(outcome.is_err());
        assert!(
            began.elapsed() < Duration::from_secs(5),
            "an agent sign in waited {:?} behind another computer's dial",
            began.elapsed()
        );
        waiting.abort();
    }

    /// A key the server has refused is not offered to it again from a second
    /// agent: the same key under another comment is still the same key, and
    /// only the same key with another signature hash is a different offer.
    #[test]
    fn a_refused_key_is_not_offered_again_from_another_agent() {
        const ED25519: &str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti";
        const OTHER: &str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB9dG4kjRhQTtWTVzd2t27+t0DEHBPW7iOD23TUiYLio";
        let key = |text: &str| PublicKey::from_openssh(text).unwrap();

        let in_ssh_agent = key(&format!("{ED25519} ana@laptop"));
        let in_bitwarden = key(&format!("{ED25519} Front desk (Bitwarden)"));
        assert_ne!(in_ssh_agent, in_bitwarden, "the comments differ");

        let mut refused = Vec::new();
        assert!(!already_refused(&refused, &in_ssh_agent, None));
        refused.push((in_ssh_agent.key_data().clone(), None));
        assert!(already_refused(&refused, &in_bitwarden, None));
        assert!(!already_refused(
            &refused,
            &in_bitwarden,
            Some(HashAlg::Sha256)
        ));
        assert!(!already_refused(&refused, &key(OTHER), None));
    }

    /// Only Pageant, and only the early end of the stream that a Pageant
    /// which is not running produces, is passed over in silence.
    #[test]
    fn only_a_pageant_that_is_not_running_is_passed_over() {
        use crate::agent::{AgentEndpoint, Transport};
        let eof = || {
            russh::keys::Error::IO(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "early eof",
            ))
        };
        let pageant = AgentEndpoint {
            label: "Pageant".into(),
            transport: Transport::Pageant,
            well_known: false,
        };
        let pipe = AgentEndpoint {
            label: "the OpenSSH agent pipe".into(),
            transport: Transport::Pipe(r"\\.\pipe\openssh-ssh-agent".into()),
            well_known: false,
        };
        assert!(pageant_is_not_there(&pageant, &eof()));
        assert!(!pageant_is_not_there(&pipe, &eof()));
        assert!(!pageant_is_not_there(
            &pageant,
            &russh::keys::Error::AgentFailure
        ));
    }

    /// The webview reads a reason by the words in it (`ui/src/lib/diagnose.ts`).
    /// With one of the first three this would be a rejected password, and
    /// its Reconnect would ask for one; each of the others is the trigger of
    /// some other diagnosis this is not.
    #[test]
    fn a_dropped_sign_in_is_not_read_as_something_else() {
        let said = closed_during_sign_in().to_string().to_lowercase();
        for word in [
            "auth",
            "password",
            "credential",
            "cancel",
            "refused",
            "timed out",
            "timeout",
            "certificate",
            "tls",
            "reset",
            "host key",
        ] {
            assert!(!said.contains(word), "{said:?} contains {word:?}");
        }
        assert!(closed_during_sign_in().is_transient());
    }
}
