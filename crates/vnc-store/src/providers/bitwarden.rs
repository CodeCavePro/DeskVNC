//! Bitwarden, through its official command line client `bw`.
//!
//! The CLI is the supported way for another program to read a Bitwarden
//! vault: it does the sign in, the sync and the decryption, and works the
//! same against bitwarden.com, a self hosted server and Vaultwarden. This
//! module only runs it and reads its JSON.
//!
//! What crosses the process boundary, and how:
//!
//! - The master password goes to `bw unlock` in an environment variable of
//!   that one child (`--passwordenv`), never on its command line, where any
//!   process of the same user could read it.
//! - `bw unlock --raw` answers with a session key. It is kept in memory for
//!   this run, wiped by [`Bitwarden::lock`], and handed to later calls as
//!   `BW_SESSION` in their environment, again never as an argument.
//! - Signing in (`bw login`) is not done here. It may need two step login,
//!   single sign on or a new device approval, which the CLI already handles
//!   in a terminal. Until somebody has, the provider reports
//!   [`ProviderState::SignedOut`] and says what to run.
//!
//! - An item DeskVNC creates or changes goes to `bw create item` and
//!   `bw edit item` as base64 JSON on the child's stdin, never as an
//!   argument, and is built and encoded in buffers that are wiped.
//!
//! Every call passes `--nointeraction`, so a `bw` that wants to ask a
//! question fails with a message instead of waiting on a prompt nobody can
//! see.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine as _;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use super::{
    same_secret, Created, Destination, Destinations, ItemDescription, ItemState, LoginUpdate,
    NamedRef, NewLogin, OrgDestination, ProviderCaps, ProviderState, ProviderStatus,
    SecretProvider, VaultItem, VaultLogin, VaultTarget, MARKER_FIELD, MAX_TARGETS,
};
use crate::{Error, ProviderCode, Result};

const NAME: &str = "Bitwarden";
const PASSWORD_ENV: &str = "DESKVNC_BW_PASSWORD";
const SESSION_ENV: &str = "BW_SESSION";
/// Set to the full path of `bw` when it is somewhere the search below does
/// not look.
const PROGRAM_ENV: &str = "DESKVNC_BW";
/// Bitwarden's cipher type for a login. Cards, identities and notes have no
/// password to sign in with.
const LOGIN_TYPE: u64 = 1;

/// What one run of `bw` produced. `stdout` is wiped on drop because for
/// `get item` it is the item, password included.
pub struct BwOutput {
    pub success: bool,
    pub stdout: Zeroizing<String>,
    pub stderr: String,
}

/// Runs `bw`. A trait so the provider's logic is tested against recorded
/// answers rather than against somebody's real vault.
pub trait BwRunner: Send + Sync {
    /// `Err` with [`std::io::ErrorKind::NotFound`] means `bw` is not
    /// installed. `stdin`, when given, is written to the child and the pipe
    /// closed; with none the child's stdin is empty.
    fn run(
        &self,
        args: &[&str],
        env: &[(&str, &str)],
        stdin: Option<&[u8]>,
    ) -> std::io::Result<BwOutput>;
}

/// The real `bw`, found on every call so installing it does not need a
/// restart of the app. `program` is set only by the live tests, to run a
/// stand-in shaped like the real one.
struct BwCli {
    program: Option<PathBuf>,
}

impl BwRunner for BwCli {
    fn run(
        &self,
        args: &[&str],
        env: &[(&str, &str)],
        stdin: Option<&[u8]>,
    ) -> std::io::Result<BwOutput> {
        let program = self.program.clone().or_else(find_bw).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "the bw command was not found")
        })?;
        let mut command = Command::new(&program);
        command
            .args(args)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(path) = child_path(std::env::var_os("PATH").as_deref(), program.parent()) {
            command.env("PATH", path);
        }
        for (key, value) in env {
            command.env(key, value);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // CREATE_NO_WINDOW: without it every call flashes a console.
            command.creation_flags(0x0800_0000);
        }
        // A copy the writer thread owns and wipes, since it may outlive this
        // call (see `run_bounded`).
        let input = stdin.map(|bytes| Zeroizing::new(bytes.to_vec()));
        let (status, mut stdout, stderr) = run_bounded(command, timeout_for(args), input)?;
        // Moved out of its wiping wrapper only to be put straight into
        // another: valid UTF-8 is converted in place, without a copy.
        let stdout = match String::from_utf8(std::mem::take(&mut *stdout)) {
            Ok(text) => text,
            Err(e) => {
                let mut bytes = e.into_bytes();
                let text = String::from_utf8_lossy(&bytes).into_owned();
                zeroize::Zeroize::zeroize(&mut bytes);
                text
            }
        };
        Ok(BwOutput {
            success: status.success(),
            stdout: Zeroizing::new(stdout),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        })
    }
}

/// How long one `bw` call may take before it is killed.
///
/// Everything except `sync` reads the local copy of the vault and is done in
/// a second or two; the limit is for a `bw` that has stopped (a server that
/// accepts the connection and never answers, a prompt `--nointeraction` did
/// not suppress). `sync` is the one call that waits on the network by design
/// and is best effort, so it gets less: an unlock must not hang on it.
fn timeout_for(args: &[&str]) -> Duration {
    match args.first() {
        Some(&"sync") => Duration::from_secs(15),
        _ => Duration::from_secs(45),
    }
}

/// Run `command` to completion, or kill it at `limit`.
///
/// `Command::output` waits for ever, and this runs inside a connect and
/// inside the unlock dialog, where "for ever" is a window that never comes
/// back. The pipes are drained on two threads while this one polls, since a
/// child that fills a pipe nobody reads would never exit either.
///
/// What the threads read is `Zeroizing`, because for `get item` it is a
/// password, and because on a timeout they are left to finish on their own:
/// `bw` is usually `bw.cmd` starting `node`, the pipes stay open until the
/// last process holding them is gone, and waiting for that here would be the
/// very hang this exists to end.
///
/// `input` is written on a third thread for the same reason: a child that
/// fills its stdout pipe while this one blocks writing its stdin would never
/// read the rest, and neither side would move. The thread drops the pipe
/// when it has written everything, which is the child's end of input, and is
/// not waited for: a killed child breaks the pipe and the write ends.
fn run_bounded(
    mut command: Command,
    limit: Duration,
    input: Option<Zeroizing<Vec<u8>>>,
) -> std::io::Result<(std::process::ExitStatus, Zeroizing<Vec<u8>>, Vec<u8>)> {
    use std::io::{Read, Write};

    let mut child = command.spawn()?;
    if let (Some(input), Some(mut pipe)) = (input, child.stdin.take()) {
        std::thread::spawn(move || {
            let _ = pipe.write_all(&input);
            drop(pipe);
        });
    }
    let drain = |pipe: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut bytes = Zeroizing::new(Vec::new());
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut bytes);
            }
            bytes
        })
    };
    let stdout = drain(
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let stderr = drain(
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );

    let status = wait_or_kill(&mut child, limit)?;
    let stdout = stdout.join().unwrap_or_default();
    let stderr = stderr
        .join()
        .map(|bytes| bytes.to_vec())
        .unwrap_or_default();
    Ok((status, stdout, stderr))
}

/// The two things [`wait_or_kill`] does to a child process. A trait so the
/// paths that end in a kill can be tested with a child that misbehaves on
/// demand, which a real process will not do reliably.
trait Waitable {
    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>>;
    fn kill_tree(&mut self);
}

impl Waitable for std::process::Child {
    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        std::process::Child::try_wait(self)
    }
    fn kill_tree(&mut self) {
        kill_tree(self);
    }
}

/// Wait for `child` until `limit`. Every way out other than the child
/// exiting on its own kills it first: running out of time, and also an error
/// from asking whether it has exited. A `bw` left running is a vault left
/// open with nothing that will ever reap it.
fn wait_or_kill(
    child: &mut impl Waitable,
    limit: Duration,
) -> std::io::Result<std::process::ExitStatus> {
    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {}
            Err(e) => {
                child.kill_tree();
                return Err(e);
            }
        }
        if Instant::now() >= deadline {
            child.kill_tree();
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the bw command did not answer in time",
            ));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Stop a child and what it started.
///
/// Killing `bw.cmd` alone stops the command interpreter and leaves the `node`
/// it launched running, with the vault open. Windows has no process group to
/// signal, so the tree is taken down by `taskkill`; elsewhere `bw` is one
/// process and killing it is enough.
fn kill_tree(child: &mut std::process::Child) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let _ = Command::new("taskkill")
            .args(["/PID", &child.id().to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(0x0800_0000)
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Where `bw` is: `DESKVNC_BW`, then `PATH`, then the places a package
/// manager puts it that an app started from a dock or a menu has no `PATH`
/// entry for.
fn find_bw() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os(PROGRAM_ENV).map(PathBuf::from) {
        if path.is_file() {
            return Some(path);
        }
    }
    // npm installs `bw.cmd` on Windows; the standalone download is `bw.exe`.
    let names: &[&str] = if cfg!(windows) {
        &["bw.exe", "bw.cmd", "bw.bat"]
    } else {
        &["bw"]
    };
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|path| std::env::split_paths(&path).collect())
        .unwrap_or_default();
    if cfg!(unix) {
        dirs.extend(
            [
                "/opt/homebrew/bin",
                "/usr/local/bin",
                "/snap/bin",
                "/usr/bin",
            ]
            .iter()
            .map(PathBuf::from),
        );
    }
    dirs.iter()
        .flat_map(|dir| names.iter().map(move |name| dir.join(name)))
        .find(|candidate| candidate.is_file())
}

/// Where a package manager keeps `node`, for [`child_path`].
const NODE_DIRS: [&str; 4] = ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"];

/// `PATH` for the `bw` child: the directory `bw` was found in, then what this
/// process has, then where a package manager keeps `node`.
///
/// `bw` from npm or from Homebrew is a script that starts
/// `#!/usr/bin/env node`. Finding it in a directory that an app opened from
/// the Dock has no `PATH` entry for, which is why [`find_bw`] looks beyond
/// `PATH` at all, is then not enough: `env` looks for `node` on the `PATH`
/// the child was given, and every call ended as
/// "env: node: No such file or directory". The shell makes the same repair
/// before it runs `claude` (`augmented_path` in `src-tauri/src/agent`).
///
/// `None` on Windows, where a process started from the Start menu has the
/// user's whole `PATH` and there is nothing to repair.
fn child_path(path_var: Option<&OsStr>, bw_dir: Option<&Path>) -> Option<OsString> {
    if cfg!(windows) {
        return None;
    }
    std::env::join_paths(child_dirs(path_var, bw_dir, &NODE_DIRS)).ok()
}

/// The directories of [`child_path`], in order and each once.
fn child_dirs(path_var: Option<&OsStr>, bw_dir: Option<&Path>, extra: &[&str]) -> Vec<PathBuf> {
    let found = bw_dir.map(Path::to_path_buf);
    let inherited: Vec<PathBuf> = path_var
        .map(|path| std::env::split_paths(path).collect())
        .unwrap_or_default();
    let mut dirs: Vec<PathBuf> = Vec::new();
    for dir in found
        .into_iter()
        .chain(inherited)
        .chain(extra.iter().map(PathBuf::from))
    {
        // An empty entry is the current directory, which is nowhere to go
        // looking for a program to run.
        if !dir.as_os_str().is_empty() && !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    dirs
}

pub struct Bitwarden {
    runner: Box<dyn BwRunner>,
    /// The key `bw unlock` returned, while the vault is unlocked by us.
    session: Mutex<Option<Zeroizing<String>>>,
    /// Organization and collection names seen while unlocked, so describing
    /// an organization's item does not start two more `bw` processes every
    /// time. Not secret, but cleared with the session all the same: a name
    /// is something only an unlocked vault tells.
    names: Mutex<NameCache>,
    /// When `bw sync` last succeeded, so opening several hosts in a row does
    /// not wait on the server for each.
    last_sync: Mutex<Option<Instant>>,
}

#[derive(Default)]
struct NameCache {
    organizations: HashMap<String, String>,
    collections: HashMap<String, String>,
}

impl NameCache {
    fn clear(&mut self) {
        self.organizations.clear();
        self.collections.clear();
    }
}

/// What a failed call was doing, for the words of its error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Read,
    Create,
    Edit,
}

impl Default for Bitwarden {
    fn default() -> Self {
        Self::new()
    }
}

impl Bitwarden {
    pub fn new() -> Self {
        Self::with_runner(Box::new(BwCli { program: None }))
    }

    /// A provider that runs `bw` through `runner`, for tests.
    pub fn with_runner(runner: Box<dyn BwRunner>) -> Self {
        Self {
            runner,
            session: Mutex::new(None),
            names: Mutex::new(NameCache::default()),
            last_sync: Mutex::new(None),
        }
    }

    /// Forget everything this run learned from the vault.
    fn forget_names(&self) {
        self.names.lock().clear();
        *self.last_sync.lock() = None;
    }

    /// The session key held right now, for one call and for [`Self::forget`].
    fn session_key(&self) -> Option<Zeroizing<String>> {
        self.session.lock().clone()
    }

    /// Forget `used`, the key a call that found the vault locked ran with.
    ///
    /// Only that key: an unlock that finished while the call was running has
    /// stored a new one, and clearing it would lock the vault again straight
    /// after the person unlocked it.
    fn forget(&self, used: Option<&Zeroizing<String>>) {
        let mut held = self.session.lock();
        if held.as_ref().map(|k| k.as_str()) == used.map(|k| k.as_str()) {
            *held = None;
        }
    }

    /// Run `bw <args> --nointeraction` with `key`, the session key of ours to
    /// use, if any.
    ///
    /// With no key of ours the child still inherits the app's environment, so
    /// a `BW_SESSION` the person exported before starting DeskVNC is used as
    /// it stands.
    fn bw(&self, key: Option<&str>, args: &[&str], extra_env: &[(&str, &str)]) -> Result<BwOutput> {
        self.run_bw(key, args, extra_env, None)
    }

    /// [`Self::bw`] with `input` written to the child's stdin.
    fn bw_input(&self, key: Option<&str>, args: &[&str], input: &[u8]) -> Result<BwOutput> {
        self.run_bw(key, args, &[], Some(input))
    }

    fn run_bw(
        &self,
        key: Option<&str>,
        args: &[&str],
        extra_env: &[(&str, &str)],
        input: Option<&[u8]>,
    ) -> Result<BwOutput> {
        let mut env: Vec<(&str, &str)> = extra_env.to_vec();
        if let Some(key) = key {
            env.push((SESSION_ENV, key));
        }
        let mut full: Vec<&str> = args.to_vec();
        full.push("--nointeraction");
        self.runner.run(&full, &env, input).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                coded(ProviderCode::NotInstalled, NOT_INSTALLED)
            } else if e.kind() == std::io::ErrorKind::TimedOut {
                coded(ProviderCode::Timeout, TIMED_OUT)
            } else {
                provider_error(format!("could not run the bw command: {e}"))
            }
        })
    }

    /// Turn a failed `bw` call into the error the person should read.
    ///
    /// Matched on `bw`'s own words, case-insensitive, first match wins, the
    /// specific before the broad. "Locked" is matched only as "vault is
    /// locked": the bare word can be in a policy's or a collection's name.
    fn failure(&self, out: &BwOutput, used: Option<&Zeroizing<String>>, op: Op) -> Error {
        let said = out.stderr.to_lowercase();
        let has = |words: &[&str]| words.iter().any(|w| said.contains(w));
        let line = first_line(&out.stderr).unwrap_or("the bw command failed");
        if has(&["not logged in", "unauthenticated"]) {
            self.forget_names();
            return coded(ProviderCode::SignedOut, SIGNED_OUT);
        }
        if has(&["vault is locked", "master password"]) {
            // The key this call ran with no longer opens the vault.
            self.forget(used);
            self.forget_names();
            return Error::ProviderLocked {
                provider: NAME.to_string(),
            };
        }
        if op == Op::Create && (is_not_found(&out.stderr) || has(&["resource not found"])) {
            // A create names no item. The Bitwarden server answers a create
            // into a collection the person cannot write to with
            // "Resource not found.", which is not "the item is gone".
            return coded(
                ProviderCode::NoEditPermission,
                "you cannot add items to that collection",
            );
        }
        if is_not_found(&out.stderr) {
            return coded(
                ProviderCode::ItemMissing,
                "the item is no longer in your vault",
            );
        }
        if has(&["out of date"]) {
            return coded(ProviderCode::ChangedElsewhere, CHANGED_ELSEWHERE);
        }
        if has(&["edit cancelled"]) {
            return coded(ProviderCode::Archived, ARCHIVED);
        }
        if has(&["restricted by organizational policy"]) {
            return coded(ProviderCode::OrgPolicy, format!("{ORG_POLICY}: {line}"));
        }
        // The CLI's own check says "You do not have permission to edit this
        // item"; the Bitwarden server says "You do not have permissions to
        // edit this." (plural) when access changed after the last sync, and
        // Vaultwarden says "Cipher is not write accessible" or "No rights to
        // modify the collection".
        if has(&[
            "noeditpermission",
            "do not have permission",
            "don't have permission",
            "not write accessible",
            "no rights to modify the collection",
        ]) {
            return coded(
                ProviderCode::NoEditPermission,
                match op {
                    Op::Create => "you cannot add items to that collection",
                    Op::Read | Op::Edit => NO_EDIT,
                },
            );
        }
        if has(&["premium"]) {
            return coded(
                ProviderCode::PremiumRequired,
                format!("this needs a Bitwarden premium account: {line}"),
            );
        }
        if has(&["archived"]) {
            return coded(ProviderCode::Archived, ARCHIVED);
        }
        if has(&["trash", "deleted"]) {
            return coded(ProviderCode::InTrash, "the item is in Bitwarden's trash");
        }
        if has(&["policy"]) {
            return coded(ProviderCode::OrgPolicy, format!("{ORG_POLICY}: {line}"));
        }
        provider_error(line)
    }

    /// Run `bw sync`, and note when it worked.
    fn sync(&self, used: Option<&Zeroizing<String>>) -> Result<()> {
        let out = self.bw(used.map(|k| k.as_str()), &["sync"], &[])?;
        if !out.success {
            return Err(self.failure(&out, used, Op::Read));
        }
        *self.last_sync.lock() = Some(Instant::now());
        Ok(())
    }

    /// Run `bw sync` unless one succeeded within `max_age`. False when the
    /// sync was needed and failed: what is read next is the local copy as it
    /// was last synced.
    fn sync_if_stale(&self, used: Option<&Zeroizing<String>>, max_age: Duration) -> bool {
        if self
            .last_sync
            .lock()
            .is_some_and(|at| at.elapsed() < max_age)
        {
            return true;
        }
        match self.sync(used) {
            Ok(()) => true,
            Err(e) => {
                tracing::debug!("bitwarden sync before reading an item failed: {e}");
                false
            }
        }
    }

    /// The names of an organization and its collections, from the cache, or
    /// from `bw` at most once per call when one is missing. A failure here
    /// only leaves a name out.
    fn org_names(
        &self,
        used: Option<&Zeroizing<String>>,
        org: &str,
        collection_ids: &[String],
    ) -> (NamedRef, Vec<NamedRef>) {
        let (missing_org, missing_collection) = {
            let names = self.names.lock();
            (
                !names.organizations.contains_key(org),
                collection_ids
                    .iter()
                    .any(|c| !names.collections.contains_key(c)),
            )
        };
        // The id reaches `bw` as an argument, so it must be only an id.
        if valid_item_id(org) {
            if missing_org {
                self.fetch_org_name(used, org);
            }
            if missing_collection {
                if let Err(e) = self.org_collections(used, org) {
                    tracing::debug!("bitwarden collections not read: {e}");
                }
            }
        }
        let names = self.names.lock();
        let organization = NamedRef {
            id: org.to_string(),
            name: names.organizations.get(org).cloned(),
        };
        let collections = collection_ids
            .iter()
            .map(|id| NamedRef {
                id: id.clone(),
                name: names.collections.get(id).cloned(),
            })
            .collect();
        (organization, collections)
    }

    /// `bw get organization <org>` into the name cache, or a debug line.
    fn fetch_org_name(&self, used: Option<&Zeroizing<String>>, org: &str) {
        let key = used.map(|k| k.as_str());
        let out = match self.bw(key, &["get", "organization", org], &[]) {
            Ok(out) if out.success => out,
            Ok(out) => {
                tracing::debug!(
                    "bitwarden organization not read: {}",
                    first_line(&out.stderr).unwrap_or("no message")
                );
                return;
            }
            Err(e) => {
                tracing::debug!("bitwarden organization not read: {e}");
                return;
            }
        };
        match serde_json::from_str::<NamedJson>(json_from(&out.stdout, '{')) {
            Ok(NamedJson {
                id: Some(id),
                name: Some(name),
            }) => {
                self.names.lock().organizations.insert(id, name);
            }
            Ok(_) => tracing::debug!("bitwarden organization has no name"),
            Err(e) => tracing::debug!("bitwarden organization not read: {e}"),
        }
    }

    /// `bw list collections --organizationid <org>`, names cached, the ones
    /// the person cannot add to dropped. `bw` does not say reliably whether a
    /// member may add to a collection: only an explicit `readOnly: true`
    /// drops one, and the server refuses a create into the rest if it must.
    fn org_collections(
        &self,
        used: Option<&Zeroizing<String>>,
        org: &str,
    ) -> Result<Vec<NamedRef>> {
        let out = self.bw(
            used.map(|k| k.as_str()),
            &["list", "collections", "--organizationid", org],
            &[],
        )?;
        if !out.success {
            return Err(self.failure(&out, used, Op::Read));
        }
        let listed: Vec<CollectionJson> = serde_json::from_str(json_from(&out.stdout, '['))
            .map_err(|e| {
                provider_error(format!("the list of collections could not be read: {e}"))
            })?;
        let mut names = self.names.lock();
        let mut writable = Vec::new();
        for c in listed {
            let (Some(id), Some(name)) = (c.id, c.name) else {
                continue;
            };
            names.collections.insert(id.clone(), name.clone());
            if c.read_only != Some(true) && writable.len() < MAX_COLLECTIONS {
                writable.push(NamedRef {
                    id,
                    name: Some(name),
                });
            }
        }
        Ok(writable)
    }

    /// The item `bw get item` gives, parsed whole, or the mapped failure.
    /// Wrapped so it is wiped: it holds the password.
    fn get_item_value(&self, used: Option<&Zeroizing<String>>, item_id: &str) -> Result<Wiped> {
        let out = self.bw(used.map(|k| k.as_str()), &["get", "item", item_id], &[])?;
        if !out.success {
            return Err(self.failure(&out, used, Op::Read));
        }
        serde_json::from_str(json_from(&out.stdout, '{'))
            .map(Wiped)
            .map_err(|_| provider_error("the item could not be read"))
    }
}

const NOT_INSTALLED: &str =
    "the Bitwarden command line client (bw) is not installed on this computer";
const SIGNED_OUT: &str =
    "nobody is signed in to the Bitwarden command line client; run `bw login` in a terminal once";
const TIMED_OUT: &str =
    "the bw command did not answer in time; check that Bitwarden's server can be reached";
const CHANGED_ELSEWHERE: &str =
    "the item changed in Bitwarden since this host was opened; open it again";
const ARCHIVED: &str = "the item is archived in Bitwarden";
const ORG_POLICY: &str = "an organization policy does not allow this";
const NO_EDIT: &str = "you can use this item but not change it";
const LINKED_GONE: &str =
    "the linked item is no longer in the vault; choose another item in the host's Sign in section";
const LINKED_IN_TRASH: &str =
    "the linked item is in Bitwarden's trash; restore it or choose another item in the host's Sign in section";
const CREATE_TIMED_OUT: &str = "Bitwarden did not answer in time. Save again and DeskVNC checks for the item before making another.";
const UPDATE_TIMED_OUT: &str =
    "Bitwarden did not answer in time; open the item in Bitwarden to check it";
const PASSKEYS_NOT_WHOLE: &str =
    "this item has passkeys this version of bw does not print whole; change it in Bitwarden";
const PASSWORD_HIDDEN: &str =
    "Bitwarden hides this item's password from you, so DeskVNC cannot change it";

fn provider_error(message: impl Into<String>) -> Error {
    Error::Provider {
        provider: NAME.to_string(),
        message: message.into(),
    }
}

fn coded(code: ProviderCode, message: impl Into<String>) -> Error {
    Error::ProviderFailed {
        provider: NAME.to_string(),
        code,
        message: message.into(),
    }
}

fn is_timeout(e: &Error) -> bool {
    e.provider_code() == Some(ProviderCode::Timeout)
}

fn first_line(text: &str) -> Option<&str> {
    let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
    let first = lines.clone().next()?;
    Some(lines.find(|line| !is_sdk_log(line)).unwrap_or(first))
}

/// A log line from the Rust SDK inside `bw` (2026.x), such as
/// `ERROR bitwarden_crypto::keys::master_key: error=...`: a level, then a
/// module path. It goes to stderr ahead of the message meant for people.
fn is_sdk_log(line: &str) -> bool {
    let mut words = line.split_whitespace();
    matches!(
        words.next(),
        Some("ERROR" | "WARN" | "INFO" | "DEBUG" | "TRACE")
    ) && words
        .next()
        .is_some_and(|module| module.contains("::") && module.ends_with(':'))
}

/// The JSON document in `bw`'s output. It prints one, but a warning line can
/// come before it (an outdated client says so on every call).
fn json_from(text: &str, open: char) -> &str {
    text.find(open).map_or(text, |at| &text[at..])
}

/// `bw status`, the fields read.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct StatusReply {
    status: String,
    #[serde(default)]
    user_email: Option<String>,
}

/// One item of `bw list items`, the fields read. The password is in the
/// reply and is never deserialized: a field that is not named here is
/// skipped by serde without being copied.
#[derive(serde::Deserialize)]
struct ListedItem {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(rename = "type", default)]
    kind: u64,
    #[serde(default)]
    login: Option<ListedLogin>,
}

#[derive(serde::Deserialize)]
struct ListedLogin {
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    uris: Option<Vec<ListedUri>>,
}

/// One login URI. Its `match` setting is not read: DeskVNC matches by host
/// itself (see `super::rank_near`).
#[derive(serde::Deserialize)]
struct ListedUri {
    #[serde(default)]
    uri: Option<String>,
}

/// The machines a login's URIs name, in the item's order, each once. Not cut
/// to [`MAX_TARGETS`]: ranking does that, after it has found the one that
/// matches, which can be the twelfth. Bounded at [`MAX_READ_TARGETS`] only.
fn targets_of(uris: Option<Vec<ListedUri>>) -> Vec<VaultTarget> {
    let mut out: Vec<VaultTarget> = Vec::new();
    for target in uris
        .unwrap_or_default()
        .into_iter()
        .filter_map(|u| VaultTarget::parse(u.uri.as_deref()?))
    {
        if out.len() == MAX_READ_TARGETS {
            break;
        }
        if !out.contains(&target) {
            out.push(target);
        }
    }
    out
}

/// A JSON `null` read as the type's default, as `#[serde(default)]` does
/// for a missing field: `bw` writes `"uris": null` and `"fields": null`.
fn nullable<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// `bw get item` for [`SecretProvider::describe`]: everything it shows, and
/// the secrets only as wiped values that are counted, never kept.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ItemJson {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(rename = "type", default)]
    kind: u64,
    #[serde(default)]
    organization_id: Option<String>,
    #[serde(default, deserialize_with = "nullable")]
    collection_ids: Vec<String>,
    #[serde(default)]
    folder_id: Option<String>,
    /// Absent in some versions of `bw`: see [`permissions`].
    #[serde(default)]
    edit: Option<bool>,
    #[serde(default)]
    view_password: Option<bool>,
    #[serde(default)]
    deleted_date: Option<String>,
    #[serde(default)]
    archived_date: Option<String>,
    #[serde(default)]
    revision_date: Option<String>,
    #[serde(default)]
    login: Option<LoginJson>,
    #[serde(default, deserialize_with = "nullable")]
    fields: Vec<FieldJson>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoginJson {
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<Zeroizing<String>>,
    #[serde(default)]
    totp: Option<Zeroizing<String>>,
    #[serde(default)]
    uris: Option<Vec<ListedUri>>,
    #[serde(default, deserialize_with = "nullable")]
    fido2_credentials: Vec<serde::de::IgnoredAny>,
}

/// A custom field. Its value can be a hidden field's secret, so it is read
/// only into a wiped string.
#[derive(Deserialize)]
struct FieldJson {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    value: Option<Zeroizing<String>>,
}

/// One item of `bw list items` as [`SecretProvider::find_by_marker`] reads
/// it. Separate from [`ListedItem`] so a search for the picker never reads a
/// custom field's value at all.
#[derive(Deserialize)]
struct MarkerItem {
    id: String,
    #[serde(rename = "type", default)]
    kind: u64,
    #[serde(default, deserialize_with = "nullable")]
    fields: Vec<FieldJson>,
}

/// `bw create item`'s answer, the field read.
#[derive(Deserialize)]
struct CreatedJson {
    id: String,
}

/// An organization, collection or folder `bw` lists, the fields read.
#[derive(Deserialize)]
struct NamedJson {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CollectionJson {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    read_only: Option<bool>,
}

#[derive(Deserialize)]
struct OrganizationJson {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
}

/// The item [`SecretProvider::create_login`] sends. Every string is
/// borrowed, so the password is never copied into a `serde_json::Value`,
/// which would not be wiped: it goes from the caller's wiped string straight
/// into the wiped buffer [`encode_json`] writes.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NewItemJson<'a> {
    #[serde(rename = "type")]
    kind: u64,
    name: &'a str,
    notes: Option<&'a str>,
    favorite: bool,
    reprompt: u8,
    organization_id: Option<&'a str>,
    collection_ids: &'a [String],
    folder_id: Option<&'a str>,
    login: NewLoginJson<'a>,
    fields: [NewFieldJson<'a>; 1],
}

#[derive(Serialize)]
struct NewLoginJson<'a> {
    username: Option<&'a str>,
    password: &'a str,
    totp: Option<&'a str>,
    uris: Vec<NewUriJson>,
}

#[derive(Serialize)]
struct NewUriJson {
    #[serde(rename = "match")]
    matching: u8,
    uri: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NewFieldJson<'a> {
    name: &'a str,
    value: &'a str,
    #[serde(rename = "type")]
    kind: u8,
    linked_id: Option<u8>,
}

/// The most organizations [`SecretProvider::destinations`] lists, and the
/// most collections it lists for each.
const MAX_ORGANIZATIONS: usize = 20;
const MAX_COLLECTIONS: usize = 200;

/// The most targets read from one item. Far more than a login has; the
/// bound only keeps a hostile item cheap.
const MAX_READ_TARGETS: usize = 100;

/// How long a sync counts as fresh for [`SecretProvider::describe`].
const DESCRIBE_SYNC_AGE: Duration = Duration::from_secs(30);

/// Bitwarden keeps this many old passwords per item.
const PASSWORD_HISTORY: usize = 5;

/// Bitwarden's URI match setting "Host". DeskVNC matches by host itself,
/// and a browser extension filling this item then matches the same way.
const MATCH_HOST: u8 = 1;

/// Bitwarden's custom field type for a hidden field.
const HIDDEN_FIELD: u8 = 1;

/// Whether `bw`'s message is its answer for an id it has no item for.
/// Whether every passkey of a login, as `bw get item` printed it, carries
/// its key. No passkeys at all is whole.
fn passkeys_whole(login: Option<&Value>) -> bool {
    match login.and_then(|l| l.get("fido2Credentials")) {
        None | Some(Value::Null) => true,
        Some(Value::Array(passkeys)) => passkeys.iter().all(|p| {
            p.get("keyValue")
                .and_then(Value::as_str)
                .is_some_and(|k| !k.is_empty())
        }),
        Some(_) => false,
    }
}

fn is_not_found(stderr: &str) -> bool {
    first_line(stderr).is_some_and(|line| line.eq_ignore_ascii_case("not found."))
}

/// Decision 11.3: `bw get item` does not print in every version whether the
/// person may edit an organization's item or see its password. For an item
/// in an organization an absent flag is read as the safe answer (read only,
/// password hidden), so DeskVNC never offers a change the server may refuse
/// and never shows or compares a password it may not. An item in the
/// person's own vault is always theirs to edit and to see.
fn permissions(organization: Option<&str>, edit: Option<bool>, view: Option<bool>) -> (bool, bool) {
    match organization {
        None => (true, true),
        Some(_) => (edit.unwrap_or(false), view.unwrap_or(false)),
    }
}

/// `message`, or a plain one when it holds a secret this call wrote or
/// read. `bw` echoes little, but a server's validation error could quote a
/// field.
fn scrub(mut message: String, secrets: &[&str]) -> String {
    if secrets
        .iter()
        .any(|secret| !secret.is_empty() && message.contains(secret))
    {
        message.zeroize();
        "the bw command failed".to_string()
    } else {
        message
    }
}

/// [`scrub`] on the message of an error built from `bw`'s words.
fn scrub_error(error: Error, secrets: &[&str]) -> Error {
    match error {
        Error::Provider { provider, message } => Error::Provider {
            provider,
            message: scrub(message, secrets),
        },
        Error::ProviderFailed {
            provider,
            code,
            message,
        } => Error::ProviderFailed {
            provider,
            code,
            message: scrub(message, secrets),
        },
        other => other,
    }
}

/// Wipe every string in `value`. `serde_json::Value` does not on drop, and
/// an item read for an edit holds its password, its old passwords, its TOTP
/// seed and its hidden fields.
fn wipe(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe),
        Value::Object(map) => map.values_mut().for_each(wipe),
        _ => {}
    }
}

/// A `Value` wiped when it goes, whatever path leaves the function.
struct Wiped(Value);

impl Drop for Wiped {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// `value` as JSON, then as base64, in buffers that are wiped. Reserved up
/// front, since a buffer that grows leaves its old copy behind in freed
/// memory; JSON escaping can at most sextuple a string.
fn encode_json(value: &impl Serialize, text_len: usize) -> Result<Zeroizing<String>> {
    let mut json = Zeroizing::new(Vec::with_capacity(1024 + text_len * 6));
    serde_json::to_writer(&mut *json, value)
        .map_err(|e| provider_error(format!("the item could not be written: {e}")))?;
    let mut encoded = Zeroizing::new(String::with_capacity(json.len().div_ceil(3) * 4 + 4));
    base64::engine::general_purpose::STANDARD.encode_string(&*json, &mut encoded);
    Ok(encoded)
}

/// About how long `value` is as JSON, for [`encode_json`]'s reservation.
fn json_len(value: &Value) -> usize {
    match value {
        Value::String(s) => s.len() + 2,
        Value::Array(items) => items.iter().map(json_len).sum::<usize>() + items.len() + 2,
        Value::Object(map) => {
            map.iter()
                .map(|(k, v)| k.len() + 4 + json_len(v))
                .sum::<usize>()
                + 2
        }
        _ => 24,
    }
}

/// Unix seconds as RFC 3339 in UTC with milliseconds, as Bitwarden writes
/// its dates. By hand: the workspace has no date crate.
fn rfc3339(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    // Howard Hinnant's days to civil date.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.000Z",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Whether `uris` (an item's `login.uris`) already names `target` the same
/// way: same scheme, same normalized address, same port.
fn names_target(uris: &[Value], target: &VaultTarget) -> bool {
    uris.iter()
        .filter_map(|u| u.get("uri").and_then(Value::as_str))
        .filter_map(VaultTarget::parse)
        .any(|t| t.same_as(target))
}

/// `bw get item`, the fields read.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct FetchedItem {
    #[serde(default)]
    login: Option<FetchedLogin>,
    #[serde(default)]
    deleted_date: Option<String>,
}

#[derive(serde::Deserialize)]
struct FetchedLogin {
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
}

/// An item id is a UUID, written the way Bitwarden writes one.
///
/// It reaches `bw` as an argument, and it comes out of the profile database,
/// which is stored in clear. Two things follow. Anything that could be read
/// as an option or mean something to a shell is refused before a process is
/// started. And anything that is not exactly an id is refused too, because
/// `bw get item` given a word that is not an id SEARCHES for it by name: a
/// row holding `"itemId":"github"` would sign this computer in with whichever
/// login in the vault is called that. The length is checked because the UUID
/// parser also takes the braced, URN and unhyphenated spellings, none of
/// which `bw` reads as an id.
fn valid_item_id(id: &str) -> bool {
    id.len() == 36 && uuid::Uuid::try_parse(id).is_ok()
}

impl SecretProvider for Bitwarden {
    fn id(&self) -> &'static str {
        "bitwarden"
    }

    fn name(&self) -> &'static str {
        NAME
    }

    fn status(&self) -> ProviderStatus {
        let key = self.session_key();
        let out = match self.bw(key.as_deref().map(String::as_str), &["status"], &[]) {
            Ok(out) => out,
            Err(Error::ProviderFailed {
                code: ProviderCode::NotInstalled,
                ..
            }) => {
                return ProviderStatus::new(ProviderState::NotInstalled).with_detail(
                    "Install the Bitwarden command line client (bw) and sign in with `bw login`.",
                );
            }
            Err(e) => return ProviderStatus::new(ProviderState::Error).with_detail(e.to_string()),
        };
        let reply: StatusReply = match serde_json::from_str(json_from(&out.stdout, '{')) {
            Ok(reply) => reply,
            Err(_) => {
                return ProviderStatus::new(ProviderState::Error).with_detail(
                    first_line(&out.stderr)
                        .unwrap_or("the bw command answered with something unexpected")
                        .to_string(),
                );
            }
        };
        let state = match reply.status.as_str() {
            "unlocked" => ProviderState::Ready,
            "locked" => {
                // Locked from somewhere else (`bw lock`, a vault timeout): the
                // key we kept is dead, and keeping it would only make the
                // next call fail more confusingly.
                self.forget(key.as_ref());
                ProviderState::Locked
            }
            "unauthenticated" => ProviderState::SignedOut,
            other => {
                return ProviderStatus::new(ProviderState::Error)
                    .with_detail(format!("the bw command reported the status {other:?}"));
            }
        };
        ProviderStatus {
            state,
            account: reply.user_email.filter(|email| !email.is_empty()),
            detail: (state == ProviderState::SignedOut)
                .then(|| "Run `bw login` in a terminal once, then unlock here.".to_string()),
        }
    }

    fn unlock(&self, master_password: &str) -> Result<()> {
        // Drop our key first: with it in the environment `bw unlock` would
        // answer for the already open vault whatever was typed.
        *self.session.lock() = None;
        self.forget_names();
        // `bw` takes an empty `--passwordenv` for an unset one and says so
        // in words about environment variables.
        if master_password.is_empty() {
            return Err(provider_error("enter the master password"));
        }
        let out = self.bw(
            None,
            &["unlock", "--raw", "--passwordenv", PASSWORD_ENV],
            &[(PASSWORD_ENV, master_password)],
        )?;
        // The last line, for the reason `json_from` exists: an outdated
        // client prints a notice before its answer, and a key with a notice
        // in front of it opens nothing.
        let key = out
            .stdout
            .lines()
            .map(str::trim)
            .rfind(|line| !line.is_empty())
            .unwrap_or("");
        let key = if key.chars().any(char::is_whitespace) {
            ""
        } else {
            key
        };
        if !out.success || key.is_empty() {
            let said = out.stderr.to_lowercase();
            // "Invalid master password." before 2026.x; since the SDK does
            // the unlock, a failed decryption of the vault key.
            return Err(
                if said.contains("invalid master password")
                    || said.contains("decryption operation failed")
                {
                    provider_error("that master password was not accepted")
                } else if said.contains("not logged in") || said.contains("unauthenticated") {
                    provider_error(SIGNED_OUT)
                } else {
                    provider_error(
                        first_line(&out.stderr).unwrap_or("the vault could not be unlocked"),
                    )
                },
            );
        }
        *self.session.lock() = Some(Zeroizing::new(key.to_string()));
        // Pull what changed on the server since the CLI last looked, so a
        // password rotated this morning is the one that is used. Best effort:
        // offline, the local copy is still the right thing to read.
        let held = self.session_key();
        if let Err(e) = self.sync(held.as_ref()) {
            tracing::debug!("bitwarden sync after unlock failed: {e}");
        }
        Ok(())
    }

    fn lock(&self) {
        // Only our own key is forgotten. Running `bw lock` would end every
        // other session of the CLI too, including one in a terminal.
        *self.session.lock() = None;
        self.forget_names();
    }

    fn search(&self, query: &str) -> Result<Vec<VaultItem>> {
        let query = query.trim();
        if query.is_empty() {
            return Ok(Vec::new());
        }
        let used = self.session_key();
        // One argument, `--search=<text>`, and never `--search` followed by
        // the text: `bw` parses its arguments with commander, which reads a
        // following argument that starts with `-` as an option of its own.
        // Found against the real CLI: a search for `--session` failed with
        // "option '--search <search>' argument missing", and the text went on
        // to be read as a flag.
        let search = format!("--search={query}");
        let out = self.bw(
            used.as_deref().map(String::as_str),
            &["list", "items", &search],
            &[],
        )?;
        if !out.success {
            return Err(self.failure(&out, used.as_ref(), Op::Read));
        }
        let listed: Vec<ListedItem> = serde_json::from_str(json_from(&out.stdout, '['))
            .map_err(|e| provider_error(format!("the list of items could not be read: {e}")))?;
        // Every login comes back: the caller ranks them by host and cuts the
        // list after that, so a match is never lost behind the first 50.
        Ok(listed
            .into_iter()
            .filter(|item| item.kind == LOGIN_TYPE)
            .map(|item| {
                let (username, uris) = match item.login {
                    Some(login) => (login.username, login.uris),
                    None => (None, None),
                };
                let targets = targets_of(uris);
                VaultItem {
                    name: item
                        .name
                        .filter(|name| !name.trim().is_empty())
                        .unwrap_or_else(|| "(no name)".to_string()),
                    username: username.filter(|user| !user.trim().is_empty()),
                    uri_count: targets.len(),
                    targets,
                    id: item.id,
                    ..Default::default()
                }
            })
            .collect())
    }

    fn login(&self, item_id: &str) -> Result<VaultLogin> {
        if !valid_item_id(item_id) {
            return Err(provider_error("that is not a Bitwarden item id"));
        }
        let used = self.session_key();
        let out = self.bw(
            used.as_deref().map(String::as_str),
            &["get", "item", item_id],
            &[],
        )?;
        if !out.success {
            if is_not_found(&out.stderr) {
                return Err(coded(ProviderCode::ItemMissing, LINKED_GONE));
            }
            return Err(self.failure(&out, used.as_ref(), Op::Read));
        }
        let item: FetchedItem = serde_json::from_str(json_from(&out.stdout, '{'))
            .map_err(|_| provider_error("the linked item could not be read"))?;
        // An item in the trash no longer signs in: somebody deleted it.
        // Archived, read only and password hidden items still do, as they do
        // in Bitwarden's own apps.
        if item.deleted_date.is_some() {
            return Err(coded(ProviderCode::InTrash, LINKED_IN_TRASH));
        }
        let login = item
            .login
            .ok_or_else(|| coded(ProviderCode::NotALogin, "the linked item is not a login"))?;
        Ok(VaultLogin {
            username: login.username,
            password: login.password,
        })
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

    fn describe(&self, item_id: &str) -> Result<ItemDescription> {
        if !valid_item_id(item_id) {
            return Err(provider_error("that is not a Bitwarden item id"));
        }
        let used = self.session_key();
        // Without a sync this reads the CLI's local copy: a change, a trash
        // or a deletion made on another device would not show, and an edit
        // checked against the old revision would be refused every time.
        let stale = !self.sync_if_stale(used.as_ref(), DESCRIBE_SYNC_AGE);
        let out = self.bw(
            used.as_deref().map(String::as_str),
            &["get", "item", item_id],
            &[],
        )?;
        if !out.success {
            if is_not_found(&out.stderr) {
                return Ok(ItemDescription {
                    stale,
                    ..ItemDescription::missing(item_id)
                });
            }
            return Err(self.failure(&out, used.as_ref(), Op::Read));
        }
        let item: ItemJson = serde_json::from_str(json_from(&out.stdout, '{'))
            .map_err(|_| provider_error("the item could not be read"))?;
        let (edit, view_password) = permissions(
            item.organization_id.as_deref(),
            item.edit,
            item.view_password,
        );
        let archived = item.archived_date.is_some();
        let state = if item.kind != LOGIN_TYPE {
            ItemState::NotALogin
        } else if item.deleted_date.is_some() {
            ItemState::InTrash
        } else if !view_password {
            ItemState::PasswordHidden
        } else if archived {
            ItemState::Archived
        } else if !edit {
            ItemState::ReadOnly
        } else {
            ItemState::Usable
        };
        let (organization, collections) = match item.organization_id.as_deref() {
            Some(org) => {
                let (org, collections) = self.org_names(used.as_ref(), org, &item.collection_ids);
                (Some(org), collections)
            }
            None => (None, Vec::new()),
        };
        let marked = item
            .fields
            .iter()
            .any(|f| f.name.as_deref() == Some(MARKER_FIELD));
        // The password and the TOTP seed are only looked at, and wiped when
        // `item` goes at the end of this function.
        let (username, all_targets, has_password, has_totp, passkeys) = match item.login {
            Some(login) => (
                login.username.filter(|u| !u.is_empty()),
                targets_of(login.uris),
                login.password.as_ref().is_some_and(|p| !p.is_empty()),
                login.totp.as_ref().is_some_and(|t| !t.is_empty()),
                login.fido2_credentials.len(),
            ),
            None => (None, Vec::new(), false, false, 0),
        };
        let uri_count = all_targets.len();
        let targets: Vec<VaultTarget> = all_targets.into_iter().take(MAX_TARGETS).collect();
        Ok(ItemDescription {
            state,
            id: item.id,
            name: item.name.unwrap_or_default(),
            username,
            uris: targets.iter().map(VaultTarget::to_uri).collect(),
            uri_count,
            targets,
            organization,
            collections,
            folder_id: item.folder_id,
            read_only: !edit || archived,
            hide_passwords: !view_password,
            has_password,
            has_totp,
            passkeys,
            marked,
            revision: item.revision_date,
            stale,
        })
    }

    fn destinations(&self) -> Result<Destinations> {
        let used = self.session_key();
        let key = used.as_deref().map(String::as_str);
        let out = self.bw(key, &["list", "folders"], &[])?;
        if !out.success {
            return Err(self.failure(&out, used.as_ref(), Op::Read));
        }
        let folders: Vec<NamedJson> = serde_json::from_str(json_from(&out.stdout, '['))
            .map_err(|e| provider_error(format!("the list of folders could not be read: {e}")))?;
        // "No Folder" is listed with a null id: it is where an item with no
        // folder goes anyway.
        let folders = folders
            .into_iter()
            .filter_map(|f| {
                Some(NamedRef {
                    id: f.id?,
                    name: f.name,
                })
            })
            .collect();
        let out = self.bw(key, &["list", "organizations"], &[])?;
        if !out.success {
            return Err(self.failure(&out, used.as_ref(), Op::Read));
        }
        let listed: Vec<OrganizationJson> = serde_json::from_str(json_from(&out.stdout, '['))
            .map_err(|e| {
                provider_error(format!("the list of organizations could not be read: {e}"))
            })?;
        let mut organizations = Vec::new();
        for org in listed
            .into_iter()
            .filter(|o| o.enabled != Some(false))
            .take(MAX_ORGANIZATIONS)
        {
            let (Some(id), Some(name)) = (org.id, org.name) else {
                continue;
            };
            // The id reaches `bw` as an argument, so it must be only an id.
            if !valid_item_id(&id) {
                continue;
            }
            self.names
                .lock()
                .organizations
                .insert(id.clone(), name.clone());
            let collections = self.org_collections(used.as_ref(), &id)?;
            organizations.push(OrgDestination {
                id,
                name,
                collections,
            });
        }
        Ok(Destinations {
            folders,
            organizations,
        })
    }

    fn create_login(&self, login: &NewLogin) -> Result<Created> {
        let Destination {
            organization_id,
            collection_ids,
            folder_id,
        } = &login.destination;
        // Bitwarden refuses an organization's item in no collection; say so
        // before anything runs.
        if organization_id.is_some() && collection_ids.is_empty() {
            return Err(coded(
                ProviderCode::OrgPolicy,
                "choose a collection for an item in an organization",
            ));
        }
        if login.name.trim().is_empty() {
            return Err(provider_error("the item needs a name"));
        }
        let used = self.session_key();
        let key = used.as_deref().map(String::as_str);
        let secrets = [login.password.as_str()];
        self.sync(used.as_ref())
            .map_err(|e| scrub_error(e, &secrets))?;
        // Look before creating: an earlier call with this marker may have
        // made the item and timed out, or the app may have closed before the
        // host was linked to it. Creating without knowing could duplicate.
        if let Some(item_id) = self.find_by_marker(&login.name, &login.marker)? {
            return Ok(Created {
                item_id,
                reconciled: true,
            });
        }
        let item = NewItemJson {
            kind: LOGIN_TYPE,
            name: &login.name,
            notes: None,
            favorite: false,
            reprompt: 0,
            organization_id: organization_id.as_deref(),
            collection_ids,
            folder_id: folder_id.as_deref(),
            login: NewLoginJson {
                username: login.username.as_deref().filter(|u| !u.is_empty()),
                password: &login.password,
                totp: None,
                uris: login
                    .uris
                    .iter()
                    .map(|t| NewUriJson {
                        matching: MATCH_HOST,
                        uri: t.to_uri(),
                    })
                    .collect(),
            },
            fields: [NewFieldJson {
                name: MARKER_FIELD,
                value: &login.marker,
                kind: HIDDEN_FIELD,
                linked_id: None,
            }],
        };
        let text_len = login.name.len()
            + login.password.len()
            + login.username.as_deref().map_or(0, str::len)
            + login.marker.len()
            + login.uris.len() * 300;
        let encoded = encode_json(&item, text_len)?;
        let out = match self.bw_input(key, &["create", "item"], encoded.as_bytes()) {
            Ok(out) => out,
            Err(e) if is_timeout(&e) => {
                // The killed CLI's request may still reach the server, so
                // this never says nothing was added: it looks, and a retry
                // with the same marker looks again before creating.
                let found = self
                    .sync(used.as_ref())
                    .and_then(|()| self.find_by_marker(&login.name, &login.marker));
                return match found {
                    Ok(Some(item_id)) => Ok(Created {
                        item_id,
                        reconciled: true,
                    }),
                    _ => Err(coded(ProviderCode::Timeout, CREATE_TIMED_OUT)),
                };
            }
            Err(e) => return Err(scrub_error(e, &secrets)),
        };
        if !out.success {
            return Err(scrub_error(
                self.failure(&out, used.as_ref(), Op::Create),
                &secrets,
            ));
        }
        let created: CreatedJson = serde_json::from_str(json_from(&out.stdout, '{'))
            .map_err(|_| provider_error("the new item's id could not be read"))?;
        if !valid_item_id(&created.id) {
            return Err(provider_error("the new item's id could not be read"));
        }
        Ok(Created {
            item_id: created.id,
            reconciled: false,
        })
    }

    fn update_login(&self, item_id: &str, update: &LoginUpdate) -> Result<()> {
        if !valid_item_id(item_id) {
            return Err(provider_error("that is not a Bitwarden item id"));
        }
        let used = self.session_key();
        let key = used.as_deref().map(String::as_str);
        let new_password = update.password.as_ref().map(|p| p.as_str());
        let typed: Vec<&str> = new_password.into_iter().collect();
        self.sync(used.as_ref())
            .map_err(|e| scrub_error(e, &typed))?;
        let mut item = self
            .get_item_value(used.as_ref(), item_id)
            .map_err(|e| scrub_error(e, &typed))?;
        let revision = item
            .0
            .get("revisionDate")
            .and_then(Value::as_str)
            .map(str::to_string);
        let present = |name: &str| item.0.get(name).is_some_and(|v| !v.is_null());
        let flag = |name: &str| item.0.get(name).and_then(Value::as_bool);
        let (edit, view_password) = permissions(
            item.0.get("organizationId").and_then(Value::as_str),
            flag("edit"),
            flag("viewPassword"),
        );
        if item.0.get("type").and_then(Value::as_u64) != Some(LOGIN_TYPE) || !present("login") {
            return Err(coded(ProviderCode::NotALogin, "the item is not a login"));
        }
        if present("deletedDate") {
            return Err(coded(
                ProviderCode::InTrash,
                "the item is in Bitwarden's trash",
            ));
        }
        if present("archivedDate") {
            return Err(coded(ProviderCode::Archived, ARCHIVED));
        }
        if !edit {
            return Err(coded(ProviderCode::NoEditPermission, NO_EDIT));
        }
        if new_password.is_some() && !view_password {
            return Err(coded(ProviderCode::PasswordHidden, PASSWORD_HIDDEN));
        }
        if let Some(expected) = &update.expected_revision {
            if revision.as_ref() != Some(expected) {
                return Err(coded(ProviderCode::ChangedElsewhere, CHANGED_ELSEWHERE));
            }
        }
        // The passkeys go back exactly as read (see below), so they must
        // have been read whole: an older bw that printed a passkey without
        // its key would have the edit store a passkey that no longer works.
        if !passkeys_whole(item.0.get("login")) {
            return Err(coded(ProviderCode::Error, PASSKEYS_NOT_WHOLE));
        }

        let mut changed = false;
        let mut old_password: Zeroizing<String> = Zeroizing::new(String::new());
        let mut retired: Option<Value> = None;
        let Some(login) = item.0.get_mut("login").and_then(Value::as_object_mut) else {
            return Err(coded(ProviderCode::NotALogin, "the item is not a login"));
        };
        // Compared with the item as just read, not with a cache: an
        // unchanged name is never written back.
        if let Some(wanted) = &update.username {
            let current = login.get("username").and_then(Value::as_str).unwrap_or("");
            if wanted != current {
                let value = if wanted.is_empty() {
                    Value::Null
                } else {
                    Value::String(wanted.clone())
                };
                if let Some(mut old) = login.insert("username".into(), value) {
                    wipe(&mut old);
                }
                changed = true;
            }
        }
        if let Some(wanted) = new_password {
            let current = login.get("password").and_then(Value::as_str).unwrap_or("");
            if !same_secret(wanted, current) {
                old_password.push_str(current);
                // Moved, not copied: the old password goes from `password`
                // into the history entry, inside the same wiped value.
                retired = login
                    .insert("password".into(), Value::String(wanted.to_string()))
                    .filter(|old| old.as_str().is_some_and(|s| !s.is_empty()));
                changed = true;
            }
        }
        if !update.add_uris.is_empty() {
            let uris = login
                .entry("uris")
                .or_insert_with(|| Value::Array(Vec::new()));
            if !uris.is_array() {
                *uris = Value::Array(Vec::new());
            }
            if let Some(uris) = uris.as_array_mut() {
                for target in &update.add_uris {
                    if !names_target(uris, target) {
                        uris.push(
                            serde_json::json!({ "match": MATCH_HOST, "uri": target.to_uri() }),
                        );
                        changed = true;
                    }
                }
            }
        }
        // `login.fido2Credentials` is sent back exactly as `bw get item`
        // printed it, never removed: the CLI's edit builds a new login from
        // the JSON it is given, and with the key absent that login has no
        // passkeys, so the server would drop every one of them. Current bw
        // prints each passkey whole (key included) for this round trip, and
        // `passkeys_whole` above refuses an item where it did not. The value
        // is inside `item`, which is wiped on drop.
        if let Some(old) = retired {
            // The CLI's edit does not record the old password the way the
            // apps do, and sending the history back as read would only keep
            // the old list, so DeskVNC adds the entry itself.
            let entry = serde_json::json!({ "lastUsedDate": rfc3339(now_unix()), "password": old });
            if let Some(object) = item.0.as_object_mut() {
                let history = object
                    .entry("passwordHistory")
                    .or_insert_with(|| Value::Array(Vec::new()));
                if !history.is_array() {
                    wipe(history);
                    *history = Value::Array(Vec::new());
                }
                if let Some(history) = history.as_array_mut() {
                    history.insert(0, entry);
                    let keep = PASSWORD_HISTORY.min(history.len());
                    for mut dropped in history.drain(keep..) {
                        wipe(&mut dropped);
                    }
                }
            }
        }
        if !changed {
            // The item already is what was asked for. No write, so opening
            // and saving a host never bumps the item's revision.
            return Ok(());
        }
        let mut secrets = typed.clone();
        secrets.push(old_password.as_str());
        let encoded = encode_json(&item.0, json_len(&item.0))?;
        let out = match self.bw_input(key, &["edit", "item", item_id], encoded.as_bytes()) {
            Ok(out) => out,
            Err(e) if is_timeout(&e) => {
                // A revision other than the one read means the edit landed.
                let landed = self.sync(used.as_ref()).ok().and_then(|()| {
                    let after = self.get_item_value(used.as_ref(), item_id).ok()?;
                    let now = after.0.get("revisionDate").and_then(Value::as_str);
                    Some(now != revision.as_deref())
                });
                return if landed == Some(true) {
                    Ok(())
                } else {
                    Err(coded(ProviderCode::Timeout, UPDATE_TIMED_OUT))
                };
            }
            Err(e) => return Err(scrub_error(e, &secrets)),
        };
        if !out.success {
            return Err(scrub_error(
                self.failure(&out, used.as_ref(), Op::Edit),
                &secrets,
            ));
        }
        Ok(())
    }

    fn find_by_marker(&self, name: &str, marker: &str) -> Result<Option<String>> {
        if name.trim().is_empty() || marker.is_empty() {
            return Ok(None);
        }
        let used = self.session_key();
        // One argument, as in `search`.
        let search = format!("--search={name}");
        let out = self.bw(
            used.as_deref().map(String::as_str),
            &["list", "items", &search],
            &[],
        )?;
        if !out.success {
            return Err(self.failure(&out, used.as_ref(), Op::Read));
        }
        let listed: Vec<MarkerItem> = serde_json::from_str(json_from(&out.stdout, '['))
            .map_err(|e| provider_error(format!("the list of items could not be read: {e}")))?;
        Ok(listed
            .into_iter()
            .filter(|item| item.kind == LOGIN_TYPE)
            .find(|item| {
                item.fields.iter().any(|f| {
                    f.name.as_deref() == Some(MARKER_FIELD)
                        && f.value.as_deref().map(String::as_str) == Some(marker)
                })
            })
            .map(|item| item.id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// One recorded call: the arguments, the environment and the stdin `bw`
    /// was given.
    #[derive(Clone, Debug)]
    struct Call {
        args: Vec<String>,
        env: Vec<(String, String)>,
        stdin: Option<Zeroizing<Vec<u8>>>,
    }

    impl Call {
        /// The item sent on stdin: base64, then JSON.
        fn stdin_json(&self) -> serde_json::Value {
            let encoded = self.stdin.as_ref().expect("this call had stdin");
            let json = base64::engine::general_purpose::STANDARD
                .decode(&encoded[..])
                .expect("base64");
            serde_json::from_slice(&json).expect("JSON")
        }
    }

    type Answer = Box<dyn Fn(&Call) -> std::io::Result<BwOutput> + Send + Sync>;

    /// A `bw` that answers from a closure and remembers what it was asked.
    struct FakeBw {
        calls: Arc<Mutex<Vec<Call>>>,
        answer: Answer,
    }

    impl BwRunner for FakeBw {
        fn run(
            &self,
            args: &[&str],
            env: &[(&str, &str)],
            stdin: Option<&[u8]>,
        ) -> std::io::Result<BwOutput> {
            let call = Call {
                args: args.iter().map(|a| a.to_string()).collect(),
                env: env
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                stdin: stdin.map(|bytes| Zeroizing::new(bytes.to_vec())),
            };
            self.calls.lock().push(call.clone());
            (self.answer)(&call)
        }
    }

    fn ok(stdout: &str) -> std::io::Result<BwOutput> {
        Ok(BwOutput {
            success: true,
            stdout: Zeroizing::new(stdout.to_string()),
            stderr: String::new(),
        })
    }

    /// What the real runner returns for a `bw` it killed at its limit.
    fn timed_out() -> std::io::Result<BwOutput> {
        Err(std::io::ErrorKind::TimedOut.into())
    }

    fn failed(stderr: &str) -> std::io::Result<BwOutput> {
        Ok(BwOutput {
            success: false,
            stdout: Zeroizing::new(String::new()),
            stderr: stderr.to_string(),
        })
    }

    fn provider(
        answer: impl Fn(&Call) -> std::io::Result<BwOutput> + Send + Sync + 'static,
    ) -> (Bitwarden, Arc<Mutex<Vec<Call>>>) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let fake = FakeBw {
            calls: calls.clone(),
            answer: Box::new(answer),
        };
        (Bitwarden::with_runner(Box::new(fake)), calls)
    }

    fn env_of<'a>(call: &'a Call, key: &str) -> Option<&'a str> {
        call.env
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    const ITEM_ID: &str = "0e9a1c2e-1111-4222-8333-444455556666";

    const ORG_ID: &str = "11111111-2222-4333-8444-555566667777";
    const COLLECTION_ID: &str = "22222222-3333-4444-8555-666677778888";
    const HIDDEN_COLLECTION_ID: &str = "33333333-4444-4555-8666-777788889999";
    const FOLDER_ID: &str = "44444444-5555-4666-8777-888899990000";
    const NEW_ID: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    const MARKER: &str = "5f0c9d1e-marker";
    const TYPED: &str = "S3cret-typed";
    const OLD: &str = "S3cret-from-vault";

    /// The code and message of a provider error, whichever variant it is.
    fn said(e: &Error) -> (Option<ProviderCode>, String) {
        let message = match e {
            Error::ProviderFailed { message, .. } | Error::Provider { message, .. } => {
                message.clone()
            }
            other => other.to_string(),
        };
        (e.provider_code(), message)
    }

    /// The first two arguments of each call, `["create", "item"]` and so on.
    fn verbs(calls: &Arc<Mutex<Vec<Call>>>) -> Vec<String> {
        calls
            .lock()
            .iter()
            .map(|c| {
                c.args
                    .iter()
                    .take(2)
                    .filter(|a| !a.starts_with("--"))
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect()
    }

    fn count(calls: &Arc<Mutex<Vec<Call>>>, verb: &str) -> usize {
        verbs(calls).iter().filter(|v| v.as_str() == verb).count()
    }

    fn new_login() -> NewLogin {
        NewLogin {
            name: "Front desk".into(),
            username: Some("CORP\\alice".into()),
            password: Zeroizing::new(TYPED.into()),
            uris: vec![VaultTarget::parse("rdp://srv01").unwrap()],
            destination: Destination::default(),
            marker: MARKER.into(),
        }
    }

    /// A `bw list items` answer holding one login marked with `marker`.
    fn marked(marker: &str) -> String {
        serde_json::json!([{
            "id": NEW_ID,
            "type": 1,
            "name": "Front desk",
            "fields": [{ "name": MARKER_FIELD, "value": marker, "type": 1 }],
        }])
        .to_string()
    }

    /// A `bw get item` answer: a login in the person's own vault, with
    /// `extra`'s keys laid over it.
    fn item(extra: serde_json::Value) -> String {
        let mut base = serde_json::json!({
            "id": ITEM_ID,
            "type": 1,
            "name": "Front desk",
            "organizationId": null,
            "collectionIds": [],
            "folderId": null,
            "revisionDate": "2026-01-01T00:00:00.000Z",
            "deletedDate": null,
            "login": {
                "username": "alice",
                "password": OLD,
                "totp": null,
                "uris": [{ "match": null, "uri": "rdp://srv01" }],
            },
            "fields": null,
        });
        if let (Some(base), Some(extra)) = (base.as_object_mut(), extra.as_object()) {
            for (k, v) in extra {
                base.insert(k.clone(), v.clone());
            }
        }
        base.to_string()
    }

    /// The one `edit item` call's decoded stdin.
    fn edit_sent(calls: &Arc<Mutex<Vec<Call>>>) -> serde_json::Value {
        let calls = calls.lock();
        let edits: Vec<&Call> = calls
            .iter()
            .filter(|c| c.args[..2] == ["edit", "item"])
            .collect();
        assert_eq!(edits.len(), 1, "one edit");
        assert_eq!(edits[0].args, ["edit", "item", ITEM_ID, "--nointeraction"]);
        edits[0].stdin_json()
    }

    /// A `bw` that answers `get item` with `got` and everything else with
    /// success.
    fn editing(got: String) -> (Bitwarden, Arc<Mutex<Vec<Call>>>) {
        provider(
            move |call| match (call.args[0].as_str(), call.args[1].as_str()) {
                ("get", "item") => ok(&got),
                ("edit", "item") => ok(&item(serde_json::json!({}))),
                _ => ok(""),
            },
        )
    }

    fn new_password(password: &str) -> LoginUpdate {
        LoginUpdate {
            password: Some(Zeroizing::new(password.into())),
            ..Default::default()
        }
    }

    /// The item sent to `bw create item` borrows every string, so the
    /// password goes from the caller's wiped string straight into the wiped
    /// buffer, and never into a `serde_json::Value`. This is that borrowed
    /// struct's JSON.
    #[test]
    fn create_payload_is_built_without_a_json_value() {
        let password = Zeroizing::new(TYPED.to_string());
        let collections = vec![COLLECTION_ID.to_string()];
        let new_item = NewItemJson {
            kind: LOGIN_TYPE,
            name: "Front desk",
            notes: None,
            favorite: false,
            reprompt: 0,
            organization_id: Some(ORG_ID),
            collection_ids: &collections,
            folder_id: None,
            login: NewLoginJson {
                username: Some("CORP\\alice"),
                password: &password,
                totp: None,
                uris: vec![NewUriJson {
                    matching: MATCH_HOST,
                    uri: "rdp://srv01".into(),
                }],
            },
            fields: [NewFieldJson {
                name: MARKER_FIELD,
                value: MARKER,
                kind: HIDDEN_FIELD,
                linked_id: None,
            }],
        };
        let encoded = encode_json(&new_item, 0).unwrap();
        let json = base64::engine::general_purpose::STANDARD
            .decode(encoded.as_bytes())
            .unwrap();
        let sent: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(
            sent,
            serde_json::json!({
                "type": 1,
                "name": "Front desk",
                "notes": null,
                "favorite": false,
                "reprompt": 0,
                "organizationId": ORG_ID,
                "collectionIds": [COLLECTION_ID],
                "folderId": null,
                "login": {
                    "username": "CORP\\alice",
                    "password": TYPED,
                    "totp": null,
                    "uris": [{ "match": 1, "uri": "rdp://srv01" }],
                },
                "fields": [{ "name": "DeskVNC id", "value": MARKER, "type": 1, "linkedId": null }],
            })
        );
    }

    #[test]
    fn create_sends_base64_json_on_stdin_after_sync() {
        let (bw, calls) = provider(|call| match call.args[0].as_str() {
            "sync" => ok(""),
            "list" => ok("[]"),
            "create" => ok(&format!(r#"{{"id":"{NEW_ID}","type":1}}"#)),
            other => panic!("unexpected bw {other}"),
        });
        let created = bw.create_login(&new_login()).unwrap();
        assert_eq!(
            created,
            Created {
                item_id: NEW_ID.into(),
                reconciled: false
            }
        );
        assert_eq!(
            verbs(&calls),
            ["sync", "list items", "create item"],
            "no `bw get template`"
        );
        let calls = calls.lock();
        assert_eq!(calls[1].args[2], "--search=Front desk");
        let create = &calls[2];
        assert_eq!(create.args, ["create", "item", "--nointeraction"]);
        let sent = create.stdin_json();
        assert_eq!(sent["type"], 1);
        assert_eq!(sent["name"], "Front desk");
        assert_eq!(sent["login"]["username"], "CORP\\alice");
        assert_eq!(sent["login"]["password"], TYPED);
        assert_eq!(
            sent["login"]["uris"],
            serde_json::json!([{ "match": 1, "uri": "rdp://srv01" }])
        );
        assert_eq!(sent["fields"][0]["name"], MARKER_FIELD);
        assert_eq!(sent["fields"][0]["value"], MARKER);
        assert_eq!(sent["fields"][0]["type"], 1);
        assert_eq!(sent["organizationId"], serde_json::Value::Null);
    }

    #[test]
    fn create_in_an_organization_needs_a_collection() {
        let (bw, calls) = provider(|_| ok(""));
        let mut login = new_login();
        login.destination.organization_id = Some(ORG_ID.into());
        let err = bw.create_login(&login).unwrap_err();
        assert_eq!(said(&err).0, Some(ProviderCode::OrgPolicy));
        assert!(calls.lock().is_empty(), "refused before bw runs");
    }

    /// An organization's item is made in one call, in its collection. No
    /// `bw move` afterwards, which would leave a personal item behind when
    /// it failed.
    #[test]
    fn create_in_an_organization_is_one_call() {
        let (bw, calls) = provider(|call| match call.args[0].as_str() {
            "create" => ok(&format!(r#"{{"id":"{NEW_ID}"}}"#)),
            "list" => ok("[]"),
            _ => ok(""),
        });
        let mut login = new_login();
        login.destination = Destination {
            organization_id: Some(ORG_ID.into()),
            collection_ids: vec![COLLECTION_ID.into()],
            folder_id: Some(FOLDER_ID.into()),
        };
        bw.create_login(&login).unwrap();
        assert_eq!(count(&calls, "create item"), 1);
        assert!(!verbs(&calls).iter().any(|v| v.starts_with("move")));
        let calls = calls.lock();
        let sent = calls.last().unwrap().stdin_json();
        assert_eq!(sent["organizationId"], ORG_ID);
        assert_eq!(sent["collectionIds"], serde_json::json!([COLLECTION_ID]));
        assert_eq!(sent["folderId"], FOLDER_ID);
    }

    #[test]
    fn create_timeout_reconciles_by_marker() {
        let created = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = created.clone();
        let (bw, calls) = provider(move |call| match call.args[0].as_str() {
            "create" => {
                // The server got it; the answer never came.
                seen.store(true, std::sync::atomic::Ordering::SeqCst);
                timed_out()
            }
            "list" if seen.load(std::sync::atomic::Ordering::SeqCst) => ok(&marked(MARKER)),
            "list" => ok("[]"),
            _ => ok(""),
        });
        let got = bw.create_login(&new_login()).unwrap();
        assert_eq!(
            got,
            Created {
                item_id: NEW_ID.into(),
                reconciled: true
            }
        );
        assert_eq!(
            verbs(&calls),
            ["sync", "list items", "create item", "sync", "list items"]
        );
    }

    #[test]
    fn create_timeout_without_the_item_is_a_timeout() {
        let (bw, _) = provider(|call| match call.args[0].as_str() {
            "create" => timed_out(),
            "list" => ok("[]"),
            _ => ok(""),
        });
        let err = bw.create_login(&new_login()).unwrap_err();
        assert_eq!(
            said(&err),
            (Some(ProviderCode::Timeout), CREATE_TIMED_OUT.to_string())
        );
        assert!(err.to_string().contains("Save again"));
    }

    /// A save whose create was never answered is sent again with the same
    /// marker; the item it made is found and no second one is made.
    #[test]
    fn retry_after_unknown_create_reuses_the_marker() {
        let (bw, calls) = provider(|call| match call.args[0].as_str() {
            "list" => ok(&marked(MARKER)),
            "create" => panic!("the item is there already"),
            _ => ok(""),
        });
        let got = bw.create_login(&new_login()).unwrap();
        assert_eq!(got.item_id, NEW_ID);
        assert!(got.reconciled);
        assert_eq!(count(&calls, "create item"), 0);

        // Another save's marker does not match it.
        let (bw, calls) = provider(|call| match call.args[0].as_str() {
            "list" => ok(&marked("another-save")),
            "create" => ok(&format!(r#"{{"id":"{ITEM_ID}"}}"#)),
            _ => ok(""),
        });
        assert_eq!(bw.create_login(&new_login()).unwrap().item_id, ITEM_ID);
        assert_eq!(count(&calls, "create item"), 1);
    }

    /// The first create times out and the item is not there yet when DeskVNC
    /// looks; it shows up later. Saving again finds it rather than making a
    /// second.
    #[test]
    fn resend_after_timeout_finds_the_late_item() {
        let arrived = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let late = arrived.clone();
        let (bw, calls) = provider(move |call| match call.args[0].as_str() {
            "create" => timed_out(),
            "list" if late.load(std::sync::atomic::Ordering::SeqCst) => ok(&marked(MARKER)),
            "list" => ok("[]"),
            _ => ok(""),
        });
        let err = bw.create_login(&new_login()).unwrap_err();
        assert_eq!(said(&err).0, Some(ProviderCode::Timeout));
        arrived.store(true, std::sync::atomic::Ordering::SeqCst);
        let got = bw.create_login(&new_login()).unwrap();
        assert_eq!(got.item_id, NEW_ID);
        assert!(got.reconciled);
        assert_eq!(count(&calls, "create item"), 1, "the resend made nothing");
    }

    /// An edit sends the item back whole, as read, with only the asked for
    /// changes: the TOTP seed, notes, custom fields and other URIs stay.
    #[test]
    fn edit_keeps_totp_notes_fields_and_uris() {
        let (bw, calls) = editing(item(serde_json::json!({
            "notes": "the front desk PC",
            "fields": [{ "name": "PIN", "value": "1234", "type": 1, "linkedId": null }],
            "login": {
                "username": "alice",
                "password": OLD,
                "totp": "otpauth://totp/x?secret=ABC",
                "uris": [
                    { "match": null, "uri": "rdp://srv01" },
                    { "match": 3, "uri": "https://intranet.example" },
                ],
            },
        })));
        let srv02 = VaultTarget::parse("rdp://srv02:3390").unwrap();
        bw.update_login(
            ITEM_ID,
            &LoginUpdate {
                password: Some(Zeroizing::new(TYPED.into())),
                add_uris: vec![srv02.clone(), srv02],
                ..Default::default()
            },
        )
        .unwrap();
        let sent = edit_sent(&calls);
        assert_eq!(sent["notes"], "the front desk PC");
        assert_eq!(
            sent["fields"],
            serde_json::json!([{ "name": "PIN", "value": "1234", "type": 1, "linkedId": null }])
        );
        assert_eq!(sent["login"]["totp"], "otpauth://totp/x?secret=ABC");
        assert_eq!(sent["login"]["username"], "alice");
        assert_eq!(sent["login"]["password"], TYPED);
        assert_eq!(
            sent["login"]["uris"],
            serde_json::json!([
                { "match": null, "uri": "rdp://srv01" },
                { "match": 3, "uri": "https://intranet.example" },
                { "match": 1, "uri": "rdp://srv02:3390" },
            ]),
            "the new URI once, after the others"
        );
    }

    /// The CLI's edit builds a new login from what it is sent, so passkeys
    /// left out of the payload would be deleted on the server.
    #[test]
    fn edit_sends_the_passkeys_back_unchanged() {
        let passkeys = serde_json::json!([
            { "credentialId": "one", "keyValue": "k1", "rpId": "example.com" },
            { "credentialId": "two", "keyValue": "k2", "rpId": "example.org" },
        ]);
        let (bw, calls) = editing(item(serde_json::json!({
            "login": {
                "username": "alice",
                "password": OLD,
                "uris": [],
                "fido2Credentials": passkeys,
            },
        })));
        bw.update_login(ITEM_ID, &new_password(TYPED)).unwrap();
        let sent = edit_sent(&calls);
        assert_eq!(sent["login"]["fido2Credentials"], passkeys);
    }

    /// A passkey printed without its key cannot go back whole, so the edit
    /// is refused before anything is written.
    #[test]
    fn edit_refuses_an_item_whose_passkeys_were_not_printed_whole() {
        for passkey in [
            serde_json::json!({ "credentialId": "one", "keyValue": "" }),
            serde_json::json!({ "credentialId": "one" }),
            serde_json::json!({ "credentialId": "one", "keyValue": null }),
        ] {
            let (bw, calls) = editing(item(serde_json::json!({
                "login": {
                    "username": "alice",
                    "password": OLD,
                    "uris": [],
                    "fido2Credentials": [
                        { "credentialId": "two", "keyValue": "k2" },
                        passkey,
                    ],
                },
            })));
            let err = bw.update_login(ITEM_ID, &new_password(TYPED)).unwrap_err();
            assert_eq!(
                said(&err),
                (Some(ProviderCode::Error), PASSKEYS_NOT_WHOLE.to_string()),
                "{passkey}"
            );
            assert_eq!(count(&calls, "edit item"), 0, "{passkey}");
        }
    }

    #[test]
    fn edit_prepends_the_old_password_to_history() {
        let history: Vec<serde_json::Value> = (1..=5)
            .map(|n| {
                serde_json::json!({
                    "lastUsedDate": format!("2025-0{n}-01T00:00:00.000Z"),
                    "password": format!("older-{n}"),
                })
            })
            .collect();
        let (bw, calls) = editing(item(serde_json::json!({ "passwordHistory": history })));
        bw.update_login(ITEM_ID, &new_password(TYPED)).unwrap();
        let sent = edit_sent(&calls);
        let history = sent["passwordHistory"].as_array().unwrap();
        assert_eq!(history.len(), PASSWORD_HISTORY);
        assert_eq!(history[0]["password"], OLD);
        let date = history[0]["lastUsedDate"].as_str().unwrap();
        assert_eq!(date.len(), "2026-01-01T00:00:00.000Z".len(), "{date}");
        assert!(date.ends_with('Z'), "{date}");
        assert_eq!(history[1]["password"], "older-1");
        assert_eq!(history[4]["password"], "older-4", "the oldest went");

        // No history yet: one entry.
        let (bw, calls) = editing(item(serde_json::json!({})));
        bw.update_login(ITEM_ID, &new_password(TYPED)).unwrap();
        let sent = edit_sent(&calls);
        assert_eq!(sent["passwordHistory"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn edit_refuses_a_password_change_on_a_hidden_password() {
        let (bw, calls) = editing(item(serde_json::json!({
            "organizationId": ORG_ID,
            "collectionIds": [COLLECTION_ID],
            "edit": true,
            "viewPassword": false,
        })));
        let err = bw.update_login(ITEM_ID, &new_password(TYPED)).unwrap_err();
        assert_eq!(
            said(&err),
            (
                Some(ProviderCode::PasswordHidden),
                PASSWORD_HIDDEN.to_string()
            )
        );
        assert_eq!(count(&calls, "edit item"), 0);
    }

    #[test]
    fn edit_compares_the_user_name_with_the_item() {
        let (bw, calls) = editing(item(serde_json::json!({})));
        let same = LoginUpdate {
            username: Some("alice".into()),
            ..Default::default()
        };
        bw.update_login(ITEM_ID, &same).unwrap();
        assert_eq!(count(&calls, "edit item"), 0, "nothing changed");
        // The same password as stored is no change either.
        bw.update_login(ITEM_ID, &new_password(OLD)).unwrap();
        assert_eq!(count(&calls, "edit item"), 0);

        let other = LoginUpdate {
            username: Some("CORP\\alice".into()),
            ..Default::default()
        };
        bw.update_login(ITEM_ID, &other).unwrap();
        let sent = edit_sent(&calls);
        assert_eq!(sent["login"]["username"], "CORP\\alice");
        assert_eq!(sent["login"]["password"], OLD, "the password is left alone");
        assert!(sent.get("passwordHistory").is_none_or(|h| h.is_null()));
    }

    #[test]
    fn edit_does_not_add_an_existing_uri() {
        let (bw, calls) = editing(item(serde_json::json!({
            "login": {
                "username": "alice",
                "password": OLD,
                "uris": [{ "match": 0, "uri": "rdp://user@SRV01./" }],
            },
        })));
        let update = LoginUpdate {
            add_uris: vec![VaultTarget::parse("rdp://srv01").unwrap()],
            ..Default::default()
        };
        bw.update_login(ITEM_ID, &update).unwrap();
        assert_eq!(count(&calls, "edit item"), 0);
    }

    /// An organization's item the person may not change is refused before
    /// `bw edit` runs, including when `bw` did not say (decision 11.3).
    #[test]
    fn edit_refuses_without_edit_permission_before_calling_edit() {
        for flags in [
            serde_json::json!({ "edit": false, "viewPassword": true }),
            serde_json::json!({ "viewPassword": true }),
        ] {
            let mut extra = flags.clone();
            extra["organizationId"] = ORG_ID.into();
            let (bw, calls) = editing(item(extra));
            let err = bw.update_login(ITEM_ID, &new_password(TYPED)).unwrap_err();
            assert_eq!(
                said(&err),
                (Some(ProviderCode::NoEditPermission), NO_EDIT.to_string()),
                "{flags}"
            );
            assert_eq!(count(&calls, "edit item"), 0);
        }
    }

    #[test]
    fn edit_refuses_a_changed_revision() {
        let (bw, calls) = editing(item(serde_json::json!({ "revisionDate": "r2" })));
        let update = LoginUpdate {
            expected_revision: Some("r1".into()),
            ..new_password(TYPED)
        };
        let err = bw.update_login(ITEM_ID, &update).unwrap_err();
        assert_eq!(
            said(&err),
            (
                Some(ProviderCode::ChangedElsewhere),
                CHANGED_ELSEWHERE.to_string()
            )
        );
        assert_eq!(count(&calls, "edit item"), 0);
    }

    /// An edit that timed out landed when the item's revision moved on.
    #[test]
    fn update_timeout_reconciles_by_revision() {
        for (lands, expected) in [(true, None), (false, Some(ProviderCode::Timeout))] {
            let edited = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let seen = edited.clone();
            let (bw, _) =
                provider(
                    move |call| match (call.args[0].as_str(), call.args[1].as_str()) {
                        ("edit", _) => {
                            seen.store(lands, std::sync::atomic::Ordering::SeqCst);
                            timed_out()
                        }
                        ("get", _) if seen.load(std::sync::atomic::Ordering::SeqCst) => {
                            ok(&item(serde_json::json!({ "revisionDate": "r2" })))
                        }
                        ("get", _) => ok(&item(serde_json::json!({ "revisionDate": "r1" }))),
                        _ => ok(""),
                    },
                );
            let got = bw.update_login(ITEM_ID, &new_password(TYPED));
            match expected {
                None => got.unwrap(),
                Some(code) => {
                    let err = got.unwrap_err();
                    assert_eq!(said(&err), (Some(code), UPDATE_TIMED_OUT.to_string()));
                }
            }
        }
    }

    #[test]
    fn login_refuses_an_item_in_trash() {
        let (bw, _) = provider(|_| {
            ok(&item(
                serde_json::json!({ "deletedDate": "2026-02-01T00:00:00.000Z" }),
            ))
        });
        let err = bw.login(ITEM_ID).unwrap_err();
        assert_eq!(
            said(&err),
            (Some(ProviderCode::InTrash), LINKED_IN_TRASH.to_string())
        );
    }

    #[test]
    fn describe_syncs_when_stale() {
        let (bw, calls) = provider(|call| match call.args[0].as_str() {
            "get" => ok(&item(serde_json::json!({}))),
            _ => ok(""),
        });
        assert!(!bw.describe(ITEM_ID).unwrap().stale);
        assert!(!bw.describe(ITEM_ID).unwrap().stale);
        assert_eq!(count(&calls, "sync"), 1, "one sync within 30 s");

        let (bw, calls) = provider(|call| match call.args[0].as_str() {
            "sync" => failed("Failed to fetch"),
            "get" => ok(&item(serde_json::json!({}))),
            _ => ok(""),
        });
        let first = bw.describe(ITEM_ID).unwrap();
        assert!(first.stale, "read from the local copy");
        assert_eq!(first.state, ItemState::Usable);
        assert!(bw.describe(ITEM_ID).unwrap().stale);
        assert_eq!(count(&calls, "sync"), 2, "a failed sync is tried again");
    }

    /// The item changed on the server before the host was opened. Describe
    /// syncs first, so it shows the new revision, and a save checked against
    /// that revision goes through.
    #[test]
    fn edit_after_server_change_converges_on_reopen() {
        let synced = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let local = synced.clone();
        let (bw, calls) = provider(move |call| match call.args[0].as_str() {
            "sync" => {
                local.store(true, std::sync::atomic::Ordering::SeqCst);
                ok("")
            }
            "get" => {
                let revision = if local.load(std::sync::atomic::Ordering::SeqCst) {
                    "r2"
                } else {
                    "r1"
                };
                ok(&item(serde_json::json!({ "revisionDate": revision })))
            }
            _ => ok(""),
        });
        let seen = bw.describe(ITEM_ID).unwrap();
        assert_eq!(seen.revision.as_deref(), Some("r2"));
        let update = LoginUpdate {
            expected_revision: seen.revision.clone(),
            ..new_password(TYPED)
        };
        bw.update_login(ITEM_ID, &update).unwrap();
        assert_eq!(count(&calls, "edit item"), 1);
    }

    /// A bitwarden answer for an item in an organization, its organization
    /// and its collections. `HIDDEN_COLLECTION_ID` is one the person cannot
    /// see, so it is not listed.
    fn org_answers(
        got: String,
    ) -> impl Fn(&Call) -> std::io::Result<BwOutput> + Send + Sync + 'static {
        move |call| match (call.args[0].as_str(), call.args[1].as_str()) {
            ("get", "item") => ok(&got),
            ("get", "organization") => ok(&format!(r#"{{"id":"{ORG_ID}","name":"Acme"}}"#)),
            ("list", "collections") => ok(&format!(
                r#"[{{"id":"{COLLECTION_ID}","organizationId":"{ORG_ID}","name":"IT"}}]"#
            )),
            _ => ok(""),
        }
    }

    fn org_item(flags: serde_json::Value) -> String {
        let mut extra = flags;
        extra["organizationId"] = ORG_ID.into();
        extra["collectionIds"] = serde_json::json!([COLLECTION_ID, HIDDEN_COLLECTION_ID]);
        item(extra)
    }

    #[test]
    fn name_cache_is_cleared_on_lock() {
        let (bw, calls) = provider(org_answers(org_item(
            serde_json::json!({ "edit": true, "viewPassword": true }),
        )));
        bw.describe(ITEM_ID).unwrap();
        bw.describe(ITEM_ID).unwrap();
        assert_eq!(count(&calls, "get organization"), 1, "cached");
        bw.lock();
        let again = bw.describe(ITEM_ID).unwrap();
        assert_eq!(count(&calls, "get organization"), 2, "asked again");
        assert_eq!(count(&calls, "sync"), 2, "the last sync was forgotten too");
        assert_eq!(again.organization.unwrap().name.as_deref(), Some("Acme"));
    }

    /// Only a login with the marker field holding this save's marker is the
    /// one this save made.
    #[test]
    fn marker_lookup_reads_fields_only_in_marker_items() {
        let listed = serde_json::json!([
            { "id": "not-a-login", "type": 2, "fields": [{ "name": MARKER_FIELD, "value": MARKER }] },
            { "id": "other-field", "type": 1, "fields": [{ "name": "note", "value": MARKER }] },
            { "id": "other-save", "type": 1, "fields": [{ "name": MARKER_FIELD, "value": "x" }] },
            { "id": "no-fields", "type": 1, "fields": null },
            { "id": NEW_ID, "type": 1, "fields": [{ "name": MARKER_FIELD, "value": MARKER }] },
        ])
        .to_string();
        let (bw, calls) = provider(move |_| ok(&listed));
        assert_eq!(
            bw.find_by_marker("Front desk", MARKER).unwrap().as_deref(),
            Some(NEW_ID)
        );
        assert_eq!(bw.find_by_marker("Front desk", "nobody's").unwrap(), None);
        assert_eq!(
            calls.lock()[0].args[..3],
            ["list", "items", "--search=Front desk"]
        );
        let before = calls.lock().len();
        assert_eq!(bw.find_by_marker(" ", MARKER).unwrap(), None);
        assert_eq!(bw.find_by_marker("Front desk", "").unwrap(), None);
        assert_eq!(calls.lock().len(), before, "nothing to look for, no call");
    }

    #[test]
    fn describe_states() {
        let personal = |extra: serde_json::Value| item(extra);
        // (answer, state, read only)
        let cases = [
            (personal(serde_json::json!({})), ItemState::Usable, false),
            (
                personal(serde_json::json!({ "deletedDate": "2026-02-01T00:00:00.000Z" })),
                ItemState::InTrash,
                false,
            ),
            (
                personal(serde_json::json!({ "type": 2, "login": null })),
                ItemState::NotALogin,
                false,
            ),
            (
                personal(serde_json::json!({ "archivedDate": "2026-02-01T00:00:00.000Z" })),
                ItemState::Archived,
                true,
            ),
            (
                org_item(serde_json::json!({ "edit": true, "viewPassword": false })),
                ItemState::PasswordHidden,
                false,
            ),
            (
                org_item(serde_json::json!({ "edit": false, "viewPassword": true })),
                ItemState::ReadOnly,
                true,
            ),
            // Decision 11.3: flags `bw` did not print read as the safe answer.
            (
                org_item(serde_json::json!({})),
                ItemState::PasswordHidden,
                true,
            ),
            (
                org_item(serde_json::json!({ "edit": true, "viewPassword": true })),
                ItemState::Usable,
                false,
            ),
        ];
        for (got, state, read_only) in cases {
            let (bw, _) = provider(org_answers(got.clone()));
            let seen = bw.describe(ITEM_ID).unwrap();
            assert_eq!(seen.state, state, "{got}");
            assert_eq!(seen.read_only, read_only, "{got}");
        }

        let (bw, _) = provider(|_| failed("Not found."));
        let missing = bw.describe(ITEM_ID).unwrap();
        assert_eq!(missing.state, ItemState::Missing);
        assert_eq!(missing.id, ITEM_ID);

        let (bw, _) = provider(org_answers(org_item(
            serde_json::json!({ "edit": true, "viewPassword": true }),
        )));
        let seen = bw.describe(ITEM_ID).unwrap();
        assert_eq!(
            seen.organization,
            Some(NamedRef {
                id: ORG_ID.into(),
                name: Some("Acme".into())
            })
        );
        assert_eq!(
            seen.collections,
            [
                NamedRef {
                    id: COLLECTION_ID.into(),
                    name: Some("IT".into())
                },
                NamedRef {
                    id: HIDDEN_COLLECTION_ID.into(),
                    name: None
                },
            ]
        );
        assert_eq!(seen.username.as_deref(), Some("alice"));
        assert_eq!(seen.uris, ["rdp://srv01"]);
        assert!(seen.has_password);
        assert!(!seen.has_totp);
        assert!(!seen.marked);
    }

    #[test]
    fn destinations_drop_read_only_collections_and_no_folder() {
        let (bw, _) = provider(|call| match call.args[1].as_str() {
            "folders" => ok(&format!(
                r#"[{{"id":null,"name":"No Folder"}},{{"id":"{FOLDER_ID}","name":"Work"}}]"#
            )),
            "organizations" => ok(&format!(
                r#"[{{"id":"{ORG_ID}","name":"Acme","enabled":true}},
                   {{"id":"55555555-6666-4777-8888-999900001111","name":"Gone","enabled":false}}]"#
            )),
            "collections" => ok(&format!(
                r#"[{{"id":"{COLLECTION_ID}","name":"IT","readOnly":false}},
                   {{"id":"{HIDDEN_COLLECTION_ID}","name":"Audit","readOnly":true}}]"#
            )),
            other => panic!("unexpected bw list {other}"),
        });
        let got = bw.destinations().unwrap();
        assert_eq!(
            got.folders,
            [NamedRef {
                id: FOLDER_ID.into(),
                name: Some("Work".into())
            }]
        );
        assert_eq!(
            got.organizations.len(),
            1,
            "a disabled organization is left out"
        );
        assert_eq!(got.organizations[0].name, "Acme");
        assert_eq!(
            got.organizations[0].collections,
            [NamedRef {
                id: COLLECTION_ID.into(),
                name: Some("IT".into())
            }]
        );
    }

    #[test]
    fn destinations_treat_a_missing_read_only_as_writable() {
        let (bw, _) = provider(|call| match call.args[1].as_str() {
            "folders" => ok("[]"),
            "organizations" => ok(&format!(r#"[{{"id":"{ORG_ID}","name":"Acme"}}]"#)),
            "collections" => ok(&format!(r#"[{{"id":"{COLLECTION_ID}","name":"IT"}}]"#)),
            other => panic!("unexpected bw list {other}"),
        });
        let got = bw.destinations().unwrap();
        assert_eq!(got.organizations[0].collections.len(), 1);
    }

    /// One case per row of the table in `failure`, from what `bw` and the
    /// server print.
    #[test]
    fn error_codes_map_from_recorded_stderr() {
        let (bw, _) = provider(|_| ok(""));
        let policy = |line: &str| format!("{ORG_POLICY}: {line}");
        let cases: Vec<(&str, Op, ProviderCode, String)> = vec![
            ("You are not logged in.", Op::Read, ProviderCode::SignedOut, SIGNED_OUT.into()),
            (
                "Not found.",
                Op::Read,
                ProviderCode::ItemMissing,
                "the item is no longer in your vault".into(),
            ),
            (
                "The cipher you are updating is out of date. Please save your work, sync your vault, and try again.",
                Op::Edit,
                ProviderCode::ChangedElsewhere,
                CHANGED_ELSEWHERE.into(),
            ),
            ("Edit cancelled.", Op::Edit, ProviderCode::Archived, ARCHIVED.into()),
            (
                "Editing this item type is restricted by organizational policy.",
                Op::Edit,
                ProviderCode::OrgPolicy,
                policy("Editing this item type is restricted by organizational policy."),
            ),
            (
                "You do not have permission to edit this item.",
                Op::Edit,
                ProviderCode::NoEditPermission,
                NO_EDIT.into(),
            ),
            (
                "NoEditPermission",
                Op::Create,
                ProviderCode::NoEditPermission,
                "you cannot add items to that collection".into(),
            ),
            // What the Bitwarden server and Vaultwarden print when they, not
            // the CLI, refuse a write.
            (
                "You do not have permissions to edit this.",
                Op::Edit,
                ProviderCode::NoEditPermission,
                NO_EDIT.into(),
            ),
            (
                "Cipher is not write accessible",
                Op::Edit,
                ProviderCode::NoEditPermission,
                NO_EDIT.into(),
            ),
            (
                "No rights to modify the collection",
                Op::Create,
                ProviderCode::NoEditPermission,
                "you cannot add items to that collection".into(),
            ),
            (
                "Resource not found.",
                Op::Create,
                ProviderCode::NoEditPermission,
                "you cannot add items to that collection".into(),
            ),
            (
                "Not found.",
                Op::Create,
                ProviderCode::NoEditPermission,
                "you cannot add items to that collection".into(),
            ),
            (
                "Premium membership is required to use this feature.",
                Op::Edit,
                ProviderCode::PremiumRequired,
                "this needs a Bitwarden premium account: Premium membership is required to use this feature.".into(),
            ),
            ("Cannot edit an archived item.", Op::Edit, ProviderCode::Archived, ARCHIVED.into()),
            (
                "Cannot edit a deleted item.",
                Op::Edit,
                ProviderCode::InTrash,
                "the item is in Bitwarden's trash".into(),
            ),
            (
                "A single organization policy prevents this.",
                Op::Create,
                ProviderCode::OrgPolicy,
                policy("A single organization policy prevents this."),
            ),
            (
                "Something else went wrong.",
                Op::Read,
                ProviderCode::Error,
                "Something else went wrong.".into(),
            ),
        ];
        for (stderr, op, code, message) in cases {
            let out = BwOutput {
                success: false,
                stdout: Zeroizing::new(String::new()),
                stderr: format!("{stderr}\n"),
            };
            assert_eq!(
                said(&bw.failure(&out, None, op)),
                (Some(code), message),
                "{stderr}"
            );
        }
        for stderr in ["Vault is locked.", "Master password is required."] {
            let out = BwOutput {
                success: false,
                stdout: Zeroizing::new(String::new()),
                stderr: stderr.into(),
            };
            assert!(
                matches!(
                    bw.failure(&out, None, Op::Read),
                    Error::ProviderLocked { .. }
                ),
                "{stderr}"
            );
        }
        // The two that come from running `bw`, not from what it said.
        let (bw, _) = provider(|_| timed_out());
        let err = bw.search("x").unwrap_err();
        assert_eq!(
            said(&err),
            (Some(ProviderCode::Timeout), TIMED_OUT.to_string())
        );
        let (bw, _) = provider(|_| Err(std::io::ErrorKind::NotFound.into()));
        let err = bw.search("x").unwrap_err();
        assert_eq!(
            said(&err),
            (Some(ProviderCode::NotInstalled), NOT_INSTALLED.to_string())
        );
    }

    /// "Locked" alone can be a policy's or a collection's name: only "vault
    /// is locked" locks the provider and forgets the key.
    #[test]
    fn bare_locked_is_not_provider_locked() {
        let (bw, calls) = provider(|call| match call.args[0].as_str() {
            "unlock" => ok("session-key-123"),
            "list" => failed("Locked"),
            _ => ok(""),
        });
        bw.unlock("pw").unwrap();
        let err = bw.search("x").unwrap_err();
        assert_eq!(said(&err).0, Some(ProviderCode::Error));
        bw.search("x").unwrap_err();
        assert_eq!(
            env_of(calls.lock().last().unwrap(), SESSION_ENV),
            Some("session-key-123"),
            "the key is kept"
        );
    }

    #[test]
    fn status_reports_not_installed_after_error_rework() {
        let (bw, _) = provider(|_| Err(std::io::ErrorKind::NotFound.into()));
        let status = bw.status();
        assert_eq!(status.state, ProviderState::NotInstalled);
        assert!(status.detail.unwrap().contains("bw login"));
        // A `bw` that hangs is an error, not a missing one.
        let (bw, _) = provider(|_| timed_out());
        let status = bw.status();
        assert_eq!(status.state, ProviderState::Error);
        assert_eq!(
            status.detail.as_deref(),
            Some(format!("{NAME}: {TIMED_OUT}").as_str())
        );
    }

    /// The typed password goes to `bw` on stdin only, and neither it nor the
    /// item's old password is in any argument, in the environment beside the
    /// two variables meant for secrets, in an error or in a description.
    #[test]
    fn no_secret_in_args_env_or_errors() {
        let (bw, calls) = provider(
            |call| match (call.args[0].as_str(), call.args[1].as_str()) {
                ("unlock", _) => ok("session-key-123"),
                ("list", _) => ok("[]"),
                ("create", _) => failed(&format!(
                    "Validation error: login.password {TYPED} is invalid"
                )),
                ("get", _) => ok(&item(serde_json::json!({}))),
                ("edit", _) => failed(&format!("Server said {TYPED} replaced {OLD}")),
                _ => ok(""),
            },
        );
        bw.unlock("master-pw").unwrap();
        let errors = [
            bw.create_login(&new_login()).unwrap_err().to_string(),
            bw.update_login(ITEM_ID, &new_password(TYPED))
                .unwrap_err()
                .to_string(),
        ];
        let description = serde_json::to_string(&bw.describe(ITEM_ID).unwrap()).unwrap();
        for text in errors.iter().chain([&description]) {
            assert!(!text.contains(TYPED), "{text}");
            assert!(!text.contains(OLD), "{text}");
        }
        let calls = calls.lock();
        assert!(calls.iter().any(|c| c.stdin.is_some()));
        for call in calls.iter() {
            for arg in &call.args {
                assert!(!arg.contains(TYPED) && !arg.contains(OLD), "{arg}");
            }
            for (key, value) in &call.env {
                if key != SESSION_ENV && key != PASSWORD_ENV {
                    assert!(!value.contains(TYPED) && !value.contains(OLD), "{key}");
                }
            }
        }
    }

    #[test]
    fn scrub_removes_a_secret_from_stderr() {
        assert_eq!(
            scrub(format!("bad value {TYPED} here"), &[TYPED]),
            "the bw command failed"
        );
        assert_eq!(scrub("nothing secret".into(), &[TYPED]), "nothing secret");
        assert_eq!(
            scrub("an empty secret is no secret".into(), &[""]),
            "an empty secret is no secret"
        );
        let err = scrub_error(
            coded(ProviderCode::OrgPolicy, format!("x {OLD}")),
            &[TYPED, OLD],
        );
        assert_eq!(
            said(&err),
            (
                Some(ProviderCode::OrgPolicy),
                "the bw command failed".to_string()
            )
        );
        let err = scrub_error(provider_error(TYPED), &[TYPED]);
        assert_eq!(said(&err).1, "the bw command failed");
    }

    #[test]
    fn rfc3339_writes_bitwarden_dates() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(rfc3339(1_700_000_000), "2023-11-14T22:13:20.000Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00.000Z");
        assert_eq!(rfc3339(-1), "1969-12-31T23:59:59.000Z");
    }

    /// What is written to the child's stdin arrives whole, even when it is
    /// more than a pipe holds while the child is writing its answer.
    #[test]
    fn stdin_reaches_the_child() {
        let mut command = if cfg!(windows) {
            Command::new("sort")
        } else {
            Command::new("cat")
        };
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let lines: Vec<String> = (0..20_000).map(|n| format!("line-{n:06}")).collect();
        let input = Zeroizing::new(format!("{}\n", lines.join("\n")).into_bytes());
        let (status, stdout, _) =
            run_bounded(command, Duration::from_secs(30), Some(input)).unwrap();
        assert!(status.success());
        let echoed: Vec<String> = String::from_utf8_lossy(&stdout)
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(echoed, lines);
    }

    #[test]
    fn a_missing_bw_is_reported_as_not_installed() {
        let (bw, _) = provider(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no such file",
            ))
        });
        assert_eq!(bw.status().state, ProviderState::NotInstalled);
        assert!(matches!(
            bw.search("x"),
            Err(Error::ProviderFailed {
                code: ProviderCode::NotInstalled,
                ..
            })
        ));
    }

    #[test]
    fn status_reads_the_three_states_and_the_account() {
        for (said, state) in [
            ("unlocked", ProviderState::Ready),
            ("locked", ProviderState::Locked),
            ("unauthenticated", ProviderState::SignedOut),
        ] {
            let (bw, calls) = provider(move |_| {
                ok(&format!(
                    r#"{{"serverUrl":null,"userEmail":"me@example.com","status":"{said}"}}"#
                ))
            });
            let status = bw.status();
            assert_eq!(status.state, state, "{said}");
            assert_eq!(status.account.as_deref(), Some("me@example.com"));
            assert_eq!(calls.lock()[0].args, ["status", "--nointeraction"]);
        }
    }

    #[test]
    fn a_warning_before_the_json_does_not_break_status() {
        let (bw, _) = provider(|_| ok("A new version is available.\n{\"status\":\"locked\"}"));
        assert_eq!(bw.status().state, ProviderState::Locked);
    }

    #[test]
    fn unlock_passes_the_password_by_environment_and_keeps_the_session_key() {
        let (bw, calls) = provider(|call| match call.args[0].as_str() {
            "unlock" => ok("session-key-123\n"),
            "sync" => ok("Syncing complete."),
            "list" => ok("[]"),
            other => panic!("unexpected bw {other}"),
        });
        bw.unlock("correct horse").unwrap();
        bw.search("front desk").unwrap();

        let calls = calls.lock();
        let unlock = &calls[0];
        assert_eq!(
            unlock.args,
            [
                "unlock",
                "--raw",
                "--passwordenv",
                PASSWORD_ENV,
                "--nointeraction"
            ]
        );
        assert_eq!(env_of(unlock, PASSWORD_ENV), Some("correct horse"));
        assert!(
            !unlock.args.iter().any(|a| a.contains("correct horse")),
            "the master password must never be an argument"
        );
        // Everything after the unlock carries the key, in the environment.
        for later in &calls[1..] {
            assert_eq!(env_of(later, SESSION_ENV), Some("session-key-123"));
            assert_eq!(env_of(later, PASSWORD_ENV), None);
            assert!(!later.args.iter().any(|a| a.contains("session-key-123")));
        }
        assert_eq!(calls[2].args[..3], ["list", "items", "--search=front desk"]);
    }

    /// The reason `json_from` exists, for the one answer that is not JSON.
    #[test]
    fn a_notice_before_the_session_key_is_not_part_of_the_key() {
        let (bw, calls) = provider(|call| match call.args[0].as_str() {
            "unlock" => ok("A new version is available.\nsession-key-123\n"),
            "sync" => ok(""),
            _ => ok("[]"),
        });
        bw.unlock("pw").unwrap();
        bw.search("x").unwrap();
        assert_eq!(
            env_of(calls.lock().last().unwrap(), SESSION_ENV),
            Some("session-key-123")
        );
    }

    /// A `bw` that never answers is killed, and what it had printed is not
    /// handed on.
    #[test]
    fn a_child_that_does_not_finish_is_killed_at_the_limit() {
        let mut command = if cfg!(windows) {
            let mut c = Command::new("cmd");
            c.args(["/C", "echo started & ping -n 30 127.0.0.1 > NUL"]);
            c
        } else {
            let mut c = Command::new("sh");
            c.args(["-c", "echo started; sleep 30"]);
            c
        };
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let began = Instant::now();
        let err = run_bounded(command, Duration::from_millis(400), None).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            began.elapsed() < Duration::from_secs(10),
            "the child was waited for instead of killed"
        );
    }

    /// The ordinary case still returns everything the child printed.
    #[test]
    fn a_child_that_finishes_returns_its_output_and_status() {
        let mut command = if cfg!(windows) {
            let mut c = Command::new("cmd");
            c.args(["/C", "echo out & echo err 1>&2 & exit /B 3"]);
            c
        } else {
            let mut c = Command::new("sh");
            c.args(["-c", "echo out; echo err 1>&2; exit 3"]);
            c
        };
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let (status, stdout, stderr) = run_bounded(command, Duration::from_secs(20), None).unwrap();
        assert_eq!(status.code(), Some(3));
        assert!(String::from_utf8_lossy(&stdout).contains("out"));
        assert!(String::from_utf8_lossy(&stderr).contains("err"));
    }

    /// `bw` from npm or Homebrew is a `#!/usr/bin/env node` script, so the
    /// directory it was found in has to be on the child's `PATH`, ahead of
    /// what an app opened from the Dock inherits.
    #[test]
    fn the_child_can_find_what_bw_was_found_beside() {
        let dirs = |list: &[&str]| list.iter().map(PathBuf::from).collect::<Vec<_>>();
        let inherited = std::env::join_paths(dirs(&["/usr/bin", "/bin", "", "/usr/bin"])).unwrap();
        assert_eq!(
            child_dirs(
                Some(&inherited),
                Some(Path::new("/opt/homebrew/bin")),
                &["/usr/local/bin", "/usr/bin"],
            ),
            dirs(&["/opt/homebrew/bin", "/usr/bin", "/bin", "/usr/local/bin"])
        );
        // With nothing inherited and `bw` named without a directory, what
        // is left is the usual places.
        assert_eq!(
            child_dirs(None, Some(Path::new("")), &["/usr/bin"]),
            dirs(&["/usr/bin"])
        );
        // Windows hands a child the user's whole PATH; nothing is repaired.
        assert_eq!(
            child_path(Some(&inherited), Some(Path::new("/opt/homebrew/bin"))).is_none(),
            cfg!(windows)
        );
    }

    #[test]
    fn sync_gets_less_time_than_a_local_read() {
        assert!(timeout_for(&["sync"]) < timeout_for(&["get", "item", ITEM_ID]));
        assert!(timeout_for(&[]) >= Duration::from_secs(30));
    }

    #[test]
    fn a_wrong_master_password_says_so_and_keeps_nothing() {
        let (bw, calls) = provider(|call| match call.args[0].as_str() {
            "unlock" => failed("Invalid master password."),
            _ => ok("[]"),
        });
        let err = bw.unlock("nope").unwrap_err().to_string();
        assert!(err.contains("not accepted"), "{err}");
        bw.search("x").unwrap();
        assert_eq!(env_of(&calls.lock()[1], SESSION_ENV), None);
    }

    /// Since the CLI moved its crypto into the Rust SDK (2026.x), a wrong
    /// master password no longer says "Invalid master password": the SDK
    /// logs a failed decryption, and the error that follows says the same.
    /// The stderr below is bw 2026.10.1's, word for word.
    #[test]
    fn a_wrong_master_password_through_the_sdk_says_so() {
        let (bw, _) = provider(|_| {
            failed(
                "ERROR bitwarden_crypto::keys::master_key: error=The decryption operation failed\n\
                 \n\
                 ERROR bitwarden_core::client::internal: error=Cryptography error, The decryption operation failed\n\
                 \n\
                 ERROR bitwarden_core::key_management::crypto: error=Cryptography error, The decryption operation failed\n\
                 \n\
                 Cryptography error, The decryption operation failed\n",
            )
        });
        let err = bw.unlock("nope").unwrap_err().to_string();
        assert!(err.contains("not accepted"), "{err}");
    }

    /// An empty password is not sent: `bw` reads an empty `--passwordenv` as
    /// unset and answers with its own wording about environment variables.
    #[test]
    fn an_empty_master_password_runs_nothing() {
        let (bw, calls) = provider(|call| panic!("ran bw {:?}", call.args));
        let err = bw.unlock("").unwrap_err().to_string();
        assert!(err.contains("master password"), "{err}");
        assert!(calls.lock().is_empty());
    }

    /// What is shown for a failure nobody has a sentence for is `bw`'s own
    /// message, not a log line the SDK printed before it.
    #[test]
    fn an_unknown_failure_shows_the_message_not_the_sdk_log_line() {
        let (bw, _) = provider(|_| {
            failed(
                "ERROR bitwarden_core::client: error=something internal\n\
                 Your session has expired.\n",
            )
        });
        let err = bw.unlock("pw").unwrap_err().to_string();
        assert!(err.contains("Your session has expired."), "{err}");
        assert!(!err.contains("bitwarden_core"), "{err}");
    }

    #[test]
    fn first_line_skips_log_lines_unless_there_is_nothing_else() {
        assert_eq!(
            first_line("WARN bitwarden_x::y: z\n  \nthe message\n"),
            Some("the message")
        );
        assert_eq!(
            first_line("ERROR bitwarden_x::y: only this"),
            Some("ERROR bitwarden_x::y: only this")
        );
        assert_eq!(
            first_line("ERROR: not a log line"),
            Some("ERROR: not a log line")
        );
        assert_eq!(first_line("  \n"), None);
    }

    #[test]
    fn locking_forgets_the_session_key() {
        let (bw, calls) = provider(|call| match call.args[0].as_str() {
            "unlock" => ok("key"),
            "sync" => ok(""),
            _ => ok("[]"),
        });
        bw.unlock("pw").unwrap();
        bw.lock();
        bw.search("x").unwrap();
        let calls = calls.lock();
        assert_eq!(env_of(calls.last().unwrap(), SESSION_ENV), None);
    }

    #[test]
    fn search_lists_logins_only_and_never_a_password() {
        let (bw, _) = provider(|_| {
            ok(r#"[
                {"id":"a","name":"Front desk","type":1,
                 "login":{"username":"CORP\\reception","password":"hunter2",
                          "uris":[{"match":null,"uri":"rdp://srv:3390"},
                                  {"match":3,"uri":"androidapp://com.example.desk"},
                                  {"uri":""},
                                  {"uri":null},
                                  {"match":0,"uri":"https://Portal.example.com/login"},
                                  {"uri":"rdp://srv:3390"}]}},
                {"id":"b","name":"A note","type":2,"notes":"hunter2"},
                {"id":"c","name":"","type":1,"login":{"username":""}}
            ]"#)
        });
        let found = bw.search(" desk ").unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].id, "a");
        assert_eq!(found[0].name, "Front desk");
        assert_eq!(found[0].username.as_deref(), Some(r"CORP\reception"));
        assert_eq!(
            found[0].targets,
            [
                VaultTarget {
                    scheme: Some("rdp".into()),
                    address: "srv".into(),
                    port: Some(3390),
                },
                VaultTarget {
                    scheme: Some("https".into()),
                    address: "Portal.example.com".into(),
                    port: None,
                },
            ],
            "app ids and blank URIs are no target, and a repeat is listed once"
        );
        assert!(!found[0].matches_host, "ranking is the caller's");
        assert_eq!(found[1].name, "(no name)");
        assert_eq!(found[1].username, None);
        assert!(found[1].targets.is_empty());
        let sent = serde_json::to_string(&found).unwrap();
        assert!(!sent.contains("hunter2"), "a password reached the picker");
        assert!(
            !sent.contains("\"password\""),
            "no password field reached the picker: {sent}"
        );
    }

    /// Every URI comes back, so ranking can find a match past the tenth;
    /// `rank_near` cuts the list to the first ten with the match first.
    #[test]
    fn search_keeps_every_uri_for_ranking() {
        let uris: Vec<String> = (1..=15)
            .map(|n| format!(r#"{{"uri":"host{n}.example"}}"#))
            .collect();
        let reply = format!(
            r#"[{{"id":"a","name":"Many","type":1,"login":{{"uris":[{}]}}}}]"#,
            uris.join(",")
        );
        let (bw, _) = provider(move |_| ok(&reply));
        let found = bw.search("many").unwrap();
        assert_eq!(found[0].targets.len(), 15);
        assert_eq!(found[0].uri_count, 15);
        let near = super::super::VaultNear {
            address: "host12.example".into(),
            ..Default::default()
        };
        let ranked = super::super::rank_near(found, Some(&near), false);
        let addresses: Vec<&str> = ranked[0]
            .targets
            .iter()
            .map(|t| t.address.as_str())
            .collect();
        assert_eq!(addresses.len(), MAX_TARGETS);
        assert_eq!(addresses[0], "host12.example", "the match first");
        assert_eq!(addresses[1], "host1.example", "then the item's own order");
        assert_eq!(ranked[0].uri_count, 15);
    }

    /// The cut to 50 happens after ranking, in the command, so the provider
    /// hands back every login it found.
    #[test]
    fn search_no_longer_truncates_before_ranking() {
        let items: Vec<String> = (0..80)
            .map(|n| format!(r#"{{"id":"i{n}","name":"Item {n}","type":1,"login":{{}}}}"#))
            .collect();
        let reply = format!("[{}]", items.join(","));
        let (bw, _) = provider(move |_| ok(&reply));
        assert_eq!(bw.search("item").unwrap().len(), 80);
    }

    /// Text that looks like an option is still the text searched for.
    #[test]
    fn a_search_for_text_that_looks_like_an_option_is_one_argument() {
        let (bw, calls) = provider(|_| ok("[]"));
        bw.search("--session").unwrap();
        bw.search("-x front").unwrap();
        let calls = calls.lock();
        assert_eq!(
            calls[0].args,
            ["list", "items", "--search=--session", "--nointeraction"]
        );
        assert_eq!(
            calls[1].args,
            ["list", "items", "--search=-x front", "--nointeraction"]
        );
    }

    #[test]
    fn an_empty_query_runs_nothing() {
        let (bw, calls) = provider(|_| panic!("bw must not be run"));
        assert!(bw.search("   ").unwrap().is_empty());
        assert!(calls.lock().is_empty());
    }

    /// A child that behaves on demand, for the paths `wait_or_kill` must end
    /// in a kill.
    struct FakeChild {
        answers: Vec<std::io::Result<Option<std::process::ExitStatus>>>,
        killed: usize,
    }

    impl Waitable for FakeChild {
        fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
            if self.answers.is_empty() {
                Ok(None)
            } else {
                self.answers.remove(0)
            }
        }
        fn kill_tree(&mut self) {
            self.killed += 1;
        }
    }

    /// An error from `try_wait` must not return before the child is killed:
    /// that would leave the `bw` process tree running, with the vault open.
    #[test]
    fn an_error_while_waiting_kills_the_child_before_it_is_returned() {
        let mut child = FakeChild {
            answers: vec![Ok(None), Err(std::io::Error::other("the handle went bad"))],
            killed: 0,
        };
        let err = wait_or_kill(&mut child, Duration::from_secs(30)).unwrap_err();
        assert_eq!(err.to_string(), "the handle went bad");
        assert_eq!(child.killed, 1);
    }

    #[test]
    fn running_out_of_time_kills_the_child() {
        let mut child = FakeChild {
            answers: Vec::new(),
            killed: 0,
        };
        let err = wait_or_kill(&mut child, Duration::from_millis(60)).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(child.killed, 1);
    }

    #[test]
    fn a_child_that_exits_is_not_killed() {
        let mut child = FakeChild {
            answers: vec![Ok(None), Ok(Some(std::process::ExitStatus::default()))],
            killed: 0,
        };
        let status = wait_or_kill(&mut child, Duration::from_secs(30)).unwrap();
        assert!(status.success());
        assert_eq!(child.killed, 0);
    }

    /// A provider whose fake `bw` can reach the provider itself, so that an
    /// answer can play out what happens while the call is running.
    fn provider_seen_by_its_bw(
        answer: impl Fn(&Bitwarden, &Call) -> std::io::Result<BwOutput> + Send + Sync + 'static,
    ) -> Arc<Bitwarden> {
        let slot: Arc<std::sync::OnceLock<std::sync::Weak<Bitwarden>>> = Arc::default();
        let seen = slot.clone();
        let (bw, _) = provider(move |call| {
            let bw = seen.get().and_then(std::sync::Weak::upgrade).expect("set");
            answer(&bw, call)
        });
        let bw = Arc::new(bw);
        assert!(slot.set(Arc::downgrade(&bw)).is_ok(), "set once");
        bw
    }

    /// End to end through `status`: the provider list can ask `bw status`
    /// with no key while the unlock dialog stores one. The "locked" answer
    /// that comes back must not wipe that key, or the vault would lock again
    /// straight after the person unlocked it.
    #[test]
    fn a_status_that_ran_before_an_unlock_does_not_undo_it() {
        let bw = provider_seen_by_its_bw(|bw, call| {
            assert_eq!(call.args[0], "status");
            assert_eq!(env_of(call, SESSION_ENV), None, "this one ran with no key");
            // The unlock finishes while this call is still running.
            *bw.session.lock() = Some(Zeroizing::new("fresh".to_string()));
            ok(r#"{"status":"locked"}"#)
        });
        assert_eq!(bw.status().state, ProviderState::Locked);
        assert_eq!(
            bw.session_key().as_deref().map(String::as_str),
            Some("fresh"),
            "the key the unlock stored was wiped by an older answer"
        );
    }

    /// The same, through a search that found the vault locked.
    #[test]
    fn a_search_that_ran_before_an_unlock_does_not_undo_it() {
        let bw = provider_seen_by_its_bw(|bw, _| {
            *bw.session.lock() = Some(Zeroizing::new("fresh".to_string()));
            failed("Vault is locked.")
        });
        assert!(matches!(
            bw.search("front desk"),
            Err(Error::ProviderLocked { .. })
        ));
        assert_eq!(
            bw.session_key().as_deref().map(String::as_str),
            Some("fresh")
        );
    }

    /// And the reason `forget` exists at all is still served: a key that ran
    /// and was told the vault is locked is dead, and is dropped.
    #[test]
    fn a_status_that_ran_with_a_dead_key_drops_it() {
        let bw = provider_seen_by_its_bw(|_, call| {
            assert_eq!(env_of(call, SESSION_ENV), Some("stale"));
            ok(r#"{"status":"locked"}"#)
        });
        *bw.session.lock() = Some(Zeroizing::new("stale".to_string()));
        assert_eq!(bw.status().state, ProviderState::Locked);
        assert!(bw.session_key().is_none());
    }

    /// A call that ran without a key and found the vault locked must not
    /// forget a key an unlock stored while it was running.
    #[test]
    fn a_locked_answer_only_forgets_the_key_it_ran_with() {
        let (bw, _) = provider(|_| failed("Vault is locked."));
        // The search ran before the unlock finished, with no key...
        let used = bw.session_key();
        // ...and the unlock stored one in the meantime.
        *bw.session.lock() = Some(Zeroizing::new("fresh".to_string()));
        let out = failed("Vault is locked.").unwrap();
        assert!(matches!(
            bw.failure(&out, used.as_ref(), Op::Read),
            Error::ProviderLocked { .. }
        ));
        assert_eq!(
            bw.session_key().as_deref().map(String::as_str),
            Some("fresh")
        );
        // The key that did run and was refused is forgotten.
        let used = bw.session_key();
        bw.failure(&out, used.as_ref(), Op::Read);
        assert!(bw.session_key().is_none());
    }

    #[test]
    fn a_locked_vault_is_its_own_error_and_drops_the_dead_key() {
        let (bw, calls) = provider(|call| match call.args[0].as_str() {
            "unlock" => ok("key"),
            "sync" => ok(""),
            _ => failed("Vault is locked."),
        });
        bw.unlock("pw").unwrap();
        assert!(matches!(
            bw.login(ITEM_ID),
            Err(Error::ProviderLocked { provider }) if provider == "Bitwarden"
        ));
        assert!(matches!(bw.search("x"), Err(Error::ProviderLocked { .. })));
        assert_eq!(env_of(calls.lock().last().unwrap(), SESSION_ENV), None);
    }

    #[test]
    fn a_signed_out_cli_says_what_to_run() {
        let (bw, _) = provider(|_| failed("You are not logged in."));
        let err = bw.search("x").unwrap_err().to_string();
        assert!(err.contains("bw login"), "{err}");
    }

    #[test]
    fn login_fetches_the_user_name_and_password_of_one_item() {
        let (bw, calls) = provider(|_| {
            ok(r#"{"id":"x","type":1,"name":"Front desk",
                   "login":{"username":"reception","password":"hunter2","totp":null}}"#)
        });
        let login = bw.login(ITEM_ID).unwrap();
        assert_eq!(login.username.as_deref(), Some("reception"));
        assert_eq!(login.password.as_deref(), Some("hunter2"));
        assert_eq!(
            calls.lock()[0].args,
            ["get", "item", ITEM_ID, "--nointeraction"]
        );
    }

    #[test]
    fn an_item_that_is_gone_or_is_not_a_login_is_explained() {
        let (gone, _) = provider(|_| failed("Not found."));
        let err = gone.login(ITEM_ID).unwrap_err().to_string();
        assert_eq!(
            err,
            "Bitwarden: the linked item is no longer in the vault; choose another item in the host's Sign in section"
        );

        let (note, _) = provider(|_| ok(r#"{"id":"x","type":2,"name":"A note"}"#));
        let err = note.login(ITEM_ID).unwrap_err().to_string();
        assert!(err.contains("not a login"), "{err}");
    }

    #[test]
    fn an_item_id_that_is_not_an_id_never_reaches_bw() {
        let (bw, calls) = provider(|_| panic!("bw must not be run"));
        for bad in [
            "",
            "--session",
            "a b",
            "x;rm",
            "a/b",
            &"a".repeat(65),
            // A word is a name search to `bw`, not an id.
            "github",
            // The spellings the UUID parser takes and `bw` does not.
            "0e9a1c2e111142228333444455556666",
            "{0e9a1c2e-1111-4222-8333-444455556666}",
            "urn:uuid:0e9a1c2e-1111-4222-8333-444455556666",
        ] {
            assert!(bw.login(bad).is_err(), "{bad:?} was accepted");
        }
        assert!(calls.lock().is_empty());
    }
}

/// Against the real `bw` on this computer, not the fake the tests above use.
///
/// Ignored by default: CI has no `bw`, and these start real processes. Run:
///
/// ```sh
/// cargo test -p vnc-store --lib live_bw -- --ignored --nocapture --test-threads=1
/// ```
///
/// Signed out, they check what DeskVNC makes of the CLI's real answers, that
/// text typed into the search box reaches `bw` as data and nothing else, and
/// (on Windows, through a stand-in shaped like npm's `bw.cmd`) that a `bw`
/// that runs out of time is killed with the `node` it started.
///
/// Signed in and unlocked, set `DESKVNC_BW_TEST_QUERY` to part of an item's
/// name and one more test fetches that item. For the vault to be unlocked
/// either export a `BW_SESSION` from `bw unlock` in your own terminal, or set
/// `DESKVNC_BW_MASTER` there (PowerShell: `$env:DESKVNC_BW_MASTER =
/// Read-Host -MaskInput`) to have the test go through DeskVNC's own unlock.
/// Nothing a vault item holds is ever printed: only whether it was there.
#[cfg(test)]
mod live {
    use super::*;

    /// The real provider, or `None` (and the reason) when there is no `bw`.
    fn real() -> Option<Bitwarden> {
        match find_bw() {
            Some(path) => {
                eprintln!("using {}", path.display());
                Some(Bitwarden::new())
            }
            None => {
                eprintln!("skipping: no bw on this computer");
                None
            }
        }
    }

    fn bw_command(args: &[&str]) -> Command {
        let mut command = Command::new(find_bw().expect("bw"));
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x0800_0000);
        }
        command
    }

    /// `bw status`, run here without DeskVNC's runner, for comparison.
    fn cli_status() -> String {
        let out = bw_command(&["status", "--nointeraction"])
            .output()
            .expect("bw status runs");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let reply: StatusReply =
            serde_json::from_str(json_from(&text, '{')).expect("bw status is JSON");
        reply.status
    }

    #[test]
    #[ignore = "runs the real bw CLI"]
    fn live_bw_state_is_the_one_the_cli_reports() {
        let Some(bw) = real() else { return };
        let status = bw.status();
        let cli = cli_status();
        eprintln!(
            "bw says {cli:?}; DeskVNC shows {:?} ({:?})",
            status.state, status.detail
        );
        let expected = match cli.as_str() {
            "unauthenticated" => ProviderState::SignedOut,
            "locked" => ProviderState::Locked,
            "unlocked" => ProviderState::Ready,
            other => panic!("bw reported a status this build does not know: {other:?}"),
        };
        assert_eq!(status.state, expected);
        if expected == ProviderState::SignedOut {
            assert!(
                status
                    .detail
                    .as_deref()
                    .is_some_and(|d| d.contains("bw login")),
                "a signed-out CLI must say what to run"
            );
        }
    }

    /// The sentences DeskVNC shows are chosen by reading `bw`'s own words on
    /// stderr. These are the real words, not the ones the fake prints.
    #[test]
    #[ignore = "runs the real bw CLI"]
    fn live_bw_signed_out_answers_are_recognised() {
        let Some(bw) = real() else { return };
        if bw.status().state != ProviderState::SignedOut {
            eprintln!("skipping: bw is signed in, and this is about being signed out");
            return;
        }
        let search = bw.search("deskvnc live test").unwrap_err().to_string();
        eprintln!("search: {search}");
        assert!(search.contains("bw login"), "{search}");

        let login = bw
            .login("0e9a1c2e-1111-4222-8333-444455556666")
            .unwrap_err()
            .to_string();
        eprintln!("login: {login}");
        assert!(login.contains("bw login"), "{login}");

        // Not a real password: nobody is signed in for it to be checked
        // against, which is the answer under test.
        let unlock = bw
            .unlock("not-a-real-master-password")
            .unwrap_err()
            .to_string();
        eprintln!("unlock: {unlock}");
        assert!(unlock.contains("bw login"), "{unlock}");
        assert!(bw.session_key().is_none());
    }

    /// Text typed into the vault search box goes to `bw` as an argument. On
    /// Windows `bw` is usually `bw.cmd`, which runs through `cmd.exe`, where
    /// `&`, `|` and `%` mean something. Whatever `bw` answers, none of these
    /// may run anything.
    #[test]
    #[ignore = "runs the real bw CLI"]
    fn live_bw_search_text_reaches_bw_as_data() {
        let Some(bw) = real() else { return };
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("ran.txt");
        let m = marker.display().to_string();
        let hostile = [
            format!("x & echo ran > \"{m}\""),
            format!("x | echo ran > \"{m}\""),
            format!("x\" & echo ran > \"{m}\" & \""),
            format!("x ^& echo ran > \"{m}\""),
            "%PATH%".to_string(),
            "!PATH!".to_string(),
            "--session".to_string(),
            "front desk (100%)".to_string(),
        ];
        for query in &hostile {
            let outcome = match bw.search(query) {
                Ok(items) => format!("ok, {} items", items.len()),
                Err(e) => format!("refused: {e}"),
            };
            eprintln!("{query:?} -> {outcome}");
            assert!(!marker.exists(), "{query:?} ran a command");
        }
    }

    /// What the search text looks like by the time `bw` reads it.
    ///
    /// Signed out, `bw` refuses before it reads the search text, so the
    /// hostile-text test above shows that nothing ran but not that the text
    /// arrived as typed: a `%PATH%` expanded on the way would pass it. This
    /// runs a stand-in built exactly like npm's `bw.cmd` (the same `%*`
    /// handed on through `cmd.exe`) whose `node` writes down the arguments
    /// it was given.
    #[cfg(windows)]
    #[test]
    #[ignore = "runs node through a bw.cmd-shaped wrapper"]
    fn live_bw_search_text_arrives_as_typed_through_a_bw_cmd() {
        let dir = tempfile::tempdir().unwrap();
        let record = dir.path().join("argv.json");
        std::fs::write(
            dir.path().join("argv.js"),
            "require('fs').writeFileSync(process.env.DESKVNC_ARGV, \
             JSON.stringify(process.argv.slice(2))); console.log('[]');",
        )
        .unwrap();
        // The last line of npm's bw.cmd, with argv.js in place of bw.js.
        std::fs::write(
            dir.path().join("bw.cmd"),
            "@ECHO off\r\nSETLOCAL\r\nSET \"_prog=node\"\r\nendLocal & \"%_prog%\" \"%~dp0argv.js\" %*\r\n",
        )
        .unwrap();
        std::env::set_var("DESKVNC_ARGV", &record);
        let bw = Bitwarden::with_runner(Box::new(BwCli {
            program: Some(dir.path().join("bw.cmd")),
        }));
        let typed = [
            "x & echo ran",
            "x | more",
            "say \"hi\" & echo ran",
            "x ^& y",
            "%PATH%",
            "!PATH!",
            "--session",
            "front desk (100%)",
            "trailing\\",
        ];
        let mut wrong = Vec::new();
        for query in typed {
            let _ = std::fs::remove_file(&record);
            let outcome = bw.search(query);
            let got: Vec<String> = std::fs::read_to_string(&record)
                .ok()
                .and_then(|text| serde_json::from_str(&text).ok())
                .unwrap_or_default();
            let expected = format!("--search={query}");
            let arrived = got.get(2).cloned();
            eprintln!(
                "{query:?}: {:?} -> {arrived:?}",
                outcome.as_ref().map(|v| v.len())
            );
            if arrived.as_deref() != Some(expected.as_str()) {
                wrong.push((query, arrived));
            }
        }
        std::env::remove_var("DESKVNC_ARGV");
        assert!(wrong.is_empty(), "changed on the way to bw: {wrong:?}");
    }

    /// A stand-in built like npm's `bw.cmd` (`cmd.exe` handing `%*` to
    /// `node`), whose `node` writes its own PID to `pid.txt` and then waits a
    /// minute. It cannot finish early, so a `node` that is gone was killed;
    /// and the test watches that one PID, never anybody else's `bw`.
    #[cfg(windows)]
    fn sleeping_bw_cmd(dir: &Path) -> (PathBuf, PathBuf) {
        let pid_file = dir.join("pid.txt");
        std::fs::write(
            dir.join("sleep.js"),
            "require('fs').writeFileSync(process.argv[2], String(process.pid)); \
             setTimeout(() => {}, 60000);",
        )
        .unwrap();
        std::fs::write(
            dir.join("bw.cmd"),
            "@ECHO off\r\nSETLOCAL\r\nSET \"_prog=node\"\r\nendLocal & \"%_prog%\" \"%~dp0sleep.js\" %*\r\n",
        )
        .unwrap();
        (dir.join("bw.cmd"), pid_file)
    }

    #[cfg(windows)]
    fn sleeping_command(program: &Path, pid_file: &Path) -> Command {
        use std::os::windows::process::CommandExt;
        let mut command = Command::new(program);
        command
            .arg(pid_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(0x0800_0000);
        command
    }

    /// The PID the stand-in's `node` wrote, once it has.
    #[cfg(windows)]
    fn node_pid(pid_file: &Path) -> Option<u32> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(pid) = std::fs::read_to_string(pid_file)
                .ok()
                .and_then(|text| text.trim().parse().ok())
            {
                return Some(pid);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Whether `pid` is still running, after giving a killed one a moment.
    #[cfg(windows)]
    fn still_running(pid: u32) -> bool {
        let alive = || {
            Command::new("tasklist")
                .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
                .output()
                .map(|out| String::from_utf8_lossy(&out.stdout).contains(&format!("\"{pid}\"")))
                .unwrap_or(false)
        };
        let deadline = Instant::now() + Duration::from_secs(3);
        while alive() {
            if Instant::now() >= deadline {
                return true;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        false
    }

    /// A `bw` that runs out of time is killed with the `node` it started.
    ///
    /// Windows only, because that is where `bw` is two processes: npm's
    /// `bw.cmd` is `cmd.exe` starting `node`, and killing the first leaves the
    /// second running with the vault open. Elsewhere `bw` is one process
    /// (a `node` script with a shebang, or a single binary), which a plain
    /// kill stops.
    #[cfg(windows)]
    #[test]
    #[ignore = "starts node through a bw.cmd-shaped wrapper"]
    fn live_bw_a_timed_out_bw_takes_its_node_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let (program, pid_file) = sleeping_bw_cmd(dir.path());

        // The positive control: a plain kill of the wrapper, as before the
        // fix, leaves `node` running. If it does not, this machine cannot
        // show the difference and the check below would prove nothing.
        let mut child = sleeping_command(&program, &pid_file).spawn().unwrap();
        let orphan = node_pid(&pid_file).expect("the stand-in's node started");
        let _ = child.kill();
        let _ = child.wait();
        let orphaned = still_running(orphan);
        let _ = Command::new("taskkill")
            .args(["/PID", &orphan.to_string(), "/F"])
            .output();
        eprintln!("a plain kill of the wrapper left its node running: {orphaned}");
        assert!(
            orphaned,
            "a plain kill stopped node too, so this machine cannot tell the two apart"
        );

        // What DeskVNC does: `run_bounded` at its limit.
        std::fs::remove_file(&pid_file).unwrap();
        let err = run_bounded(
            sleeping_command(&program, &pid_file),
            Duration::from_millis(1500),
            None,
        )
        .expect_err("the stand-in waits a minute");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        let node = node_pid(&pid_file).expect("node was running when the limit hit");
        let left = still_running(node);
        if left {
            let _ = Command::new("taskkill")
                .args(["/PID", &node.to_string(), "/F"])
                .output();
        }
        assert!(
            !left,
            "run_bounded left the wrapper's node (pid {node}) running"
        );
    }

    /// The real `bw.cmd` with a limit shorter than it takes: it is stopped
    /// and the call says it timed out. Which processes were stopped is the
    /// test above; this is that the real wrapper goes through the same path.
    #[test]
    #[ignore = "runs the real bw CLI"]
    fn live_bw_the_real_bw_is_stopped_at_its_limit() {
        if real().is_none() {
            return;
        }
        let began = Instant::now();
        match run_bounded(
            bw_command(&["status", "--nointeraction"]),
            Duration::from_millis(300),
            None,
        ) {
            Err(e) => {
                assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
                eprintln!("stopped after {:?}", began.elapsed());
            }
            Ok(_) => eprintln!("skipping: bw finished in under 0.3 s here"),
        }
    }

    /// Unlocked: a search finds the item named by `DESKVNC_BW_TEST_QUERY` and
    /// fetching it gives a password, of which only its presence is printed.
    ///
    /// Skipped only when that variable is unset. Setting it asks for this
    /// check, so a `bw` that is missing or locked then fails the test: a skip
    /// is reported as "ok", which reads as the vault having been checked.
    #[test]
    #[ignore = "runs the real bw CLI and reads a real vault item"]
    fn live_bw_an_unlocked_vault_gives_a_login() {
        let Ok(query) = std::env::var("DESKVNC_BW_TEST_QUERY") else {
            eprintln!("skipping: set DESKVNC_BW_TEST_QUERY to part of an item's name");
            return;
        };
        let bw = real().expect("DESKVNC_BW_TEST_QUERY is set, so bw must be on PATH");
        if let Ok(master) = std::env::var("DESKVNC_BW_MASTER") {
            bw.unlock(&master)
                .expect("DeskVNC's unlock accepts the master password");
            eprintln!("unlocked through DeskVNC's own unlock");
        }
        let status = bw.status();
        assert!(
            status.state == ProviderState::Ready,
            "bw is {:?} ({:?}); export BW_SESSION or set DESKVNC_BW_MASTER",
            status.state,
            status.detail
        );
        let items = bw.search(&query).expect("search");
        eprintln!("{} login item(s) match", items.len());
        // Nothing matching is a test set up with the wrong name, not a fault
        // in the search, and it is said as that. Searching worked to get here.
        let Some(item) = items.first() else {
            bw.lock();
            panic!(
                "no login item in this vault matches DESKVNC_BW_TEST_QUERY={query:?}; \
                 set it to part of the name of a real login item (as it shows in \
                 Bitwarden's item list) and run again"
            );
        };
        // What the picker is handed, kept to compare with the password
        // fetched below.
        let sent = serde_json::to_string(&items).unwrap();

        let login = bw.login(&item.id).expect("the item is fetched");
        let password = login.password.clone().unwrap_or_default();
        eprintln!(
            "user name present: {}, password present: {}",
            login.username.as_deref().is_some_and(|u| !u.is_empty()),
            !password.is_empty()
        );
        assert!(!password.is_empty());
        assert!(
            !sent.contains(password.as_str()),
            "the item's password reached the search result"
        );
        assert!(!format!("{login:?}").contains(password.as_str()));
        let rdp = login.into_stored(crate::ProtocolKind::Rdp);
        assert!(rdp.rdp_password.is_some());
        bw.lock();
        assert!(bw.session_key().is_none());
    }

    /// Unlocked: `bw list items --search=<address>` finds a login by the
    /// address in one of its URIs, which the before-typing list in the
    /// credential editor relies on. Set `DESKVNC_BW_TEST_ADDRESS` to a host
    /// name that appears in a login item's URI (and not in its name).
    ///
    /// Skipped only when that variable is unset, for the reason the test above
    /// gives.
    #[test]
    #[ignore = "runs the real bw CLI and reads a real vault"]
    fn live_bw_search_finds_an_item_by_its_uri() {
        let Ok(address) = std::env::var("DESKVNC_BW_TEST_ADDRESS") else {
            eprintln!("skipping: set DESKVNC_BW_TEST_ADDRESS to a host in a login's URI");
            return;
        };
        let bw = real().expect("DESKVNC_BW_TEST_ADDRESS is set, so bw must be on PATH");
        if let Ok(master) = std::env::var("DESKVNC_BW_MASTER") {
            bw.unlock(&master)
                .expect("DeskVNC's unlock accepts the master password");
        }
        let status = bw.status();
        assert!(
            status.state == ProviderState::Ready,
            "bw is {:?} ({:?}); export BW_SESSION or set DESKVNC_BW_MASTER",
            status.state,
            status.detail
        );
        let near = super::super::VaultNear {
            address: address.clone(),
            ..Default::default()
        };
        let found =
            super::super::rank_near(bw.search(&address).expect("search"), Some(&near), true);
        eprintln!("{} login item(s) name that host in a URI", found.len());
        bw.lock();
        assert!(
            !found.is_empty(),
            "no login item has a URI naming {address:?}; if one does, bw's search does not \
             match URIs and the editor needs `bw list items --url` instead"
        );
        assert!(found.iter().all(|i| i.matches_host));
    }
}
