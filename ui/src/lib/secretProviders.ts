/**
 * Password managers a saved credential can keep its login in.
 *
 * DeskVNC's own store (the system keychain, see `credentialStore.ts`) holds
 * what somebody typed into it. A provider is the other direction: the login
 * already lives in Bitwarden, and the saved credential only says which item
 * it is. That is `SavedCredential.vault`: a provider id, an item id and the
 * item's name for display. No secret.
 *
 * The webview never sees a password from a provider either. It can list the
 * providers, unlock one, and search for an item (ids, names, user names and
 * the machines its links name). The shell fetches the login itself when a
 * session connects.
 */
import { mustInvoke, safeInvoke } from "./tauri";
import { parseConnectTarget } from "./address";
import type { ProtocolKind, ProviderCaps } from "./types";
import { t } from "../i18n";

/** Mirrors `vnc_store::ProviderState`. */
export type ProviderState =
  | "ready"
  | "locked"
  | "signed-out"
  | "not-installed"
  | "error";

/** Mirrors `commands::providers::ProviderInfo`. */
export interface ProviderInfo {
  id: string;
  name: string;
  state: ProviderState;
  /** The account signed in, when the provider says. */
  account: string | null;
  /** A sentence from the shell when the state alone does not say enough. */
  detail: string | null;
  /**
   * What it can do beyond reading. Optional because a shell older than
   * vault writes does not send it; read it through {@link providerCaps}.
   */
  capabilities?: ProviderCaps;
}

/** A provider's capabilities, all false when the shell did not say. */
export function providerCaps(p: Pick<ProviderInfo, "capabilities"> | null | undefined): ProviderCaps {
  return {
    describe: false,
    destinations: false,
    create: false,
    update: false,
    marker: false,
    ...(p?.capabilities ?? {}),
  };
}

/** Mirrors `vnc_store::VaultRef`: which item a saved credential signs in with. */
export interface VaultRef {
  provider: string;
  itemId: string;
  /** The item's name when it was picked, for display only. */
  itemName: string | null;
  /** The item's user name as last seen. Display only; a connect reads the item. */
  username?: string | null;
  /**
   * The item's addresses as last seen, rendered by Rust from parsed targets
   * (no user name, password, path or query), at most 10. Display only.
   */
  uris?: string[];
  /** Unix seconds of the last look, or null when never. */
  seenAt?: number | null;
}

/** Mirrors `vnc_store::VaultTarget`: one machine an item's login links name. */
export interface VaultTarget {
  /** Lower case, e.g. "rdp" or "https"; null when the link had none. */
  scheme: string | null;
  /** The host as written, with no brackets and no user name. */
  address: string;
  port: number | null;
}

/** Mirrors `vnc_store::VaultItem`: one login, without its password. */
export interface VaultItem {
  id: string;
  name: string;
  username: string | null;
  /**
   * The machines its login links name, at most 10: the one that matched the
   * host first, then the others in item order.
   */
  targets: VaultTarget[];
  /** A target names the host the search was made for (rank 0 to 2). */
  matchesHost: boolean;
  /**
   * How well its best target names the host ({@link hostRank}), or null.
   * Optional on these three because a shell older than the ranking rework
   * does not send them.
   */
  matchRank?: number | null;
  /** Index into `targets` of the target that matched. */
  matchedTarget?: number | null;
  /** Usable distinct targets before the cap of 10, for "+N more". */
  uriCount?: number;
}

/** Mirrors `vnc_store::VaultNear`: the host a search ranks items for. */
export interface VaultNear {
  address: string;
  port?: number | null;
  /** The host's protocol, "rdp", "ssh" or "vnc", so another protocol's link ranks lower. */
  scheme?: string | null;
}

/** The `near` of a search for a host: its address, port and protocol. */
export function nearFor(address: string, port: number | null, protocol: ProtocolKind): VaultNear {
  return { address, port, scheme: protocol === "boundary" ? null : protocol };
}

/** The shell's event for a connect that needed a locked provider. */
export const SECRET_PROVIDER_LOCKED = "secret-provider-locked";
/** A window event that opens the unlock dialog for `detail.provider`. */
export const OPEN_PROVIDER_UNLOCK = "deskvnc:open-provider-unlock";

export function secretProviders(): Promise<ProviderInfo[]> {
  return safeInvoke<ProviderInfo[]>("secret_providers", undefined, []);
}

/** Throws with the provider's own sentence on a wrong master password. */
export async function unlockSecretProvider(provider: string, masterPassword: string): Promise<void> {
  await mustInvoke("unlock_secret_provider", { provider, masterPassword });
}

export async function lockSecretProvider(provider: string): Promise<void> {
  await mustInvoke("lock_secret_provider", { provider });
}

/**
 * Logins matching `query`, those for the `near` host first. With `query`
 * blank, only the logins for the `near` host. Throws when the provider is
 * locked or failed.
 */
export function searchSecretProvider(
  provider: string,
  query: string,
  near?: VaultNear | null,
): Promise<VaultItem[]> {
  return mustInvoke<VaultItem[]>("search_secret_provider", { provider, query, near: near ?? null });
}

/** The reference a picked item becomes, with what the picker showed as its display cache. */
export function vaultRefFromItem(provider: string, item: VaultItem): VaultRef {
  return {
    provider,
    itemId: item.id,
    itemName: item.name || null,
    username: item.username,
    uris: item.targets.map(targetUri),
  };
}

// ---------------------------------------------------------------------------
// Address matching. One TS copy of `host_rank`, `scheme_fits` and
// `VaultTarget::parse` in `crates/vnc-store/src/providers/mod.rs`; the vector
// table in `secretProviders.test.ts` is the same as the Rust `rank_vectors`.
// ---------------------------------------------------------------------------

/** Longest login URI read as a machine, in bytes, as in Rust. */
const MAX_URI_BYTES = 512;

/**
 * Read one login URI as the machine it names, or null when it names none:
 * blank, with spaces in it, an app id, no host, or a port that is not a
 * port. The same rules as `VaultTarget::parse`; the webview only needs it to
 * read a cached URI back, since Rust parses every URI it sends.
 */
export function parseVaultTarget(uri: string): VaultTarget | null {
  const raw = uri.trim();
  if (raw === "" || new TextEncoder().encode(raw).length > MAX_URI_BYTES || /\s/.test(raw)) return null;
  let scheme: string | null = null;
  let rest = raw;
  const sep = raw.indexOf("://");
  if (sep >= 0) {
    const named = asciiLower(raw.slice(0, sep));
    if (named === "androidapp" || named === "iosapp") return null;
    scheme = named === "" ? null : named;
    rest = raw.slice(sep + 3);
  }
  const authority = rest.split(/[/?#]/)[0] ?? "";
  const at = authority.lastIndexOf("@");
  const hostport = at >= 0 ? authority.slice(at + 1) : authority;
  let address: string;
  let port: string | null;
  if (hostport.startsWith("[")) {
    const close = hostport.indexOf("]");
    if (close < 0) return null;
    address = hostport.slice(1, close);
    const after = hostport.slice(close + 1);
    if (after === "") port = null;
    else if (after.startsWith(":")) port = after.slice(1);
    else return null;
  } else if (hostport.split(":").length === 2) {
    [address, port] = hostport.split(":") as [string, string];
  } else {
    // No colon, or a bare IPv6 address that cannot carry a port.
    address = hostport;
    port = null;
  }
  let portNumber: number | null = null;
  if (port !== null) {
    if (!/^\d+$/.test(port)) return null;
    portNumber = Number(port);
    if (portNumber < 1 || portNumber > 65535) return null;
  }
  if (address === "") return null;
  return { scheme, address, port: portNumber };
}

/**
 * A target written back as a URI: `scheme://host[:port]`, or `host[:port]`
 * when it had no scheme, an IPv6 address in brackets. `VaultTarget::to_uri`.
 */
export function targetUri(t: VaultTarget): string {
  const host = t.address.includes(":") ? `[${t.address}]` : t.address;
  const hostPort = t.port ? `${host}:${t.port}` : host;
  return t.scheme ? `${t.scheme}://${hostPort}` : hostPort;
}

/** ASCII only, as Rust's `to_ascii_lowercase` and SQLite's `lower()` are. */
function asciiLower(s: string): string {
  return s.replace(/[A-Z]/g, (c) => c.toLowerCase());
}

/** `vnc_store::normalize_address`: trim, no trailing dots, ASCII lower case. */
export function normalizeAddress(address: string): string {
  return asciiLower(address.trim().replace(/\.+$/, ""));
}

const IPV4 = /^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

/** Whether `host` is an IP literal, brackets or not. */
function isIp(host: string): boolean {
  const h = host.replace(/^\[/, "").replace(/\]$/, "");
  if (IPV4.test(h)) return true;
  if (!h.includes(":") || !/^[0-9a-f:.]+$/i.test(h)) return false;
  try {
    new URL(`http://[${h}]/`);
    return true;
  } catch {
    return false;
  }
}

/** One side is a single label equal to the other's first DNS label. */
function shortNameMatch(a: string, b: string): boolean {
  const short = (one: string, other: string): boolean =>
    one !== "" && !one.includes(".") && other.split(".")[0] === one;
  return short(a, b) || short(b, a);
}

/** Whether a URI scheme is this protocol's. rdp: rdp. ssh: ssh, sftp. vnc: vnc. */
export function schemeFits(uriScheme: string, protocol: string): boolean {
  const s = asciiLower(uriScheme);
  switch (asciiLower(protocol)) {
    case "rdp":
      return s === "rdp";
    case "ssh":
      return s === "ssh" || s === "sftp";
    case "vnc":
      return s === "vnc";
    default:
      return false;
  }
}

/**
 * How well one item URI names the host. 0 same host and port; 1 same host,
 * the URI names no port; 2 same host on another port or for another
 * protocol; 3 a short name, one side a single label equal to the other's
 * first DNS label, and never when either side is an IP literal. Null:
 * another machine. Rank 3 is only ever offered, never used to fill Address.
 */
export function hostRank(t: VaultTarget, near: VaultNear): number | null {
  const nearAddress = near.address.trim().replace(/^\[(.*)\]$/, "$1");
  const a = normalizeAddress(t.address);
  const b = normalizeAddress(nearAddress);
  if (a === b) {
    if (t.scheme && near.scheme && !schemeFits(t.scheme, near.scheme)) return 2;
    const port = near.port ?? null;
    if (t.port !== null && (port === null || t.port === port)) return 0;
    if (t.port === null) return 1;
    return 2;
  }
  if (!isIp(a) && !isIp(b) && shortNameMatch(a, b)) return 3;
  return null;
}

/**
 * The address (and port) one target gives a host. The port is taken only
 * from a target whose scheme fits the protocol or that has none: the 443 of
 * an https link is not where Remote Desktop listens. The result goes through
 * the editor's own parser, so a VNC display number reads as it would typed
 * into Address.
 */
export function addressFromTarget(
  target: VaultTarget,
  protocol: ProtocolKind,
): { address: string; port: number | null } | null {
  const port = target.scheme === null || schemeFits(target.scheme, protocol) ? target.port : null;
  const addr = target.address;
  const text = (addr.includes(":") ? `[${addr}]` : addr) + (port ? `:${port}` : "");
  const parsed = parseConnectTarget(text, protocol);
  if (!parsed.ok) return null;
  return { address: parsed.target.address, port: parsed.target.explicitPort ? parsed.target.port : null };
}

/** Whether an Unlock button makes sense for this provider right now. */
export function canUnlock(p: ProviderInfo): boolean {
  return p.state === "locked";
}

/** One plain sentence about a provider's state, for Preferences and the editor. */
export function describeProvider(p: ProviderInfo): string {
  switch (p.state) {
    case "ready":
      return p.account
        ? t("Unlocked as {account}. Logins kept in it sign in without asking.", { account: p.account })
        : t("Unlocked. Logins kept in it sign in without asking.");
    case "locked":
      return p.account
        ? t("Signed in as {account} and locked. Unlock it to use the passwords it holds.", { account: p.account })
        : t("Signed in and locked. Unlock it to use the passwords it holds.");
    case "signed-out":
      return p.detail ?? t("Nobody is signed in to it on this computer.");
    case "not-installed":
      return p.detail ?? t("Its command line client is not installed on this computer.");
    case "error":
      return p.detail ? t("It could not be read: {detail}", { detail: p.detail }) : t("It could not be read.");
  }
}

/** The target an item matched the host by, else its first. */
export function matchedTarget(item: Pick<VaultItem, "targets" | "matchedTarget">): VaultTarget | null {
  const at = item.matchedTarget ?? 0;
  return item.targets[at] ?? item.targets[0] ?? null;
}

/**
 * The address line of a picker row: the URI that matched the host, not
 * simply the first, and "+N more" when the item has others. Null for an item
 * with no address.
 */
export function itemAddressLabel(item: Pick<VaultItem, "targets" | "matchedTarget" | "uriCount">): string | null {
  const target = matchedTarget(item);
  if (!target) return null;
  const uri = targetUri(target);
  const more = Math.max(0, (item.uriCount ?? item.targets.length) - 1);
  return more > 0 ? t("{uri} +{n} more", { uri, n: more }) : uri;
}

/** An item listed only because a short name matched: marked "similar name". */
export function isSimilarName(item: Pick<VaultItem, "matchRank">): boolean {
  return item.matchRank === 3;
}

/** The shell's message for a provider that needs its master password. */
export function isProviderLockedError(err: unknown): boolean {
  return /is locked; unlock it/i.test(String(err));
}
