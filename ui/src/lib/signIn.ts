/**
 * The host editor's Sign in section, as data and pure functions.
 *
 * The section edits a `SignInDraft`; Save turns it into one `SignInPlan` for
 * `save_host_sign_in`, which writes a new shared secret, then the vault, then
 * the database, then the keychain, in that order. Everything that decides
 * what a Save will do lives here rather than in the components, so it can be
 * tested without rendering, and so the three things that must agree always
 * do: the plan sent, the pending-changes lines shown above the buttons, and
 * the primary button's label. Nothing reaches a vault unless that label
 * names the vault, and the lines list every vault write and every change
 * that reaches other hosts.
 *
 * No password is ever read into a draft. The Password box starts empty and
 * says what is stored; a password typed into it goes out once, inside a
 * `SecretChange`, and the shell never sends one back.
 */
import { t, tn } from "../i18n";
import { joinDomainUser } from "./credentials";
import { vncSlot } from "./hostDraft";
import { parseRdpSettings, type RdpSettings } from "./rdp";
import {
  addressFromTarget,
  hostRank,
  normalizeAddress,
  parseVaultTarget,
  schemeFits,
  targetUri,
  type ProviderInfo,
  type VaultItem,
  type VaultRef,
  type VaultTarget,
} from "./secretProviders";
import { credentialFits, loginUserName, type SavedCredential } from "./savedCredentials";
import { sshSettingsFor } from "./ssh";
import type { SavedUserNames } from "./tauri";
import {
  hostProtocol,
  type Choice,
  type CredentialEdit,
  type Destination,
  type Destinations,
  type HostProfile,
  type ItemDescription,
  type LoginInput,
  type NeedsChoice,
  type ProtocolKind,
  type SecretChange,
  type SignInError,
  type SignInPlan,
  type VaultUpdateInput,
} from "./types";

// ---------------------------------------------------------------------------
// The draft
// ---------------------------------------------------------------------------

/** Where the login is kept: DeskVNC's own store, or a Bitwarden item. */
export type KeptIn = "deskvnc" | "bitwarden";

/**
 * Which DeskVNC login: the host's own, a new shared one, or a shared one by
 * id. `kind` is the shared login's kind when known, so a protocol switch can
 * drop a login that no longer fits without the list of logins at hand.
 */
export type LoginChoice = "host" | "new-shared" | { credentialId: string; kind?: string };

/**
 * A Bitwarden item the section points at. From a search (`fresh`), or the
 * host's existing link read from its display cache, which may be out of
 * date and is shown "(as last seen)".
 */
export interface VaultItemPick {
  provider: string;
  itemId: string;
  itemName: string | null;
  username: string | null;
  targets: VaultTarget[];
  fresh: boolean;
}

/** The move panel ("Change storage..."). */
export interface MoveDraft {
  /** "host": this host's own login, into a new item only (1.4). */
  scope: "shared" | "host";
  /** A new item (named in `creating`), or one already there. */
  target: "create" | { itemId: string; itemName: string | null };
  passwordChoice: Choice | null;
  userNameChoice: Choice | null;
  /** Set from a `needsChoice` answer: the move found a difference and wrote nothing. */
  needsChoice: NeedsChoice | null;
}

export interface SignInDraft {
  keptIn: KeptIn;
  login: LoginChoice;
  item: VaultItemPick | null;
  creating: null | { itemName: string; destination: Destination };
  userName: string;
  userNameTouched: boolean;
  /** A legacy RDP own login (user and domain kept apart): Save always sends the joined name (1.1). */
  needsFold: boolean;
  /** Never prefilled. Empty means keep what is stored. */
  password: string;
  passwordTouched: boolean;
  keyPath: string;
  passphrase: string;
  passphraseTouched: boolean;
  /** The name of a new shared login, or of this host's login when shared. */
  sharedName: string;
  /** "Share this login with other hosts...": the new shared login is this host's own, moved in Rust. */
  shareOwn: boolean;
  /** [Add addr to the item]: Rust adds the host's own address, built from the host row. */
  addUri: boolean;
  /** The address and port `addUri` was for. An Address or Port edit clears both. */
  addUriFor: { address: string; port: number } | null;
  /** Clear the host's own login on Save. Defaults to true on a switch away from it (1.6). */
  deleteOwnLogin: boolean;
  /** The host has its own saved password or user name. */
  hadOwnLogin: boolean;
  /** The host's own user name for its protocol, for [Use it] and [Keep in DeskVNC instead]. */
  ownUserName: string;
  /** The keychain's user names, kept so a protocol switch can show the right one. */
  ownNames: SavedUserNames | null;
  /** What the host signed in with when the editor opened. */
  initial: { credentialId: string | null; vault: VaultRef | null };
  move: MoveDraft | null;
  /** After a failed create: sent back so Rust finds the item made before instead of making another. */
  pendingCreate: null | { marker: string; itemName: string; createdItemId: string | null };
}

/** The pick a search result becomes. */
export function pickFromItem(provider: string, item: VaultItem): VaultItemPick {
  return {
    provider,
    itemId: item.id,
    itemName: item.name || null,
    username: item.username,
    targets: item.targets,
    fresh: true,
  };
}

/** The pick a host's existing link becomes, from its display cache. */
export function pickFromRef(ref: VaultRef): VaultItemPick {
  return {
    provider: ref.provider,
    itemId: ref.itemId,
    itemName: ref.itemName,
    username: ref.username ?? null,
    targets: (ref.uris ?? []).map(parseVaultTarget).filter((x): x is VaultTarget => x !== null),
    fresh: false,
  };
}

/** The domain an imported .rdp file set, which the logon prefers to a stored one. */
function rdpFileDomain(host: HostProfile | null): string | null {
  return parseRdpSettings(host?.rdpSettings)?.domain?.trim() || null;
}

/**
 * The host's own user name as the one User name box shows it. A legacy RDP
 * login opens joined (`CORP\alice`), unless a .rdp domain is set: that one
 * wins at connect anyway, so the box shows the bare name and the .rdp line.
 */
function ownUserNameFor(protocol: ProtocolKind, own: SavedUserNames | null, fileDomain: string | null): string {
  switch (protocol) {
    case "rdp": {
      const user = own?.rdpUser ?? "";
      return fileDomain ? user : joinDomainUser(own?.rdpDomain ?? null, user);
    }
    case "ssh":
      return own?.sshUser ?? "";
    case "vnc":
      return own?.vncUser ?? "";
    default:
      return "";
  }
}

function blankDraft(): SignInDraft {
  return {
    keptIn: "deskvnc",
    login: "host",
    item: null,
    creating: null,
    userName: "",
    userNameTouched: false,
    needsFold: false,
    password: "",
    passwordTouched: false,
    keyPath: "",
    passphrase: "",
    passphraseTouched: false,
    sharedName: "",
    shareOwn: false,
    addUri: false,
    addUriFor: null,
    deleteOwnLogin: false,
    hadOwnLogin: false,
    ownUserName: "",
    ownNames: null,
    initial: { credentialId: null, vault: null },
    move: null,
    pendingCreate: null,
  };
}

/**
 * The draft a host opens with: its Bitwarden item, its shared login, or its
 * own login. `own` is `saved_user_names`; it may arrive after the editor
 * opened, and calling this again with it is how it is applied.
 */
export function signInDraftFor(
  host: HostProfile | null,
  creds: SavedCredential[],
  own: SavedUserNames | null,
): SignInDraft {
  const protocol: ProtocolKind = host ? hostProtocol(host) : "vnc";
  const linked = host?.credentialId ? (creds.find((c) => c.id === host.credentialId) ?? null) : null;
  const ownUserName = ownUserNameFor(protocol, own, protocol === "rdp" ? rdpFileDomain(host) : null);
  const d: SignInDraft = {
    ...blankDraft(),
    ownUserName,
    ownNames: own,
    hadOwnLogin: Boolean(host?.hasPassword) || ownUserName !== "",
    initial: { credentialId: linked?.id ?? null, vault: linked?.vault ?? null },
  };
  if (linked?.vault) {
    return { ...d, keptIn: "bitwarden", item: pickFromRef(linked.vault), userName: linked.vault.username ?? "" };
  }
  if (linked) {
    return {
      ...d,
      login: { credentialId: linked.id, kind: linked.kind },
      userName: loginUserName(linked) ?? "",
      keyPath: linked.keyPath ?? "",
    };
  }
  return { ...d, userName: ownUserName, needsFold: protocol === "rdp" && Boolean(own?.rdpDomain?.trim()) };
}

/** Whether the draft signs in with the host's own login. */
export function usesOwnLogin(d: SignInDraft): boolean {
  return d.keptIn === "deskvnc" && d.login === "host" && d.move === null;
}

/** Whether the host signed in with its own login when the editor opened. */
function startedOwn(d: SignInDraft): boolean {
  return d.initial.credentialId === null;
}

/**
 * The draft after the protocol changes. A shared login that does not fit
 * the new protocol is dropped back to the host's own (a key login on an RDP
 * host would never be used), Boundary keeps its password in DeskVNC only,
 * and an address queued for the item is dropped since its URI names the
 * old protocol.
 */
export function signInDraftForProtocol(d: SignInDraft, protocol: ProtocolKind): SignInDraft {
  const ownUserName = ownUserNameFor(protocol, d.ownNames, null);
  let next: SignInDraft = { ...d, ownUserName, addUri: false, addUriFor: null };
  const misfit =
    typeof d.login === "object" && d.login.kind !== undefined && !credentialFits({ kind: d.login.kind }, protocol);
  if (protocol === "boundary") {
    next = { ...next, keptIn: "deskvnc", login: "host", item: null, creating: null, move: null };
  } else if (misfit) {
    next = { ...next, login: "host", move: null };
  }
  const own = usesOwnLogin(next);
  if (own && (misfit || protocol === "boundary" || !next.userNameTouched)) {
    next = { ...next, userName: ownUserName, userNameTouched: false };
  }
  next.needsFold = own && protocol === "rdp" && Boolean(d.ownNames?.rdpDomain?.trim());
  if (own && startedOwn(next)) next.deleteOwnLogin = false;
  return next;
}

/** On a switch away from the host's own login, its own copy is queued for deletion, with [Undo]. */
function withOwnLoginRule(prev: SignInDraft, next: SignInDraft): SignInDraft {
  if (usesOwnLogin(next)) return { ...next, deleteOwnLogin: startedOwn(next) ? false : next.deleteOwnLogin };
  if (usesOwnLogin(prev) && startedOwn(prev) && prev.hadOwnLogin) return { ...next, deleteOwnLogin: true };
  return next;
}

/** Switch "Keep login in". Switching to Bitwarden on a shared login changes only this host. */
export function withKeptIn(d: SignInDraft, keptIn: KeptIn): SignInDraft {
  if (keptIn === d.keptIn) return d;
  const next: SignInDraft = { ...d, keptIn, move: null, addUri: false, addUriFor: null };
  if (keptIn === "deskvnc") {
    next.creating = null;
    if (d.login === "host") next.userName = d.userNameTouched ? d.userName : d.ownUserName;
  } else if (d.item) {
    next.userName = d.userNameTouched ? d.userName : (d.item.username ?? "");
  }
  return withOwnLoginRule(d, next);
}

/** Pick a DeskVNC login in the Login select. */
export function withLogin(d: SignInDraft, login: LoginChoice, creds: SavedCredential[]): SignInDraft {
  const next: SignInDraft = {
    ...d,
    keptIn: "deskvnc",
    login,
    creating: null,
    move: null,
    shareOwn: false,
    password: "",
    passwordTouched: false,
    passphrase: "",
    passphraseTouched: false,
    userNameTouched: false,
  };
  if (login === "host") {
    next.userName = d.ownUserName;
    next.keyPath = "";
  } else if (login === "new-shared") {
    next.userName = "";
    next.keyPath = "";
  } else {
    const c = creds.find((x) => x.id === login.credentialId);
    next.login = { credentialId: login.credentialId, kind: login.kind ?? c?.kind };
    next.userName = c ? (loginUserName(c) ?? "") : "";
    next.keyPath = c?.keyPath ?? "";
  }
  // Only RDP keeps a separate domain, so a stored one means an RDP host.
  next.needsFold = login === "host" && Boolean(d.ownNames?.rdpDomain?.trim());
  return withOwnLoginRule(d, next);
}

/**
 * "Share this login with other hosts...": the host's own login becomes a
 * new shared one on Save. Rust moves the user name and password itself and
 * clears the host's own copy, so there is nothing left to delete.
 */
export function withShareOwn(d: SignInDraft, name: string): SignInDraft {
  return { ...d, keptIn: "deskvnc", login: "new-shared", shareOwn: true, sharedName: name, deleteOwnLogin: false };
}

/** Pick a Bitwarden item: an existing one from the picker. */
export function withItem(d: SignInDraft, pick: VaultItemPick): SignInDraft {
  const next: SignInDraft = {
    ...d,
    keptIn: "bitwarden",
    item: pick,
    creating: null,
    move: null,
    addUri: false,
    addUriFor: null,
    userName: pick.username ?? "",
    userNameTouched: false,
    password: "",
    passwordTouched: false,
    needsFold: false,
  };
  return withOwnLoginRule(d, next);
}

/** "+ Create a new item in Bitwarden": the create rows. */
export function withCreating(d: SignInDraft, itemName: string, destination: Destination = myVault()): SignInDraft {
  const next: SignInDraft = {
    ...d,
    keptIn: "bitwarden",
    item: null,
    creating: { itemName, destination },
    move: null,
    addUri: false,
    addUriFor: null,
    needsFold: false,
  };
  return withOwnLoginRule(d, next);
}

/** A destination in the user's own vault, with no folder. */
export function myVault(): Destination {
  return { organizationId: null, collectionIds: [], folderId: null };
}

/**
 * [Keep in DeskVNC instead] on a missing or trashed item: this host's own
 * login, with the item's user name as last seen. The password must be typed.
 */
export function withKeepInDeskvnc(d: SignInDraft): SignInDraft {
  const user = d.item?.username ?? d.initial.vault?.username ?? "";
  return {
    ...d,
    keptIn: "deskvnc",
    login: "host",
    item: null,
    creating: null,
    move: null,
    addUri: false,
    addUriFor: null,
    userName: user,
    userNameTouched: user !== "",
    deleteOwnLogin: false,
  };
}

/** [Use it] on the older login line: back to this host's own login, password kept. */
export function withOlderLogin(d: SignInDraft): SignInDraft {
  return {
    ...d,
    keptIn: "deskvnc",
    login: "host",
    item: null,
    creating: null,
    move: null,
    addUri: false,
    addUriFor: null,
    userName: d.ownUserName,
    userNameTouched: false,
    deleteOwnLogin: false,
    needsFold: Boolean(d.ownNames?.rdpDomain?.trim()),
  };
}

/** [Delete it] on the older login line. */
export function withDeleteOlderLogin(d: SignInDraft): SignInDraft {
  return { ...d, deleteOwnLogin: true };
}

/**
 * Address or Port changed. An address queued for the item was for the old
 * value, so it is dropped and the line goes back to the mismatch line: a
 * stale address is never written to the item.
 */
export function withHostAddress(d: SignInDraft, address: string, port: number): SignInDraft {
  if (!d.addUriFor) return d;
  if (sameAddress(d.addUriFor, { address, port })) return d;
  return { ...d, addUri: false, addUriFor: null };
}

/** [Add addr to the item]: Rust adds the host's own address on Save. */
export function withAddUri(d: SignInDraft, address: string, port: number): SignInDraft {
  return { ...d, addUri: true, addUriFor: { address, port } };
}

/**
 * Open the move panel, or change its target. A new item's name and
 * destination are kept in `creating`, the same rows a create uses.
 */
export function withMove(
  d: SignInDraft,
  scope: MoveDraft["scope"],
  target: MoveDraft["target"] = "create",
  itemName = "",
  destination: Destination = myVault(),
): SignInDraft {
  const to = scope === "host" ? "create" : target;
  return {
    ...d,
    move: { scope, target: to, passwordChoice: null, userNameChoice: null, needsChoice: null },
    creating: to === "create" ? { itemName, destination } : null,
  };
}

/** The user's answer to one of the move's choices. */
export function withMoveChoice(d: SignInDraft, field: "password" | "userName", choice: Choice): SignInDraft {
  if (!d.move) return d;
  return {
    ...d,
    move: field === "password" ? { ...d.move, passwordChoice: choice } : { ...d.move, userNameChoice: choice },
  };
}

/** A `needsChoice` answer: the move panel shows the choices and the same button saves again. */
export function withNeedsChoice(d: SignInDraft, needsChoice: NeedsChoice): SignInDraft {
  if (!d.move) return d;
  return { ...d, move: { ...d.move, needsChoice } };
}

/**
 * A failed Save of a plan that creates. The marker (and the item id, when
 * the create got that far) go back with the next Save, so Rust links the
 * item it made before instead of making a second.
 */
export function withSignInError(d: SignInDraft, e: SignInError): SignInDraft {
  if (!e.marker) return d;
  const itemName = d.creating?.itemName ?? d.pendingCreate?.itemName ?? "";
  return { ...d, pendingCreate: { marker: e.marker, itemName, createdItemId: e.createdItemId ?? null } };
}

/** "Remove" on a pending create: the next Save starts a new one. */
export function withoutPendingCreate(d: SignInDraft): SignInDraft {
  return { ...d, pendingCreate: null };
}

// ---------------------------------------------------------------------------
// The plan
// ---------------------------------------------------------------------------

/** What the plan, the pending lines and the button label are worked out from. */
export interface PlanContext {
  protocol: ProtocolKind;
  /** The host being edited, null for a new one. */
  hostId: string | null;
  /** The library, to count which other hosts a change reaches. */
  hosts: HostProfile[];
  credentials: SavedCredential[];
  /** The Bitwarden provider as `secret_providers` last said. */
  provider: ProviderInfo | null;
  /** `describe_vault_item` for the picked item, when it could be read. */
  description: ItemDescription | null;
  /** `vault_destinations`, for the name of where a new item goes. */
  destinations?: Destinations | null;
  /** The draft's Address and Port, for the move's address count. */
  address?: string;
  port?: number;
  /** A Save with a vault stage is running. */
  running?: boolean;
}

function secretChange(value: string, touched: boolean): SecretChange {
  // The box is never prefilled, so an empty box after typing means "never
  // mind", not "remove the password".
  return touched && value !== "" ? { action: "set", value } : { action: "keep" };
}

type SshAuth = "agent" | "password" | "key-file";

function sshAuthOf(host: HostProfile): SshAuth {
  // A NULL column reads as Rust's defaults, which sign in with the agent.
  return sshSettingsFor("ssh", host.sshSettings)?.auth ?? "agent";
}

/** The login as typed, for the host's own login or a shared one. */
function loginInput(d: SignInDraft, host: HostProfile, protocol: ProtocolKind, shared: boolean): LoginInput {
  const login: LoginInput = {};
  if (protocol === "boundary") {
    login.password = secretChange(d.password, d.passwordTouched);
    return login;
  }
  // The name goes whole, `CORP\alice` included; Rust splits it at connect.
  // A legacy RDP login always sends it, so the stored domain is folded in
  // the same write that clears it.
  if (d.userNameTouched || d.needsFold) login.userName = d.userName;
  const auth = protocol === "ssh" ? sshAuthOf(host) : "password";
  if (auth === "key-file") {
    login.passphrase = secretChange(d.passphrase, d.passphraseTouched);
    if (shared) login.keyPath = d.keyPath || null;
  } else if (auth === "password") {
    login.password = secretChange(d.password, d.passwordTouched);
  }
  if (protocol === "vnc") login.vncSlot = vncSlot(host.securityPref, host.osHint ?? "unknown");
  return login;
}

function sameAddress(a: { address: string; port: number }, b: { address: string; port: number }): boolean {
  return normalizeAddress(a.address) === normalizeAddress(b.address) && a.port === b.port;
}

/** Whether an item may be written: not read only, archived, gone or not a login. */
function itemWritable(desc: ItemDescription | null): boolean {
  if (!desc) return true;
  return !desc.readOnly && (desc.state === "usable" || desc.state === "password-hidden");
}

/** The changes to write to the picked item, or null when there are none. */
function itemUpdate(d: SignInDraft, ctx: PlanContext, host: HostProfile | null): VaultUpdateInput | null {
  if (!d.item) return null;
  const desc = ctx.description;
  if (!itemWritable(desc)) return null;
  const userName = d.userNameTouched && d.userName !== (d.item.username ?? "") ? d.userName : null;
  // A password Bitwarden hides from the user is never changed by DeskVNC:
  // that would overwrite a password the organization chose not to show.
  const password: SecretChange = desc?.hidePasswords ? { action: "keep" } : secretChange(d.password, d.passwordTouched);
  const addHostAddress =
    d.addUri && d.addUriFor !== null && (host === null || sameAddress(d.addUriFor, { address: host.address, port: host.port }));
  if (userName === null && password.action === "keep" && !addHostAddress) return null;
  return { userName, password, addHostAddress, expectedRevision: desc?.revision ?? null };
}

/** The shared login the draft names, when it exists and fits the protocol. */
function chosenCredential(d: SignInDraft, ctx: PlanContext): SavedCredential | null {
  if (typeof d.login !== "object") return null;
  const id = d.login.credentialId;
  const c = ctx.credentials.find((x) => x.id === id) ?? null;
  return c && !c.vault && credentialFits(c, ctx.protocol) ? c : null;
}

/** The changes to a shared DeskVNC login, or null when there are none. */
function credentialEdit(d: SignInDraft, c: SavedCredential, host: HostProfile, protocol: ProtocolKind): CredentialEdit | null {
  const login = loginInput(d, host, protocol, true);
  if (login.userName !== undefined && login.userName === (loginUserName(c) ?? "")) delete login.userName;
  if (login.keyPath !== undefined && (login.keyPath ?? "") === (c.keyPath ?? "")) delete login.keyPath;
  const changed =
    login.userName !== undefined ||
    login.keyPath !== undefined ||
    login.password?.action === "set" ||
    login.passphrase?.action === "set";
  return changed ? { name: null, login } : null;
}

function providerId(d: SignInDraft, ctx: PlanContext): string {
  return d.item?.provider ?? ctx.provider?.id ?? d.initial.vault?.provider ?? "bitwarden";
}

/** The picked item is the host's existing link. */
function isInitialItem(d: SignInDraft): boolean {
  const v = d.initial.vault;
  return Boolean(d.item && v && v.provider === d.item.provider && v.itemId === d.item.itemId);
}

/**
 * The one plan a Save sends. Pure: everything it reads is in the draft, the
 * host row about to be saved and the context.
 */
export function signInPlan(d: SignInDraft, host: HostProfile, ctx: PlanContext): SignInPlan {
  const protocol = ctx.protocol;
  const auth = protocol === "ssh" ? sshAuthOf(host) : "password";
  if (protocol === "boundary") return { source: "host", login: loginInput(d, host, protocol, false) };
  // An SSH agent signs in with the host's own user name only (a shared user
  // for agent sign in is not offered).
  if (auth === "agent") return { source: "host", login: loginInput(d, host, protocol, false) };

  const marker = d.pendingCreate?.marker ?? null;
  const createdItemId = d.pendingCreate?.createdItemId ?? null;

  if (d.move && auth === "password") {
    const c = chosenCredential(d, ctx);
    if (d.move.scope === "shared" && c) {
      return {
        source: "moveCredential",
        credentialId: c.id,
        provider: providerId(d, ctx),
        target:
          d.move.target === "create"
            ? { create: { itemName: d.creating?.itemName ?? c.name, destination: d.creating?.destination ?? myVault() } }
            : { itemId: d.move.target.itemId },
        passwordChoice: d.move.passwordChoice,
        userNameChoice: d.move.userNameChoice,
        marker,
      };
    }
    if (d.move.scope === "host" && d.creating) {
      // Rust reads this host's own user name and password itself, so the
      // login sent is all Keep, and clears the host's own copy last.
      return {
        source: "newVaultItem",
        provider: providerId(d, ctx),
        itemName: d.creating.itemName,
        destination: d.creating.destination,
        login: { password: { action: "keep" } },
        addHostAddress: true,
        copyFromHost: true,
        marker,
        createdItemId,
      };
    }
  }

  if (d.keptIn === "bitwarden" && auth === "password") {
    if (d.creating) {
      const login = loginInput(d, host, protocol, false);
      login.userName = d.userName;
      return {
        source: "newVaultItem",
        provider: providerId(d, ctx),
        itemName: d.creating.itemName,
        destination: d.creating.destination,
        login,
        addHostAddress: true,
        copyFromHost: false,
        marker,
        createdItemId,
      };
    }
    if (d.item) {
      const update = itemUpdate(d, ctx, host);
      // Left alone, an existing link saves as it is, locked or not.
      if (update === null && isInitialItem(d) && !d.deleteOwnLogin) return { source: "keep" };
      return {
        source: "vaultItem",
        provider: d.item.provider,
        itemId: d.item.itemId,
        itemName: d.item.itemName,
        username: d.item.username,
        targets: d.item.targets,
        update,
      };
    }
    // Nothing picked yet; `signInProblem` keeps Save from getting here.
    return { source: "keep" };
  }

  const c = chosenCredential(d, ctx);
  if (c) return { source: "credential", credentialId: c.id, edit: credentialEdit(d, c, host, protocol) };
  if (d.login === "new-shared") {
    const login = loginInput(d, host, protocol, true);
    if (!d.shareOwn) login.userName = d.userName;
    return {
      source: "newCredential",
      name: d.sharedName.trim(),
      kind: auth === "key-file" ? "ssh-key" : "password",
      login,
      copyFromHost: d.shareOwn,
    };
  }
  // The host's own login, also when a shared login it named no longer fits
  // its protocol or is gone.
  return { source: "host", login: loginInput(d, host, protocol, false) };
}

/**
 * The `deleteOwnLogin` argument of the Save. Only with a plan that signs in
 * with something other than the host's own login; a plan that copies the
 * host's own login clears it in Rust already.
 */
export function deleteOwnLoginFor(d: SignInDraft, plan: SignInPlan): boolean {
  if (!d.deleteOwnLogin) return false;
  switch (plan.source) {
    case "credential":
    case "vaultItem":
    case "moveCredential":
      return true;
    case "newCredential":
    case "newVaultItem":
      return !plan.copyFromHost;
    case "keep":
      return d.initial.credentialId !== null;
    default:
      return false;
  }
}

/** Why Save cannot run yet, or null. */
export function signInProblem(d: SignInDraft, ctx: PlanContext): string | null {
  if (d.move?.scope === "host" || d.creating) {
    const name = d.creating?.itemName.trim() ?? "";
    if (name === "") return t("Type a name for the new item.");
    const dest = d.creating?.destination;
    if (dest?.organizationId && dest.collectionIds.length === 0) {
      return t("Choose a collection. Bitwarden needs one for an item in an organization.");
    }
  }
  // "Use an item already there" starts with no item; a move into "" would
  // fail in Rust and its pending line would name a blank item.
  if (d.move?.scope === "shared" && d.move.target !== "create" && d.move.target.itemId === "") {
    return t("Pick the Bitwarden item to move it into.");
  }
  if (d.keptIn === "bitwarden" && !d.item && !d.creating && ctx.protocol !== "boundary") {
    return t("Pick a Bitwarden item, or create one.");
  }
  if (d.login === "new-shared" && d.keptIn === "deskvnc" && !d.move && d.sharedName.trim() === "") {
    return t("Type a name for the shared login.");
  }
  return null;
}

// ---------------------------------------------------------------------------
// What a Save will do, in words
// ---------------------------------------------------------------------------

/** The vault write a Save makes, if any. Decides the primary button's label. */
export type VaultWrite = "create" | "update" | "move" | null;

export function vaultWrite(d: SignInDraft, ctx: PlanContext): VaultWrite {
  if (ctx.protocol === "boundary") return null;
  if (d.move && (d.move.scope === "host" ? d.creating !== null : chosenCredential(d, ctx) !== null)) return "move";
  if (d.keptIn !== "bitwarden") return null;
  if (d.creating) return "create";
  return itemUpdate(d, ctx, null) !== null ? "update" : null;
}

/** An [Undo] a pending line offers. */
export type PendingUndo = "delete-own-login" | "add-uri";

export interface PendingChange {
  text: string;
  undo: PendingUndo | null;
}

/** The heading over the pending lines. */
export function pendingChangesTitle(): string {
  return t("When you save:");
}

/** How many hosts use a shared login once this Save is done, this host included. */
function hostsAfter(ctx: PlanContext, credentialIds: string[]): number {
  return ctx.hosts.filter((h) => h.credentialId && credentialIds.includes(h.credentialId) && h.id !== ctx.hostId).length + 1;
}

/** The hosts other than this one that use a shared login. */
function otherHosts(ctx: PlanContext, credentialId: string): number {
  return ctx.hosts.filter((h) => h.credentialId === credentialId && h.id !== ctx.hostId).length;
}

/** The logins that point at one item, so a change to the item counts all their hosts. */
function credentialsOnItem(ctx: PlanContext, provider: string, itemId: string): string[] {
  return ctx.credentials.filter((c) => c.vault?.provider === provider && c.vault.itemId === itemId).map((c) => c.id);
}

/** Where a new item goes, in words: "My vault", or the organization. */
export function destinationLabel(dest: Destination, destinations: Destinations | null | undefined): string {
  if (!dest.organizationId) return t("My vault");
  const org = destinations?.organizations.find((o) => o.id === dest.organizationId);
  return org?.name ?? dest.organizationId;
}

/** The distinct addresses a move adds to the item: one per host using the login. */
function moveAddressCount(ctx: PlanContext, credentialId: string): number {
  const seen = new Set<string>();
  for (const h of ctx.hosts) {
    if (h.credentialId !== credentialId || h.id === ctx.hostId) continue;
    const p = hostProtocol(h);
    if (p === "boundary") continue;
    seen.add(`${p} ${normalizeAddress(h.address)} ${h.port}`);
  }
  if (ctx.address && ctx.protocol !== "boundary") {
    seen.add(`${ctx.protocol} ${normalizeAddress(ctx.address)} ${ctx.port ?? 0}`);
  }
  return seen.size;
}

/** Rust adds at most this many host addresses to an item in one move. */
const MOVE_ADDRESS_CAP = 10;

/** The lines of a shared login's move (5.5), for the editor and the Logins screen. */
export function moveLines(
  name: string,
  hostCount: number,
  itemName: string,
  addressCount: number,
  keptItemUser: string | null,
): string[] {
  const lines = [
    tn(
      hostCount,
      'move "{name}" (1 host) to Bitwarden item "{item}" and remove the password DeskVNC keeps. This host then needs Bitwarden unlocked to connect.',
      'move "{name}" ({count} hosts) to Bitwarden item "{item}" and remove the password DeskVNC keeps. These hosts then need Bitwarden unlocked to connect.',
      { name, item: itemName },
    ),
  ];
  if (addressCount > 0) {
    lines.push(
      tn(
        Math.min(addressCount, MOVE_ADDRESS_CAP),
        "add 1 host address to the item.",
        "add {count} host addresses to the item.",
      ),
    );
  }
  if (addressCount > MOVE_ADDRESS_CAP) lines.push(t("only the first 10 addresses are added."));
  if (keptItemUser !== null) {
    lines.push(
      tn(hostCount, "the 1 host will sign in as {itemUser}.", "the {count} hosts will sign in as {itemUser}.", {
        itemUser: keptItemUser,
      }),
    );
  }
  return lines;
}

/** The item user name every host of a move signs in as, when the item's is kept and differs. */
function keptItemUser(move: Pick<MoveDraft, "userNameChoice" | "needsChoice">): string | null {
  if (move.userNameChoice !== "keepItem" || !move.needsChoice?.userNameDiffers) return null;
  return move.needsChoice.itemUserName ?? "";
}

/** The lines of a change to an item's password, user name and addresses. */
function itemUpdateLines(itemName: string, hostCount: number, update: VaultUpdateInput, addr: string | null): string[] {
  const lines: string[] = [];
  if (update.password?.action === "set") {
    lines.push(
      tn(
        hostCount,
        'change the password in Bitwarden item "{name}" (1 host).',
        'change the password in Bitwarden item "{name}" ({count} hosts).',
        { name: itemName },
      ),
    );
  }
  if (update.userName !== null && update.userName !== undefined) {
    lines.push(
      tn(
        hostCount,
        'change the user name in Bitwarden item "{name}" (1 host).',
        'change the user name in Bitwarden item "{name}" ({count} hosts).',
        { name: itemName },
      ),
    );
  }
  if (update.addHostAddress && addr) lines.push(t('add {addr} to Bitwarden item "{name}".', { addr, name: itemName }));
  return lines;
}

/** Every line, with the [Undo] it offers. */
export function pendingChangeItems(d: SignInDraft, ctx: PlanContext): PendingChange[] {
  const out: PendingChange[] = [];
  const line = (text: string, undo: PendingUndo | null = null): void => {
    out.push({ text, undo });
  };
  if (ctx.protocol === "boundary") return out;
  const write = vaultWrite(d, ctx);

  if (write === "move" && d.move) {
    if (d.move.scope === "host") {
      line(
        t(
          'move this host\'s login to new Bitwarden item "{item}" and remove the password DeskVNC keeps. This host then needs Bitwarden unlocked to connect.',
          { item: d.creating?.itemName ?? "" },
        ),
      );
    } else {
      const c = chosenCredential(d, ctx)!;
      const itemName =
        d.move.target === "create" ? (d.creating?.itemName ?? c.name) : (d.move.target.itemName ?? d.move.target.itemId);
      for (const text of moveLines(c.name, hostsAfter(ctx, [c.id]), itemName, moveAddressCount(ctx, c.id), keptItemUser(d.move))) {
        line(text);
      }
    }
  } else if (write === "create" && d.creating) {
    line(
      t('create Bitwarden item "{name}" in {destination}.', {
        name: d.creating.itemName,
        destination: destinationLabel(d.creating.destination, ctx.destinations),
      }),
    );
  } else if (write === "update" && d.item) {
    const update = itemUpdate(d, ctx, null)!;
    const name = d.item.itemName ?? ctx.description?.name ?? d.item.itemId;
    const count = hostsAfter(ctx, credentialsOnItem(ctx, d.item.provider, d.item.itemId));
    const lines = itemUpdateLines(name, count, { ...update, addHostAddress: false }, null);
    for (const text of lines) line(text);
    if (update.addHostAddress && d.addUriFor) {
      line(t('add {addr} to Bitwarden item "{name}".', { addr: d.addUriFor.address, name }), "add-uri");
    }
  }

  if (d.keptIn === "deskvnc" && !d.move) {
    const c = chosenCredential(d, ctx);
    if (c) {
      const others = otherHosts(ctx, c.id);
      if (others > 0 && hasLoginChange(d, c)) {
        line(
          tn(others, 'change the shared login "{name}" (1 other host).', 'change the shared login "{name}" ({count} other hosts).', {
            name: c.name,
          }),
        );
      }
    } else if (d.login === "new-shared" && d.shareOwn) {
      line(t('share this host\'s login as "{name}".', { name: d.sharedName.trim() }));
    }
  }

  if (d.deleteOwnLogin && d.hadOwnLogin && !usesOwnLogin(d) && !d.shareOwn && d.move?.scope !== "host") {
    line(startedOwn(d) ? t("delete this host's own login.") : t("delete this host's older login."), "delete-own-login");
  }
  return out;
}

/** Whether the typed boxes change a shared login. */
function hasLoginChange(d: SignInDraft, c: SavedCredential): boolean {
  return (
    (d.userNameTouched && d.userName !== (loginUserName(c) ?? "")) ||
    (d.passwordTouched && d.password !== "") ||
    (d.passphraseTouched && d.passphrase !== "") ||
    d.keyPath !== (c.keyPath ?? "")
  );
}

/** The pending lines, as the `PendingChanges` component lists them. */
export function pendingChanges(d: SignInDraft, ctx: PlanContext): string[] {
  return pendingChangeItems(d, ctx).map((c) => c.text);
}

/** What an [Undo] beside a pending line does. */
export function undoPendingChange(d: SignInDraft, undo: PendingUndo): SignInDraft {
  return undo === "delete-own-login" ? { ...d, deleteOwnLogin: false } : { ...d, addUri: false, addUriFor: null };
}

/** The editor's primary button (6.3). */
export function signInButtonLabel(d: SignInDraft, isNew: boolean, ctx: PlanContext): string {
  const write = vaultWrite(d, ctx);
  if (ctx.running && write !== null) return t("Saving to Bitwarden...");
  switch (write) {
    case "create":
      return isNew ? t("Add Host and Create Bitwarden Item") : t("Save and Create Bitwarden Item");
    case "update":
      return isNew ? t("Add Host and Update Bitwarden") : t("Save and Update Bitwarden");
    case "move":
      return t("Save and Move to Bitwarden");
    default:
      return isNew ? t("Add Host") : t("Save");
  }
}

// ---------------------------------------------------------------------------
// The Logins screen's inline editor (6.7)
// ---------------------------------------------------------------------------

export interface LoginsEdit {
  /** The row as stored. */
  credential: SavedCredential;
  /** The hosts that use it. */
  hostCount: number;
  userName: string;
  userNameTouched: boolean;
  password: string;
  passwordTouched: boolean;
  /** A vault row: the item it will point at. Another item than the row's is a re-point. */
  item: VaultItemPick | null;
  /** The move panel ([Move to Bitwarden...]). */
  move: null | {
    target: "create" | { itemId: string };
    itemName: string;
    userNameChoice: Choice | null;
    needsChoice: NeedsChoice | null;
    /** Distinct host addresses the move adds. */
    addressCount: number;
  };
  /** [Copy into DeskVNC]. */
  copy: boolean;
}

export function loginsEditFor(credential: SavedCredential, hostCount: number): LoginsEdit {
  return {
    credential,
    hostCount,
    userName: loginUserName(credential) ?? "",
    userNameTouched: false,
    password: "",
    passwordTouched: false,
    item: credential.vault ? pickFromRef(credential.vault) : null,
    move: null,
    copy: false,
  };
}

function loginsUserChanged(e: LoginsEdit): boolean {
  return e.userNameTouched && e.userName !== (loginUserName(e.credential) ?? "");
}

function loginsPasswordChanged(e: LoginsEdit): boolean {
  return e.passwordTouched && e.password !== "";
}

function loginsRepoints(e: LoginsEdit): boolean {
  const v = e.credential.vault;
  return Boolean(v && e.item && (e.item.provider !== v.provider || e.item.itemId !== v.itemId));
}

/** The Logins editor's primary button: "Save", "Save and Update Bitwarden", "Move to Bitwarden" or "Copy into DeskVNC". */
export function loginsButtonLabel(e: LoginsEdit): string {
  if (e.move) return t("Move to Bitwarden");
  if (e.copy) return t("Copy into DeskVNC");
  if (e.credential.vault && (loginsUserChanged(e) || loginsPasswordChanged(e) || loginsRepoints(e))) {
    return t("Save and Update Bitwarden");
  }
  return t("Save");
}

/** The Logins editor's pending lines. */
export function loginsPendingChanges(e: LoginsEdit): string[] {
  const c = e.credential;
  if (e.move) {
    const keep = keptItemUser({ userNameChoice: e.move.userNameChoice, needsChoice: e.move.needsChoice });
    return moveLines(c.name, e.hostCount, e.move.itemName, e.move.addressCount, keep);
  }
  if (e.copy) {
    return [t('copy the password of "{item}" into DeskVNC. Bitwarden is not changed.', { item: c.vault?.itemName ?? c.name })];
  }
  const lines: string[] = [];
  if (c.vault) {
    if (loginsRepoints(e)) {
      lines.push(
        tn(e.hostCount, 'point "{name}" at another Bitwarden item (1 host).', 'point "{name}" at another Bitwarden item ({count} hosts).', {
          name: c.name,
        }),
      );
    }
    const itemName = e.item?.itemName ?? c.vault.itemName ?? c.name;
    lines.push(
      ...itemUpdateLines(
        itemName,
        e.hostCount,
        {
          userName: loginsUserChanged(e) ? e.userName : null,
          password: secretChange(e.password, e.passwordTouched),
          addHostAddress: false,
        },
        null,
      ),
    );
    return lines;
  }
  if (loginsUserChanged(e) || loginsPasswordChanged(e)) {
    lines.push(
      tn(e.hostCount, 'change the shared login "{name}" (1 host).', 'change the shared login "{name}" ({count} hosts).', {
        name: c.name,
      }),
    );
  }
  return lines;
}

/** The `login` the Logins editor sends with `save_saved_credential`, or undefined when unchanged. */
export function loginsLoginInput(e: LoginsEdit): LoginInput | undefined {
  if (e.credential.vault) return undefined;
  if (!loginsUserChanged(e) && !loginsPasswordChanged(e)) return undefined;
  const login: LoginInput = {};
  if (loginsUserChanged(e)) login.userName = e.userName;
  if (e.credential.kind === "ssh-key") login.passphrase = secretChange(e.password, e.passwordTouched);
  else login.password = secretChange(e.password, e.passwordTouched);
  return login;
}

/** The `vaultUpdate` the Logins editor sends for a vault row, or undefined when unchanged. */
export function loginsVaultUpdate(e: LoginsEdit): VaultUpdateInput | undefined {
  if (!e.credential.vault) return undefined;
  const userName = loginsUserChanged(e) ? e.userName : null;
  const password = secretChange(e.password, e.passwordTouched);
  if (userName === null && password.action === "keep") return undefined;
  return { userName, password, addHostAddress: false, expectedRevision: null };
}

// ---------------------------------------------------------------------------
// Address matching between the item and the host (1.4, 7)
// ---------------------------------------------------------------------------

/** One address an item offers, for the chooser and [Use {uri}]. */
export interface AddressChoice {
  target: VaultTarget;
  /** As Rust renders it. */
  uri: string;
  /** What Address and Port become; the port only from a fitting or schemeless URI. */
  fill: { address: string; port: number | null };
  /** Its scheme is the protocol's, or it has none. */
  fits: boolean;
  /** "not Remote Desktop" and the like, for a URI of another protocol. */
  note: string | null;
}

function notThisProtocol(protocol: ProtocolKind): string | null {
  switch (protocol) {
    case "rdp":
      return t("not Remote Desktop");
    case "ssh":
      return t("not SSH");
    case "vnc":
      return t("not VNC");
    default:
      return null;
  }
}

/** The item's usable addresses, those of the protocol (or with no scheme) first, each group in item order. */
export function addressChoices(item: Pick<VaultItem, "targets">, protocol: ProtocolKind): AddressChoice[] {
  const all: AddressChoice[] = [];
  for (const target of item.targets) {
    const fill = addressFromTarget(target, protocol);
    if (!fill) continue;
    const fits = target.scheme === null || schemeFits(target.scheme, protocol);
    all.push({ target, uri: targetUri(target), fill, fits, note: fits ? null : notThisProtocol(protocol) });
  }
  return [...all.filter((c) => c.fits), ...all.filter((c) => !c.fits)];
}

/** How a picked item's addresses relate to the host's Address. */
export type AddressMatch =
  /** Address is empty and the item has no usable address. */
  | { kind: "none" }
  /** Address is empty and the item has one usable address: fill it. */
  | { kind: "fill"; uri: string; fill: { address: string; port: number | null } }
  /** Address is empty and the item has several: "Use which address?". */
  | { kind: "choose"; choices: AddressChoice[] }
  /** Rank 0 or 1. */
  | { kind: "matches"; uri: string }
  /** Rank 2: the same machine on another port. */
  | { kind: "other-port"; uri: string }
  /** Rank 2: the same machine for another protocol. */
  | { kind: "other-protocol"; uri: string }
  /** Rank 3 only: never filled; [Use {uri}] is an explicit click. */
  | { kind: "similar"; uri: string; use: AddressChoice | null }
  /** None of them: [Use {uri}] and [Add {addr} to the item]. */
  | { kind: "mismatch"; address: string; choices: AddressChoice[] };

/** Where the picked item stands against the host's Address and Port (1.4). */
export function addressMatch(
  item: Pick<VaultItem, "targets"> & Partial<Pick<VaultItem, "matchRank">>,
  address: string,
  port: number,
  protocol: ProtocolKind,
): AddressMatch {
  const choices = addressChoices(item, protocol);
  if (address.trim() === "") {
    if (choices.length === 0) return { kind: "none" };
    // A similar name alone never fills Address (decision 2).
    if (choices.length === 1 && item.matchRank !== 3) {
      return { kind: "fill", uri: choices[0].uri, fill: choices[0].fill };
    }
    return { kind: "choose", choices };
  }
  const near = { address, port, scheme: protocol === "boundary" ? null : protocol };
  let best: { rank: number; target: VaultTarget } | null = null;
  for (const target of item.targets) {
    const rank = hostRank(target, near);
    if (rank !== null && (best === null || rank < best.rank)) best = { rank, target };
  }
  if (best === null) return { kind: "mismatch", address: address.trim(), choices };
  const uri = targetUri(best.target);
  if (best.rank <= 1) return { kind: "matches", uri };
  if (best.rank === 2) {
    const otherProtocol = best.target.scheme !== null && near.scheme !== null && !schemeFits(best.target.scheme, near.scheme);
    return otherProtocol ? { kind: "other-protocol", uri } : { kind: "other-port", uri };
  }
  const target = best.target;
  return { kind: "similar", uri, use: choices.find((c) => c.target === target) ?? null };
}

/** The line under the picker for an address match, or null for none. */
export function addressMatchLine(m: AddressMatch): string | null {
  switch (m.kind) {
    case "matches":
      return t("{uri} matches this host.", { uri: m.uri });
    case "other-port":
      return t("{uri} names this host on another port.", { uri: m.uri });
    case "other-protocol":
      return t("{uri} names this host for another protocol.", { uri: m.uri });
    case "similar":
      return t("{uri} has a similar name. Check that it is this host.", { uri: m.uri });
    case "mismatch":
      return t("{addr} isn't one of this item's addresses.", { addr: m.address });
    case "choose":
      return t("Use which address?");
    default:
      return null;
  }
}

/** The line once [Add {addr} to the item] is queued. */
export function addUriLine(address: string): string {
  return t("{addr} will be added to the item when you save.", { addr: address });
}

/** [Add {addr} to the item] is offered only for an item DeskVNC may change. */
export function canAddUri(desc: ItemDescription | null): boolean {
  return itemWritable(desc);
}

// ---------------------------------------------------------------------------
// Other lines of the section
// ---------------------------------------------------------------------------

/** The organization line under an item in one (6.4), or null for a personal item. */
export function organizationLine(desc: ItemDescription | null): string | null {
  if (!desc?.organization) return null;
  const organization = desc.organization.name ?? desc.organization.id;
  if (desc.collections.length === 0) return t("In {organization}: changes reach everyone using it.", { organization });
  const collections = desc.collections.map((c) => c.name ?? t("a collection you cannot see")).join(", ");
  return t("In {organization} ({collections}): changes reach everyone using it.", { organization, collections });
}

/** What [Pick another], [Create new] and the like a state line offers. */
export type ItemStateAction = "check-again" | "pick-another" | "create-new" | "keep-in-deskvnc";

/** The S9 line for the provider and the linked item (1.5), or null when all is well. */
export function itemStateLine(
  provider: ProviderInfo | null,
  desc: ItemDescription | null,
): { text: string; actions: ItemStateAction[] } | null {
  if (provider) {
    switch (provider.state) {
      case "not-installed":
        return {
          text: t("DeskVNC uses Bitwarden's command line tool, bw, which is not installed."),
          actions: ["check-again"],
        };
      case "signed-out":
        return { text: t("Sign in to Bitwarden once with bw login, then check again."), actions: ["check-again"] };
      case "error":
        return {
          text: t("Bitwarden did not answer: {detail}", { detail: provider.detail ?? "" }),
          actions: ["check-again"],
        };
      case "locked":
        // The inline unlock row stands in for a line.
        return null;
      default:
        break;
    }
  }
  if (!desc) return null;
  switch (desc.state) {
    case "missing":
      return {
        text: t("The Bitwarden item this host used is no longer in your vault."),
        actions: ["pick-another", "create-new", "keep-in-deskvnc"],
      };
    case "in-trash":
      return {
        text: t("The Bitwarden item this host used is in Bitwarden's trash."),
        actions: ["pick-another", "create-new", "keep-in-deskvnc"],
      };
    case "not-a-login":
      return { text: t("This Bitwarden item is not a login."), actions: ["pick-another"] };
    case "archived":
      return { text: t("This item is archived in Bitwarden. You can use it but not change it."), actions: [] };
    default:
      break;
  }
  // Read only and hidden can both hold; read only says more.
  if (desc.readOnly) return { text: t("You can use this item but not change it."), actions: [] };
  if (desc.hidePasswords) {
    return {
      text: t("Bitwarden hides this password from you. DeskVNC can sign in with it but cannot show or change it."),
      actions: [],
    };
  }
  return null;
}

/** Whether the Password box is read only: the item is read only or hides its password. */
export function passwordReadOnly(d: SignInDraft, desc: ItemDescription | null): boolean {
  return d.keptIn === "bitwarden" && d.item !== null && Boolean(desc && (!itemWritable(desc) || desc.hidePasswords));
}

/** Whether the User name box is read only. */
export function userNameReadOnly(d: SignInDraft, desc: ItemDescription | null): boolean {
  return d.keptIn === "bitwarden" && d.item !== null && !itemWritable(desc);
}

/** The Password box's placeholder, saying what is stored without showing it. */
export function passwordPlaceholder(d: SignInDraft, ctx: Pick<PlanContext, "credentials" | "protocol" | "description">, hostHasPassword: boolean): string {
  if (d.keptIn === "bitwarden" && d.item) {
    return passwordReadOnly(d, ctx.description)
      ? t("Kept in Bitwarden. You can't change it from here.")
      : t("Kept in Bitwarden. Type to change it there.");
  }
  const c = typeof d.login === "object" ? ctx.credentials.find((x) => x.id === (d.login as { credentialId: string }).credentialId) : null;
  const saved = c ? c.hasSecret : d.login === "host" && hostHasPassword;
  return saved ? t("Saved. Type to replace it.") : "";
}

/** The .rdp domain line under User name, when that domain is the one used. */
export function rdpDomainLine(userBox: string, rdp: RdpSettings | null): string | null {
  const domain = rdp?.domain?.trim();
  if (!domain || userBox.includes("\\") || userBox.includes("@")) return null;
  return t("{domain} comes from the imported .rdp file.", { domain });
}

/** The RD Gateway note in Sign in, or null without a gateway that signs in. */
export function gatewayNote(rdp: RdpSettings | null): string | null {
  const gw = rdp?.gateway;
  if (!gw?.host || gw.accessToken) return null;
  return gw.separateCredentials
    ? t("RD Gateway {gateway} has its own login (Advanced).", { gateway: gw.host })
    : t("RD Gateway {gateway} signs in with this login too.", { gateway: gw.host });
}

/** The upgrade line for a host that names a login and still has its own (1.6). */
export function olderLoginLine(d: SignInDraft): string | null {
  if (startedOwn(d) || !d.hadOwnLogin || usesOwnLogin(d)) return null;
  return d.ownUserName
    ? t("This host also has an older login ({user}).", { user: d.ownUserName })
    : t("This host also has an older login.");
}

/** The line under "Keep login in" when a shared login is switched to Bitwarden for this host only. */
export function keptInNote(d: SignInDraft, ctx: PlanContext): string | null {
  if (d.keptIn !== "bitwarden" || typeof d.login !== "object") return null;
  const c = chosenCredential(d, ctx);
  if (!c || d.initial.credentialId !== c.id) return null;
  return tn(
    hostsAfter(ctx, [c.id]),
    'Only this host changes. To move "{name}" for 1 host, use Change storage...',
    'Only this host changes. To move "{name}" for all {count} hosts, use Change storage...',
    { name: c.name },
  );
}

/** The sentence for a failed Save, shown in the Sign in section. */
export function signInErrorText(e: SignInError): string {
  if (e.stage === "vault") {
    if (e.code === "timeout" && e.marker) {
      return t("Bitwarden did not answer in time. Save again and DeskVNC checks for the item before making another.");
    }
    return e.marker ? t("Bitwarden did not save the item: {message}", { message: e.message }) : e.message;
  }
  if (e.stage === "database" && e.createdItemId) {
    return t("The item was created in Bitwarden but the host was not saved: {message}. Save again to link it.", {
      message: e.message,
    });
  }
  // Validate, database and keychain messages are whole sentences from Rust.
  return e.message;
}

/** The toast for a warning code in a `saved` answer; an unknown code is shown as sent. */
export function warningText(code: string): string {
  switch (code) {
    case "reconciled":
      return t("Bitwarden was slow; the item it made is linked.");
    case "keychain-parked":
      return t("DeskVNC's saved passwords are locked. The password is saved when you unlock them.");
    case "share-left-own-login":
      return t("The login is shared, but this host's own copy could not be removed.");
    case "old-secret-kept":
      return t("The old password stays in DeskVNC's store; it is no longer used.");
    default:
      return code;
  }
}
