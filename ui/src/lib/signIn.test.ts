import { describe, expect, it } from "vitest";
import { serializeRdpSettings, blankRdpSettings, blankGateway } from "./rdp";
import type { ProviderInfo, VaultItem } from "./secretProviders";
import { parseVaultTarget } from "./secretProviders";
import type { SavedCredential } from "./savedCredentials";
import {
  addressChoices,
  addressMatch,
  addressMatchLine,
  deleteOwnLoginFor,
  gatewayNote,
  itemStateLine,
  loginsButtonLabel,
  loginsEditFor,
  loginsLoginInput,
  loginsPendingChanges,
  loginsVaultUpdate,
  olderLoginLine,
  organizationLine,
  passwordPlaceholder,
  pendingChangeItems,
  pendingChanges,
  pickFromItem,
  signInButtonLabel,
  signInDraftFor,
  signInDraftForProtocol,
  signInErrorText,
  signInPlan,
  signInProblem,
  undoPendingChange,
  withAddUri,
  withCreating,
  withDeleteOlderLogin,
  withHostAddress,
  withItem,
  withKeepInDeskvnc,
  withKeptIn,
  withLogin,
  withMove,
  withMoveChoice,
  withNeedsChoice,
  withShareOwn,
  withSignInError,
  type PlanContext,
  type SignInDraft,
} from "./signIn";
import { serializeSshSettings, blankSshSettings } from "./ssh";
import type { SavedUserNames } from "./tauri";
import {
  blankHostProfile,
  type HostProfile,
  type ItemDescription,
  type MoveLoginResult,
  type NeedsChoice,
  type ProtocolKind,
  type SaveOutcome,
  type SignInTarget,
} from "./types";

const NO_NAMES: SavedUserNames = { vncUser: null, rdpUser: null, rdpDomain: null, sshUser: null };

function host(protocol: ProtocolKind, over: Partial<HostProfile> = {}): HostProfile {
  return { ...blankHostProfile(protocol), id: "h1", address: "srv01.corp", ...over };
}

function sshHost(auth: "agent" | "password" | "key-file", over: Partial<HostProfile> = {}): HostProfile {
  return host("ssh", { sshSettings: serializeSshSettings({ ...blankSshSettings(), auth }), ...over });
}

function cred(id: string, over: Partial<SavedCredential> = {}): SavedCredential {
  return {
    id,
    name: "Admin",
    kind: "password",
    username: "alice",
    domain: "CORP",
    keyPath: null,
    hasSecret: true,
    vault: null,
    createdAt: 0,
    updatedAt: 0,
    ...over,
  };
}

const VAULT_CRED = cred("v1", {
  name: "srv01 login",
  username: null,
  domain: null,
  hasSecret: false,
  vault: { provider: "bitwarden", itemId: "item-1", itemName: "srv01 login", username: "CORP\\bob", uris: ["rdp://srv01.corp"] },
});

function item(over: Partial<VaultItem> = {}): VaultItem {
  return {
    id: "item-2",
    name: "web01",
    username: "carol",
    targets: [{ scheme: "rdp", address: "srv01.corp", port: null }],
    matchesHost: true,
    matchRank: 1,
    matchedTarget: 0,
    uriCount: 1,
    ...over,
  };
}

function description(over: Partial<ItemDescription> = {}): ItemDescription {
  return {
    state: "usable",
    id: "item-1",
    name: "srv01 login",
    username: "CORP\\bob",
    uris: ["rdp://srv01.corp"],
    uriCount: 1,
    targets: [],
    organization: null,
    collections: [],
    folderId: null,
    readOnly: false,
    hidePasswords: false,
    hasPassword: true,
    hasTotp: false,
    passkeys: 0,
    marked: false,
    revision: "rev-1",
    stale: false,
    ...over,
  };
}

// What LoginFields does when the person types, so the drafts here take the
// same path as the real boxes.
function typedUserName(d: SignInDraft, userName: string): SignInDraft {
  return { ...d, userName, userNameTouched: true };
}

function typedPassword(d: SignInDraft, password: string): SignInDraft {
  return { ...d, password, passwordTouched: true };
}

const UNLOCKED: ProviderInfo = { id: "bitwarden", name: "Bitwarden", state: "ready", account: null, detail: null };

function ctx(protocol: ProtocolKind, over: Partial<PlanContext> = {}): PlanContext {
  return {
    protocol,
    hostId: "h1",
    hosts: [],
    credentials: [cred("c1"), VAULT_CRED],
    provider: UNLOCKED,
    description: null,
    ...over,
  };
}

/** The other hosts in the library using `credentialId`. */
function users(credentialId: string, n: number, sameAddress = false): HostProfile[] {
  return Array.from({ length: n }, (_, i) =>
    host("rdp", { id: `o${i}`, address: sameAddress ? "srv01.corp" : `srv${i + 10}.corp`, credentialId }),
  );
}

describe("signInDraftFor", () => {
  it("opens a legacy RDP own login joined, and marks it for the fold", () => {
    const d = signInDraftFor(host("rdp", { hasPassword: true }), [], { ...NO_NAMES, rdpUser: "alice", rdpDomain: "CORP" });
    expect(d.userName).toBe("CORP\\alice");
    expect(d.needsFold).toBe(true);
    expect(d.hadOwnLogin).toBe(true);
    expect(d.keptIn).toBe("deskvnc");
    expect(d.login).toBe("host");
  });

  it("shows the bare name when the imported .rdp file sets the domain", () => {
    const rdpSettings = serializeRdpSettings({ ...blankRdpSettings(), domain: "FILE" });
    const d = signInDraftFor(host("rdp", { rdpSettings }), [], { ...NO_NAMES, rdpUser: "alice", rdpDomain: "CORP" });
    expect(d.userName).toBe("alice");
  });

  it("opens a shared login with its joined user name", () => {
    const d = signInDraftFor(host("rdp", { credentialId: "c1" }), [cred("c1")], NO_NAMES);
    expect(d.login).toEqual({ credentialId: "c1", kind: "password" });
    expect(d.userName).toBe("CORP\\alice");
    expect(d.initial.credentialId).toBe("c1");
  });

  it("opens a Bitwarden link from its display cache", () => {
    const d = signInDraftFor(host("rdp", { credentialId: "v1" }), [VAULT_CRED], NO_NAMES);
    expect(d.keptIn).toBe("bitwarden");
    expect(d.item).toEqual({
      provider: "bitwarden",
      itemId: "item-1",
      itemName: "srv01 login",
      username: "CORP\\bob",
      targets: [{ scheme: "rdp", address: "srv01.corp", port: null }],
      fresh: false,
    });
    expect(d.userName).toBe("CORP\\bob");
  });
});

describe("signInPlan", () => {
  it("sends the joined user of a legacy own login untouched, so Rust folds the domain", () => {
    const h = host("rdp", { hasPassword: true });
    const d = signInDraftFor(h, [], { ...NO_NAMES, rdpUser: "alice", rdpDomain: "CORP" });
    expect(signInPlan(d, h, ctx("rdp"))).toEqual({
      source: "host",
      login: { userName: "CORP\\alice", password: { action: "keep" } },
    });
  });

  it("leaves an untouched own user name out once there is nothing to fold", () => {
    const h = host("rdp");
    const d = typedPassword(signInDraftFor(h, [], { ...NO_NAMES, rdpUser: "alice" }), "S3cret");
    expect(signInPlan(d, h, ctx("rdp"))).toEqual({
      source: "host",
      login: { password: { action: "set", value: "S3cret" } },
    });
  });

  it("treats a password typed and then cleared as keep", () => {
    const h = host("rdp");
    const d = typedPassword(typedPassword(signInDraftFor(h, [], NO_NAMES), "x"), "");
    expect(signInPlan(d, h, ctx("rdp"))).toEqual({ source: "host", login: { password: { action: "keep" } } });
  });

  it("puts a VNC password in the slot vncTakesUsername picks", () => {
    const mac = host("vnc", { osHint: "macos" });
    const plain = host("vnc", { securityPref: "vnc-auth" });
    expect(signInPlan(signInDraftFor(mac, [], NO_NAMES), mac, ctx("vnc"))).toMatchObject({ login: { vncSlot: "account" } });
    expect(signInPlan(signInDraftFor(plain, [], NO_NAMES), plain, ctx("vnc"))).toMatchObject({
      login: { vncSlot: "password-only" },
    });
  });

  it("sends the passphrase, not a password, for an SSH key file", () => {
    const h = sshHost("key-file");
    const d = signInDraftFor(h, [], NO_NAMES);
    expect(signInPlan(d, h, ctx("ssh"))).toEqual({ source: "host", login: { passphrase: { action: "keep" } } });
  });

  it("edits a shared login only with what changed", () => {
    const h = host("rdp", { credentialId: "c1" });
    const d = signInDraftFor(h, [cred("c1")], NO_NAMES);
    expect(signInPlan(d, h, ctx("rdp"))).toEqual({ source: "credential", credentialId: "c1", edit: null });
    const typed = typedUserName(typedPassword(d, "S3cret"), "CORP\\alice");
    expect(signInPlan(typed, h, ctx("rdp"))).toEqual({
      source: "credential",
      credentialId: "c1",
      edit: { name: null, login: { password: { action: "set", value: "S3cret" } } },
    });
  });

  it("makes a new shared login", () => {
    const h = host("rdp");
    let d = withLogin(signInDraftFor(h, [], NO_NAMES), "new-shared", []);
    d = typedPassword({ ...d, sharedName: " Ops " }, "S3cret");
    d = typedUserName(d, "CORP\\ops");
    expect(signInPlan(d, h, ctx("rdp"))).toEqual({
      source: "newCredential",
      name: "Ops",
      kind: "password",
      login: { userName: "CORP\\ops", password: { action: "set", value: "S3cret" } },
      copyFromHost: false,
    });
  });

  it("makes a new shared key login for an SSH key file", () => {
    const h = sshHost("key-file");
    const d = { ...withLogin(signInDraftFor(h, [], NO_NAMES), "new-shared", []), sharedName: "Deploy", keyPath: "C:/k/id" };
    expect(signInPlan(d, h, ctx("ssh"))).toMatchObject({ source: "newCredential", kind: "ssh-key", login: { keyPath: "C:/k/id" } });
  });

  it("shares the host's own login by copying it in Rust", () => {
    const h = host("rdp", { hasPassword: true });
    const d = withShareOwn(signInDraftFor(h, [], { ...NO_NAMES, rdpUser: "alice" }), "Ops");
    const plan = signInPlan(d, h, ctx("rdp"));
    expect(plan).toMatchObject({ source: "newCredential", name: "Ops", copyFromHost: true });
    expect(plan.source === "newCredential" && plan.login.userName).toBe(undefined);
    expect(deleteOwnLoginFor(d, plan)).toBe(false);
    expect(pendingChanges(d, ctx("rdp"))).toEqual(['share this host\'s login as "Ops".']);
  });

  it("links a picked item with the targets the picker showed", () => {
    const h = host("rdp");
    const d = withItem(signInDraftFor(h, [], NO_NAMES), pickFromItem("bitwarden", item()));
    expect(signInPlan(d, h, ctx("rdp"))).toEqual({
      source: "vaultItem",
      provider: "bitwarden",
      itemId: "item-2",
      itemName: "web01",
      username: "carol",
      targets: [{ scheme: "rdp", address: "srv01.corp", port: null }],
      update: null,
    });
  });

  it("creates an item with the host's address", () => {
    const h = host("rdp");
    const d = typedPassword(typedUserName(withCreating(signInDraftFor(h, [], NO_NAMES), "srv01"), "CORP\\alice"), "S3cret");
    expect(signInPlan(d, h, ctx("rdp"))).toEqual({
      source: "newVaultItem",
      provider: "bitwarden",
      itemName: "srv01",
      destination: { organizationId: null, collectionIds: [], folderId: null },
      login: { userName: "CORP\\alice", password: { action: "set", value: "S3cret" } },
      addHostAddress: true,
      copyFromHost: false,
      marker: null,
      createdItemId: null,
    });
  });

  it("resends the marker and the created item after a failed create", () => {
    const h = host("rdp");
    let d = withCreating(signInDraftFor(h, [], NO_NAMES), "srv01");
    d = withSignInError(d, { stage: "vault", code: "timeout", message: "slow", marker: "m-1" });
    expect(signInPlan(d, h, ctx("rdp"))).toMatchObject({ source: "newVaultItem", marker: "m-1", createdItemId: null });
    d = withSignInError(d, { stage: "database", code: "error", message: "disk", marker: "m-1", createdItemId: "item-9" });
    expect(signInPlan(d, h, ctx("rdp"))).toMatchObject({ marker: "m-1", createdItemId: "item-9" });
    expect(d.pendingCreate?.itemName).toBe("srv01");
  });

  it("updates the item with an added address and the revision it was read at", () => {
    const h = host("rdp", { credentialId: "v1", address: "srv02.corp" });
    const d = withAddUri(signInDraftFor(h, [VAULT_CRED], NO_NAMES), "srv02.corp", 3389);
    const c = ctx("rdp", { description: description() });
    expect(signInPlan(d, h, c)).toMatchObject({
      source: "vaultItem",
      itemId: "item-1",
      update: { userName: null, password: { action: "keep" }, addHostAddress: true, expectedRevision: "rev-1" },
    });
  });

  it("drops an added address the host's address no longer matches", () => {
    const h = host("rdp", { credentialId: "v1", address: "srv03.corp" });
    const d = withAddUri(signInDraftFor(h, [VAULT_CRED], NO_NAMES), "srv02.corp", 3389);
    expect(signInPlan(d, h, ctx("rdp"))).toEqual({ source: "keep" });
  });

  it("keeps an existing link left alone, also while Bitwarden is locked", () => {
    const h = host("rdp", { credentialId: "v1" });
    const d = signInDraftFor(h, [VAULT_CRED], NO_NAMES);
    const locked: ProviderInfo = { ...UNLOCKED, state: "locked" };
    expect(signInPlan(d, h, ctx("rdp", { provider: locked, description: null }))).toEqual({ source: "keep" });
  });

  it("never changes a password Bitwarden hides, nor anything on a read only item", () => {
    const h = host("rdp", { credentialId: "v1" });
    const d = typedPassword(signInDraftFor(h, [VAULT_CRED], NO_NAMES), "S3cret");
    expect(signInPlan(d, h, ctx("rdp", { description: description({ hidePasswords: true }) }))).toEqual({ source: "keep" });
    const named = typedUserName(d, "CORP\\dave");
    expect(signInPlan(named, h, ctx("rdp", { description: description({ hidePasswords: true }) }))).toMatchObject({
      update: { userName: "CORP\\dave", password: { action: "keep" } },
    });
    expect(signInPlan(named, h, ctx("rdp", { description: description({ readOnly: true }) }))).toEqual({ source: "keep" });
  });

  it("moves a shared login into a new item", () => {
    const h = host("rdp", { credentialId: "c1" });
    const d = withMove(signInDraftFor(h, [cred("c1")], NO_NAMES), "shared", "create", "Admin");
    expect(signInPlan(d, h, ctx("rdp"))).toEqual({
      source: "moveCredential",
      credentialId: "c1",
      provider: "bitwarden",
      target: { create: { itemName: "Admin", destination: { organizationId: null, collectionIds: [], folderId: null } } },
      passwordChoice: null,
      userNameChoice: null,
      marker: null,
    });
  });

  it("moves a shared login into an item already there, with the choices made", () => {
    const h = host("rdp", { credentialId: "c1" });
    let d = withMove(signInDraftFor(h, [cred("c1")], NO_NAMES), "shared", { itemId: "item-2", itemName: "web01" });
    d = withMoveChoice(d, "password", "keepItem");
    expect(signInPlan(d, h, ctx("rdp"))).toMatchObject({
      source: "moveCredential",
      target: { itemId: "item-2" },
      passwordChoice: "keepItem",
      userNameChoice: null,
    });
  });

  it("moves the host's own login into a new item, copied in Rust", () => {
    const h = host("rdp", { hasPassword: true });
    const d = withMove(signInDraftFor(h, [], { ...NO_NAMES, rdpUser: "alice" }), "host", "create", "srv01");
    const plan = signInPlan(d, h, ctx("rdp"));
    expect(plan).toEqual({
      source: "newVaultItem",
      provider: "bitwarden",
      itemName: "srv01",
      destination: { organizationId: null, collectionIds: [], folderId: null },
      login: { password: { action: "keep" } },
      addHostAddress: true,
      copyFromHost: true,
      marker: null,
      createdItemId: null,
    });
    expect(deleteOwnLoginFor(d, plan)).toBe(false);
  });

  it("signs an SSH agent host in with its own user name only", () => {
    const h = sshHost("agent");
    const d = typedUserName(signInDraftFor(h, [], NO_NAMES), "deploy");
    expect(signInPlan(d, h, ctx("ssh"))).toEqual({ source: "host", login: { userName: "deploy" } });
  });
});

describe("deleteOwnLogin", () => {
  it("defaults to true when switching away from an own login with saved data", () => {
    const h = host("rdp", { hasPassword: true });
    const own = signInDraftFor(h, [cred("c1")], { ...NO_NAMES, rdpUser: "alice" });
    const shared = withLogin(own, { credentialId: "c1" }, [cred("c1")]);
    expect(shared.deleteOwnLogin).toBe(true);
    const items = pendingChangeItems(shared, ctx("rdp"));
    expect(items).toContainEqual({ text: "delete this host's own login.", undo: "delete-own-login" });
    expect(deleteOwnLoginFor(shared, signInPlan(shared, h, ctx("rdp")))).toBe(true);
    expect(undoPendingChange(shared, "delete-own-login").deleteOwnLogin).toBe(false);
    expect(withLogin(shared, "host", []).deleteOwnLogin).toBe(false);
    expect(withItem(own, pickFromItem("bitwarden", item())).deleteOwnLogin).toBe(true);
  });

  it("stays false for a host with no own login", () => {
    const own = signInDraftFor(host("rdp"), [cred("c1")], NO_NAMES);
    expect(withLogin(own, { credentialId: "c1" }, [cred("c1")]).deleteOwnLogin).toBe(false);
  });

  it("offers the older login of a host that names a shared one", () => {
    const h = host("rdp", { credentialId: "c1", hasPassword: true });
    const d = signInDraftFor(h, [cred("c1")], { ...NO_NAMES, rdpUser: "old" });
    expect(d.deleteOwnLogin).toBe(false);
    expect(olderLoginLine(d)).toBe("This host also has an older login (old).");
    const del = withDeleteOlderLogin(d);
    expect(pendingChanges(del, ctx("rdp"))).toEqual(["delete this host's older login."]);
    expect(deleteOwnLoginFor(del, signInPlan(del, h, ctx("rdp")))).toBe(true);
  });
});

describe("pendingChanges", () => {
  it("lists a create with where the item goes", () => {
    const d = withCreating(signInDraftFor(host("rdp"), [], NO_NAMES), "srv01", {
      organizationId: "org-1",
      collectionIds: ["col-1"],
      folderId: null,
    });
    const destinations = { folders: [], organizations: [{ id: "org-1", name: "Contoso", collections: [] }] };
    expect(pendingChanges(d, ctx("rdp", { destinations }))).toEqual(['create Bitwarden item "srv01" in Contoso.']);
    expect(pendingChanges(withCreating(d, "srv01"), ctx("rdp"))).toEqual(['create Bitwarden item "srv01" in My vault.']);
  });

  it("counts every host on the item for a password change, and offers Undo on an added address", () => {
    const h = host("rdp", { credentialId: "v1" });
    let d = typedPassword(signInDraftFor(h, [VAULT_CRED], NO_NAMES), "S3cret");
    d = withAddUri(d, "srv01.corp", 3390);
    const items = pendingChangeItems(d, ctx("rdp", { hosts: users("v1", 2), description: description() }));
    expect(items).toEqual([
      { text: 'change the password in Bitwarden item "srv01 login" (3 hosts).', undo: null },
      { text: 'add srv01.corp to Bitwarden item "srv01 login".', undo: "add-uri" },
    ]);
  });

  it("says when a shared login change reaches other hosts", () => {
    const h = host("rdp", { credentialId: "c1" });
    const d = typedPassword(signInDraftFor(h, [cred("c1")], NO_NAMES), "S3cret");
    expect(pendingChanges(d, ctx("rdp", { hosts: users("c1", 2) }))).toEqual([
      'change the shared login "Admin" (2 other hosts).',
    ]);
    expect(pendingChanges(d, ctx("rdp"))).toEqual([]);
  });

  it("lists the move of a shared login, with its addresses", () => {
    const h = host("rdp", { credentialId: "c1" });
    const d = withMove(signInDraftFor(h, [cred("c1")], NO_NAMES), "shared", "create", "Admin");
    expect(pendingChanges(d, ctx("rdp", { hosts: users("c1", 2), address: "srv01.corp", port: 3389 }))).toEqual([
      'move "Admin" (3 hosts) to Bitwarden item "Admin" and remove the password DeskVNC keeps. These hosts then need Bitwarden unlocked to connect.',
      "add 3 host addresses to the item.",
    ]);
  });

  it("caps the move's addresses at 10 and says so", () => {
    const h = host("rdp", { credentialId: "c1" });
    const d = withMove(signInDraftFor(h, [cred("c1")], NO_NAMES), "shared", "create", "Admin");
    expect(pendingChanges(d, ctx("rdp", { hosts: users("c1", 11), address: "srv01.corp", port: 3389 }))).toEqual([
      'move "Admin" (12 hosts) to Bitwarden item "Admin" and remove the password DeskVNC keeps. These hosts then need Bitwarden unlocked to connect.',
      "add 10 host addresses to the item.",
      "only the first 10 addresses are added.",
    ]);
  });

  it("names the item user every host will sign in as when the item's is kept", () => {
    const h = host("rdp", { credentialId: "c1" });
    let d = withMove(signInDraftFor(h, [cred("c1")], NO_NAMES), "shared", { itemId: "item-2", itemName: "web01" });
    const needs: NeedsChoice = { passwordDiffers: false, userNameDiffers: true, itemUserName: "carol", loginUserName: "CORP\\alice" };
    d = withMoveChoice(withNeedsChoice(d, needs), "userName", "keepItem");
    expect(pendingChanges(d, ctx("rdp", { hosts: users("c1", 1, true), address: "srv01.corp", port: 3389 }))).toEqual([
      'move "Admin" (2 hosts) to Bitwarden item "web01" and remove the password DeskVNC keeps. These hosts then need Bitwarden unlocked to connect.',
      "add 1 host address to the item.",
      "the 2 hosts will sign in as carol.",
    ]);
  });

  it("lists the move of the host's own login", () => {
    const h = host("rdp", { hasPassword: true });
    const d = withMove(signInDraftFor(h, [], NO_NAMES), "host", "create", "srv01");
    expect(pendingChanges(d, ctx("rdp"))).toEqual([
      'move this host\'s login to new Bitwarden item "srv01" and remove the password DeskVNC keeps. This host then needs Bitwarden unlocked to connect.',
    ]);
  });
});

describe("an Address edit", () => {
  it("clears an address queued for the item", () => {
    const d = withAddUri(signInDraftFor(host("rdp"), [VAULT_CRED], NO_NAMES), "srv02.corp", 3389);
    expect(withHostAddress(d, "SRV02.corp.", 3389)).toBe(d);
    const moved = withHostAddress(d, "srv03.corp", 3389);
    expect(moved.addUri).toBe(false);
    expect(moved.addUriFor).toBe(null);
    expect(withHostAddress(d, "srv02.corp", 3390).addUri).toBe(false);
  });
});

describe("signInButtonLabel", () => {
  const h = host("rdp", { credentialId: "v1" });
  const linked = signInDraftFor(h, [VAULT_CRED], NO_NAMES);
  const own = signInDraftFor(host("rdp"), [], NO_NAMES);
  const cases: [string, SignInDraft, string, string][] = [
    ["no vault write", own, "Add Host", "Save"],
    ["no vault write on a link", linked, "Add Host", "Save"],
    ["create", withCreating(own, "srv01"), "Add Host and Create Bitwarden Item", "Save and Create Bitwarden Item"],
    ["update password", typedPassword(linked, "S3cret"), "Add Host and Update Bitwarden", "Save and Update Bitwarden"],
    ["update user name", typedUserName(linked, "dave"), "Add Host and Update Bitwarden", "Save and Update Bitwarden"],
    ["update address", withAddUri(linked, "srv01.corp", 3389), "Add Host and Update Bitwarden", "Save and Update Bitwarden"],
  ];
  it.each(cases)("%s", (_, d, isNew, existing) => {
    expect(signInButtonLabel(d, true, ctx("rdp"))).toBe(isNew);
    expect(signInButtonLabel(d, false, ctx("rdp"))).toBe(existing);
  });

  it("names a move, and says when the vault stage runs", () => {
    const shared = signInDraftFor(host("rdp", { credentialId: "c1" }), [cred("c1")], NO_NAMES);
    const move = withMove(shared, "shared", "create", "Admin");
    expect(signInButtonLabel(move, false, ctx("rdp"))).toBe("Save and Move to Bitwarden");
    expect(signInButtonLabel(withMove(own, "host", "create", "srv01"), false, ctx("rdp"))).toBe("Save and Move to Bitwarden");
    expect(signInButtonLabel(move, false, ctx("rdp", { running: true }))).toBe("Saving to Bitwarden...");
    expect(signInButtonLabel(own, false, ctx("rdp", { running: true }))).toBe("Save");
  });

  it("is plain Save for a read only item, whose boxes are locked", () => {
    const c = ctx("rdp", { description: description({ readOnly: true }) });
    expect(signInButtonLabel(typedPassword(linked, "S3cret"), false, c)).toBe("Save");
  });
});

describe("signInProblem", () => {
  it("asks for a name and a collection before a create", () => {
    const own = signInDraftFor(host("rdp"), [], NO_NAMES);
    expect(signInProblem(withCreating(own, " "), ctx("rdp"))).toBe("Type a name for the new item.");
    const org = withCreating(own, "srv01", { organizationId: "org-1", collectionIds: [], folderId: null });
    expect(signInProblem(org, ctx("rdp"))).toBe("Choose a collection. Bitwarden needs one for an item in an organization.");
    expect(signInProblem(withKeptIn(own, "bitwarden"), ctx("rdp"))).toBe("Pick a Bitwarden item, or create one.");
    expect(signInProblem(own, ctx("rdp"))).toBe(null);
  });

  it("asks which item a shared login moves into before Save", () => {
    const h = host("rdp", { credentialId: "c1" });
    const d = signInDraftFor(h, [cred("c1")], NO_NAMES);
    const none = withMove(d, "shared", { itemId: "", itemName: null });
    expect(signInProblem(none, ctx("rdp"))).toBe("Pick the Bitwarden item to move it into.");
    expect(signInProblem(withMove(d, "shared", { itemId: "item-2", itemName: "web01" }), ctx("rdp"))).toBe(null);
  });
});

describe("signInDraftForProtocol", () => {
  it("drops a shared login that does not fit the new protocol", () => {
    const keyCred = cred("k1", { kind: "ssh-key", username: "deploy", domain: null, keyPath: "C:/k/id" });
    const h = sshHost("key-file", { credentialId: "k1" });
    const d = signInDraftFor(h, [keyCred], { ...NO_NAMES, rdpUser: "alice" });
    const rdp = signInDraftForProtocol(d, "rdp");
    expect(rdp.login).toBe("host");
    expect(rdp.userName).toBe("alice");
    const back = signInDraftFor(host("rdp", { credentialId: "c1" }), [cred("c1")], NO_NAMES);
    expect(signInDraftForProtocol(back, "ssh").login).toEqual({ credentialId: "c1", kind: "password" });
  });

  it("keeps a Boundary password in DeskVNC", () => {
    const d = signInDraftFor(host("rdp", { credentialId: "v1" }), [VAULT_CRED], NO_NAMES);
    const b = signInDraftForProtocol(d, "boundary");
    expect(b.keptIn).toBe("deskvnc");
    expect(b.item).toBe(null);
    const h = host("boundary");
    expect(signInPlan(typedPassword(b, "pw"), h, ctx("boundary"))).toEqual({
      source: "host",
      login: { password: { action: "set", value: "pw" } },
    });
  });
});

describe("withKeepInDeskvnc", () => {
  it("switches a missing item to this host's own login with the cached user name", () => {
    const h = host("rdp", { credentialId: "v1" });
    const d = withKeepInDeskvnc(signInDraftFor(h, [VAULT_CRED], NO_NAMES));
    expect(d.keptIn).toBe("deskvnc");
    expect(d.login).toBe("host");
    expect(signInPlan(d, h, ctx("rdp"))).toEqual({
      source: "host",
      login: { userName: "CORP\\bob", password: { action: "keep" } },
    });
  });
});

describe("the Logins screen editor", () => {
  it("labels and lists a DeskVNC row's change", () => {
    const e = loginsEditFor(cred("c1"), 3);
    expect(loginsButtonLabel(e)).toBe("Save");
    expect(loginsPendingChanges(e)).toEqual([]);
    expect(loginsLoginInput(e)).toBe(undefined);
    const typed = { ...e, password: "S3cret", passwordTouched: true };
    expect(loginsButtonLabel(typed)).toBe("Save");
    expect(loginsPendingChanges(typed)).toEqual(['change the shared login "Admin" (3 hosts).']);
    expect(loginsLoginInput(typed)).toEqual({ password: { action: "set", value: "S3cret" } });
  });

  it("labels and lists a vault row's update and re-point", () => {
    const e = loginsEditFor(VAULT_CRED, 2);
    expect(loginsButtonLabel(e)).toBe("Save");
    const typed = { ...e, password: "S3cret", passwordTouched: true };
    expect(loginsButtonLabel(typed)).toBe("Save and Update Bitwarden");
    expect(loginsPendingChanges(typed)).toEqual(['change the password in Bitwarden item "srv01 login" (2 hosts).']);
    expect(loginsVaultUpdate(typed)).toEqual({
      userName: null,
      password: { action: "set", value: "S3cret" },
      addHostAddress: false,
      expectedRevision: null,
    });
    const repoint = { ...e, item: pickFromItem("bitwarden", item()) };
    expect(loginsButtonLabel(repoint)).toBe("Save and Update Bitwarden");
    expect(loginsPendingChanges(repoint)).toEqual(['point "srv01 login" at another Bitwarden item (2 hosts).']);
  });

  it("labels and lists a move and a copy", () => {
    const e = loginsEditFor(cred("c1"), 12);
    const move = { ...e, move: { target: "create" as const, itemName: "Admin", userNameChoice: null, needsChoice: null, addressCount: 12 } };
    expect(loginsButtonLabel(move)).toBe("Move to Bitwarden");
    expect(loginsPendingChanges(move)).toEqual([
      'move "Admin" (12 hosts) to Bitwarden item "Admin" and remove the password DeskVNC keeps. These hosts then need Bitwarden unlocked to connect.',
      "add 10 host addresses to the item.",
      "only the first 10 addresses are added.",
    ]);
    const copy = { ...loginsEditFor(VAULT_CRED, 2), copy: true };
    expect(loginsButtonLabel(copy)).toBe("Copy into DeskVNC");
    expect(loginsPendingChanges(copy)).toEqual(['copy the password of "srv01 login" into DeskVNC. Bitwarden is not changed.']);
  });
});

function targets(...uris: string[]): { targets: VaultItem["targets"] } {
  return { targets: uris.map((u) => parseVaultTarget(u)!) };
}

describe("addressMatch", () => {
  it("matches the same address and port", () => {
    expect(addressMatch(targets("rdp://srv01.corp:3389"), "srv01.corp", 3389, "rdp")).toEqual({
      kind: "matches",
      uri: "rdp://srv01.corp:3389",
    });
  });

  it("offers the item's addresses on a mismatch, the protocol's first", () => {
    const m = addressMatch(targets("https://srv01.corp/rdweb", "rdp://srv01.corp:3389"), "srv02.corp", 3389, "rdp");
    expect(m.kind).toBe("mismatch");
    if (m.kind !== "mismatch") return;
    expect(m.choices.map((c) => [c.uri, c.note])).toEqual([
      ["rdp://srv01.corp:3389", null],
      ["https://srv01.corp", "not Remote Desktop"],
    ]);
    expect(addressMatchLine(m)).toBe("srv02.corp isn't one of this item's addresses.");
  });

  it("calls a short name similar and never fills from it", () => {
    const m = addressMatch(targets("rdp://srv01.corp.example"), "srv01", 3389, "rdp");
    expect(m).toMatchObject({ kind: "similar", uri: "rdp://srv01.corp.example" });
    expect(addressMatch({ ...targets("rdp://srv01.corp.example"), matchRank: 3 }, "", 3389, "rdp").kind).toBe("choose");
  });

  it("fills an empty Address from the one usable address, the port only from a fitting URI", () => {
    expect(addressMatch(targets("rdp://srv01.corp"), "", 3389, "rdp")).toEqual({
      kind: "fill",
      uri: "rdp://srv01.corp",
      fill: { address: "srv01.corp", port: null },
    });
    expect(addressMatch(targets("ssh://srv01.corp:2222"), " ", 3389, "rdp")).toMatchObject({
      kind: "fill",
      fill: { address: "srv01.corp", port: null },
    });
    expect(addressMatch(targets("srv01.corp:3390"), "", 3389, "rdp")).toMatchObject({
      kind: "fill",
      fill: { address: "srv01.corp", port: 3390 },
    });
  });

  it("asks which address when there are several", () => {
    const m = addressMatch(targets("rdp://srv01.corp", "rdp://srv02.corp"), "", 3389, "rdp");
    expect(m.kind).toBe("choose");
    expect(addressMatchLine(m)).toBe("Use which address?");
    expect(addressMatch(targets(), "", 3389, "rdp")).toEqual({ kind: "none" });
  });

  it("tells another port from another protocol", () => {
    expect(addressMatch(targets("rdp://srv01.corp:3390"), "srv01.corp", 3389, "rdp")).toMatchObject({ kind: "other-port" });
    expect(addressMatch(targets("ssh://srv01.corp"), "srv01.corp", 3389, "rdp")).toMatchObject({ kind: "other-protocol" });
  });

  it("[Use] follows the port rule", () => {
    const [ssh] = addressChoices(targets("ssh://srv01.corp:2222"), "rdp");
    expect(ssh.fill).toEqual({ address: "srv01.corp", port: null });
    expect(ssh.note).toBe("not Remote Desktop");
    const [fits] = addressChoices(targets("ssh://srv01.corp:2222"), "ssh");
    expect(fits.fill).toEqual({ address: "srv01.corp", port: 2222 });
    expect(fits.note).toBe(null);
  });
});

describe("lines", () => {
  it("names the organization and its collections", () => {
    const org = { id: "o1", name: "Contoso" };
    expect(organizationLine(description())).toBe(null);
    expect(organizationLine(description({ organization: org }))).toBe("In Contoso: changes reach everyone using it.");
    expect(
      organizationLine(description({ organization: org, collections: [{ id: "c1", name: "Ops" }, { id: "c2", name: null }] })),
    ).toBe("In Contoso (Ops, a collection you cannot see): changes reach everyone using it.");
  });

  it("gives the S9 line for each state", () => {
    expect(itemStateLine({ ...UNLOCKED, state: "not-installed" }, null)?.actions).toEqual(["check-again"]);
    expect(itemStateLine({ ...UNLOCKED, state: "locked" }, description())).toBe(null);
    expect(itemStateLine(UNLOCKED, description({ state: "in-trash" }))).toEqual({
      text: "The Bitwarden item this host used is in Bitwarden's trash.",
      actions: ["pick-another", "create-new", "keep-in-deskvnc"],
    });
    expect(itemStateLine(UNLOCKED, description({ hidePasswords: true }))?.actions).toEqual([]);
    expect(itemStateLine(UNLOCKED, description())).toBe(null);
  });

  it("says what the Password box holds without showing it", () => {
    const linked = signInDraftFor(host("rdp", { credentialId: "v1" }), [VAULT_CRED], NO_NAMES);
    const c = ctx("rdp");
    expect(passwordPlaceholder(linked, c, false)).toBe("Kept in Bitwarden. Type to change it there.");
    expect(passwordPlaceholder(linked, { ...c, description: description({ hidePasswords: true }) }, false)).toBe(
      "Kept in Bitwarden. You can't change it from here.",
    );
    expect(passwordPlaceholder(signInDraftFor(host("rdp"), [], NO_NAMES), c, true)).toBe("Saved. Type to replace it.");
    expect(passwordPlaceholder(signInDraftFor(host("rdp"), [], NO_NAMES), c, false)).toBe("");
  });

  it("notes an RD Gateway that signs in", () => {
    expect(gatewayNote(null)).toBe(null);
    expect(gatewayNote({ ...blankRdpSettings(), gateway: blankGateway("gw.corp") })).toMatch(/^RD Gateway gw\.corp /);
  });

  it("words a failed Save by its stage", () => {
    expect(signInErrorText({ stage: "vault", code: "timeout", message: "x", marker: "m" })).toBe(
      "Bitwarden did not answer in time. Save again and DeskVNC checks for the item before making another.",
    );
    expect(signInErrorText({ stage: "vault", code: "error", message: "boom", marker: "m" })).toBe(
      "Bitwarden did not save the item: boom",
    );
    expect(signInErrorText({ stage: "database", code: "error", message: "disk full", createdItemId: "i" })).toBe(
      "The item was created in Bitwarden but the host was not saved: disk full. Save again to link it.",
    );
    expect(signInErrorText({ stage: "keychain", code: "error", message: "The host was saved, but its password was not: x" })).toBe(
      "The host was saved, but its password was not: x",
    );
  });
});

describe("response types", () => {
  it("carry no password", () => {
    const saved = { status: "saved" } as Extract<SaveOutcome, { status: "saved" }>;
    const needs = {} as NeedsChoice;
    const desc = description();
    const target = {} as SignInTarget;
    const moved = {} as MoveLoginResult;
    // @ts-expect-error a saved answer has no password
    void saved.password;
    // @ts-expect-error a needsChoice answer compares in Rust and sends no password
    void needs.password;
    // @ts-expect-error an item description has no password
    void desc.password;
    // @ts-expect-error the prompt's target has no password
    void target.password;
    // @ts-expect-error a move's answer has no password
    void moved.password;
    expect(saved.status).toBe("saved");
  });
});
