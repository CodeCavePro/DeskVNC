/**
 * The host editor's Sign in section (spec 8.4): one User name box and the
 * line saying who that is, where the login is kept, the Bitwarden item and
 * how its addresses stand against the host's, and the lines for an item
 * that cannot be used as it is. Nothing here opens a dialog over the editor.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createElement, act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { HostDialog, draftFromHost, type HostDraft, type HostSave } from "./HostDialog";
import { blankHostProfile, type HostProfile, type ItemDescription, type ItemState } from "../lib/types";
import { blankRdpSettings } from "../lib/rdp";
import { blankSshSettings } from "../lib/ssh";
import type { SavedCredential } from "../lib/savedCredentials";
import type { SavedUserNames } from "../lib/tauri";
import type { ProviderInfo, VaultItem, VaultNear } from "../lib/secretProviders";

const ADMIN: SavedCredential = {
  id: "cred-admin",
  name: "Office admin",
  kind: "password",
  username: "admin",
  domain: null,
  keyPath: null,
  hasSecret: true,
  createdAt: 1,
  updatedAt: 1,
};
const FRONT_DESK: SavedCredential = {
  id: "cred-front-desk",
  name: "Front desk",
  kind: "password",
  username: null,
  domain: null,
  keyPath: null,
  hasSecret: false,
  vault: { provider: "bitwarden", itemId: "item-front", itemName: "Front desk", username: "reception" },
  createdAt: 1,
  updatedAt: 1,
};
const ALL_CAPS = { describe: true, destinations: true, create: true, update: true, marker: true };
const BITWARDEN: ProviderInfo = {
  id: "bitwarden",
  name: "Bitwarden",
  state: "ready",
  account: null,
  detail: null,
  capabilities: ALL_CAPS,
};

function vaultItem(id: string, name: string, targets: VaultItem["targets"], extra: Partial<VaultItem> = {}): VaultItem {
  return { id, name, username: "reception", targets, matchesHost: false, ...extra };
}

const SRV = vaultItem("item-srv", "Server room", [{ scheme: "rdp", address: "srv01.corp.example", port: 3389 }]);

/** What `describe_vault_item` says about an ordinary item, with overrides. */
function description(item: VaultItem, extra: Partial<ItemDescription> = {}): ItemDescription {
  return {
    state: "usable",
    id: item.id,
    name: item.name,
    username: item.username,
    uris: [],
    uriCount: item.targets.length,
    targets: item.targets,
    organization: null,
    collections: [],
    folderId: null,
    readOnly: false,
    hidePasswords: false,
    hasPassword: true,
    hasTotp: false,
    passkeys: 0,
    marked: false,
    revision: "r1",
    stale: false,
    ...extra,
  };
}

let providerList: ProviderInfo[] = [BITWARDEN];
let found: VaultItem[] = [SRV];
let creds: SavedCredential[] = [];
let own: SavedUserNames | null = null;
let hostHasPassword = false;
let describeAnswer: (itemId: string) => ItemDescription = (id) => description({ ...SRV, id });

vi.mock("../lib/tauri", async (orig) => ({
  ...(await orig<typeof import("../lib/tauri")>()),
  savedUserNames: vi.fn(async () => own),
  hasSavedPassword: vi.fn(async () => hostHasPassword),
  describeVaultItem: vi.fn(async (_provider: string, itemId: string) => describeAnswer(itemId)),
  vaultDestinations: vi.fn(async () => ({ folders: [], organizations: [] })),
}));

vi.mock("../lib/savedCredentials", async (orig) => ({
  ...(await orig<typeof import("../lib/savedCredentials")>()),
  listSavedCredentials: vi.fn(async () => creds),
}));

vi.mock("../lib/secretProviders", async (orig) => ({
  ...(await orig<typeof import("../lib/secretProviders")>()),
  searchSecretProvider: vi.fn(async (_p: string, _q: string, _n?: VaultNear | null) => found),
  unlockSecretProvider: vi.fn(async () => undefined),
}));

// The providers this test says there are, without a shell to ask.
vi.mock("../lib/providerStore", async (orig) => ({
  ...(await orig<typeof import("../lib/providerStore")>()),
  cachedProviders: () => providerList,
  subscribeProviders: (listener: (p: ProviderInfo[]) => void) => {
    listener(providerList);
    return () => {};
  },
  providersChanged: () => {},
}));

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

let root: Root;
let host: HTMLDivElement;
let saves: HostSave[];
let closed: number;

beforeEach(() => {
  providerList = [BITWARDEN];
  found = [SRV];
  creds = [];
  own = null;
  hostHasPassword = false;
  describeAnswer = (id) => description({ ...SRV, id });
  saves = [];
  closed = 0;
  host = document.createElement("div");
  document.body.appendChild(host);
  root = createRoot(host);
});

afterEach(() => {
  act(() => root.unmount());
  host.remove();
});

async function flush(): Promise<void> {
  for (let i = 0; i < 5; i++) await act(async () => await Promise.resolve());
}

function savedHost(patch: Partial<HostProfile>): HostProfile {
  return { ...blankHostProfile(patch.protocol === "rdp" ? "rdp" : "vnc"), id: "h1", friendlyName: "Front PC", address: "srv01.corp.example", ...patch };
}

async function openEditor(draft: HostDraft, hosts: HostProfile[] = [], onSave?: () => Promise<void>): Promise<void> {
  await act(async () => {
    root.render(
      createElement(HostDialog, {
        draft,
        groups: [],
        tags: [],
        hosts,
        onSave: (_d: HostDraft, s: HostSave) => {
          saves.push(s);
          return onSave?.();
        },
        onClose: () => {
          closed += 1;
        },
      }),
    );
  });
  await flush();
}

function section(): HTMLElement {
  const s = document.querySelector<HTMLElement>('[data-testid="sign-in"]');
  if (!s) throw new Error("no Sign in section");
  return s;
}

function labelled(label: string): HTMLLabelElement | undefined {
  return [...document.querySelectorAll("label")].find((l) => l.textContent?.startsWith(label));
}

function field(label: string): HTMLInputElement {
  const input = labelled(label)?.querySelector("input");
  if (!input) throw new Error(`no field ${label}`);
  return input;
}

function button(text: string): HTMLButtonElement {
  const b = [...document.querySelectorAll("button")].find((x) => x.textContent?.trim() === text);
  if (!b) throw new Error(`no button ${text}`);
  return b;
}

function maybeButton(text: string): HTMLButtonElement | undefined {
  return [...document.querySelectorAll("button")].find((x) => x.textContent?.trim() === text);
}

function radio(name: string): HTMLButtonElement {
  const b = [...document.querySelectorAll<HTMLButtonElement>('[role="radio"]')].find(
    (x) => x.textContent?.trim() === name,
  );
  if (!b) throw new Error(`no ${name} choice`);
  return b;
}

function primary(): HTMLButtonElement {
  return document.querySelector<HTMLButtonElement>('button[type="submit"]')!;
}

/** Type the way a person does: React only hears a native input event. */
function type(input: HTMLInputElement, text: string): void {
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!;
  act(() => {
    setter.call(input, text);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
}

/** Search the vault the way a person does, and click the item. */
async function pick(name: string, query = "se"): Promise<void> {
  const box = document.querySelector<HTMLInputElement>('[role="combobox"]');
  if (!box) throw new Error("no item search");
  act(() => box.focus());
  if (box.value !== query) type(box, query);
  const option = await vi.waitFor(() => {
    const o = [...document.querySelectorAll<HTMLElement>('[role="option"]')].find((x) => x.textContent?.includes(name));
    if (!o) throw new Error(`no ${name} in the list`);
    return o;
  });
  act(() => option.click());
  await flush();
}

async function save(): Promise<void> {
  await act(async () => {
    primary().click();
  });
  await flush();
}

describe("Remote Desktop", () => {
  it("has one User name box and says who that signs in as", async () => {
    own = { vncUser: null, rdpUser: "alice", rdpDomain: null, sshUser: null };
    await openEditor(draftFromHost(savedHost({ protocol: "rdp", port: 3389 })));
    expect(labelled("Domain")).toBeUndefined();
    expect(field("User name").value).toBe("alice");
    expect(section().textContent).toContain("Signs in as alice, a local account on the remote computer.");
    type(field("User name"), "CORP\\bob");
    expect(section().textContent).toContain("Signs in as bob on domain CORP.");
  });

  it("opens a login saved with a separate domain folded into the box, and saves it that way", async () => {
    own = { vncUser: null, rdpUser: "alice", rdpDomain: "CORP", sshUser: null };
    await openEditor(draftFromHost(savedHost({ protocol: "rdp", port: 3389, hasPassword: true })));
    expect(field("User name").value).toBe("CORP\\alice");
    await save();
    expect(saves[0].plan).toMatchObject({ source: "host", login: { userName: "CORP\\alice", password: { action: "keep" } } });
  });

  it("says the .rdp file's domain is the one used, and [Clear] takes it away", async () => {
    own = { vncUser: null, rdpUser: "alice", rdpDomain: null, sshUser: null };
    const rdpSettings = JSON.stringify({ ...blankRdpSettings(), domain: "FILEDOM", v: 1 });
    await openEditor(draftFromHost(savedHost({ protocol: "rdp", port: 3389, rdpSettings })));
    const line = (): Element | null => document.querySelector('[data-testid="rdp-domain-line"]');
    expect(line()?.textContent).toContain("FILEDOM comes from the imported .rdp file.");
    expect(section().textContent).toContain("Signs in as alice on domain FILEDOM.");
    act(() => button("Clear").click());
    expect(line()).toBeNull();
    await save();
    expect(JSON.parse(saves[0].host.rdpSettings ?? "{}").domain ?? null).toBeNull();
  });
});

describe("how the host signs in", () => {
  it("keeps an SSH key in DeskVNC, and says so instead of offering Bitwarden", async () => {
    const sshSettings = JSON.stringify({ ...blankSshSettings(), auth: "key-file", keyPath: "/k/id", v: 1 });
    await openEditor(draftFromHost(savedHost({ protocol: "ssh", port: 22, sshSettings })));
    expect(section().textContent).toContain("DeskVNC. Key files stay on this computer.");
    expect(() => radio("Bitwarden")).toThrow();
    expect(field("Key passphrase")).toBeDefined();
  });

  it("asks an SSH agent for nothing but a user name", async () => {
    const sshSettings = JSON.stringify({ ...blankSshSettings(), auth: "agent", v: 1 });
    await openEditor(draftFromHost(savedHost({ protocol: "ssh", port: 22, sshSettings })));
    expect(field("User name")).toBeDefined();
    expect(labelled("Password")).toBeUndefined();
    expect(labelled("Keep login in")).toBeUndefined();
    expect(() => radio("Bitwarden")).toThrow();
  });

  it("says a VNC server that takes only a password asks for nothing else", async () => {
    await openEditor(draftFromHost(savedHost({ protocol: "vnc", port: 5900, securityPref: "vncauth" })));
    expect(section().textContent).toContain("This server asks for a password only.");
    expect(labelled("User name")).toBeUndefined();
    // The security type is how this host signs in, so it is in Sign in.
    expect(section().querySelector("select")?.value).toBe("vncauth");
  });

  it("offers no Keep login in without a password manager", async () => {
    providerList = [];
    await openEditor(draftFromHost(savedHost({ protocol: "rdp", port: 3389 })));
    expect(() => radio("Bitwarden")).toThrow();
    expect(field("Password")).toBeDefined();
  });
});

describe("a login kept in Bitwarden", () => {
  function linkedHost(): HostDraft {
    return draftFromHost(savedHost({ protocol: "rdp", port: 3389, credentialId: FRONT_DESK.id }));
  }

  it("unlocks in place while the item stays greyed as last seen", async () => {
    creds = [FRONT_DESK];
    providerList = [{ ...BITWARDEN, state: "locked" }];
    await openEditor(linkedHost());
    expect(document.querySelector('[data-testid="inline-unlock"]')).not.toBeNull();
    expect(field("Master password").type).toBe("password");
    const item = document.querySelector('[data-testid="vault-item-picked"]');
    expect(item?.textContent).toContain("Front desk");
    expect(item?.textContent).toContain("(as last seen)");
    expect(document.querySelectorAll('[role="dialog"]')).toHaveLength(1);
  });

  const states: [ItemState, string, string[]][] = [
    ["missing", "The Bitwarden item this host used is no longer in your vault.", ["Pick another", "Create new", "Keep in DeskVNC instead"]],
    ["in-trash", "The Bitwarden item this host used is in Bitwarden's trash.", ["Pick another", "Create new", "Keep in DeskVNC instead"]],
    ["not-a-login", "This Bitwarden item is not a login.", ["Pick another"]],
    ["archived", "This item is archived in Bitwarden. You can use it but not change it.", []],
  ];
  it.each(states)("says what is wrong with a %s item and what can be done", async (state, text, actions) => {
    creds = [FRONT_DESK];
    describeAnswer = (id) => description({ ...SRV, id, name: "Front desk" }, { state });
    await openEditor(linkedHost());
    const line = document.querySelector('[data-testid="item-state"]');
    expect(line?.textContent).toContain(text);
    expect([...(line?.querySelectorAll("button") ?? [])].map((b) => b.textContent)).toEqual(actions);
  });

  it("offers [Create new] only when Bitwarden can make an item", async () => {
    creds = [FRONT_DESK];
    providerList = [{ ...BITWARDEN, capabilities: { ...ALL_CAPS, create: false } }];
    describeAnswer = (id) => description({ ...SRV, id }, { state: "missing" });
    await openEditor(linkedHost());
    const line = document.querySelector('[data-testid="item-state"]');
    expect([...(line?.querySelectorAll("button") ?? [])].map((b) => b.textContent)).toEqual([
      "Pick another",
      "Keep in DeskVNC instead",
    ]);
  });

  it("locks the password alone when Bitwarden hides it, with nothing to click", async () => {
    creds = [FRONT_DESK];
    describeAnswer = (id) => description({ ...SRV, id }, { hidePasswords: true });
    await openEditor(linkedHost());
    const line = document.querySelector('[data-testid="item-state"]');
    expect(line?.textContent).toContain("Bitwarden hides this password from you.");
    expect(line?.querySelectorAll("button")).toHaveLength(0);
    expect(field("Password").readOnly).toBe(true);
    expect(field("User name").readOnly).toBe(false);
  });

  it("locks both boxes for a read only item and offers no [Add] for it", async () => {
    creds = [FRONT_DESK];
    describeAnswer = (id) =>
      description({ ...SRV, id, targets: [{ scheme: "rdp", address: "other.example", port: 3389 }] }, { readOnly: true });
    await openEditor(linkedHost());
    expect(document.querySelector('[data-testid="item-state"]')?.textContent).toContain(
      "You can use this item but not change it.",
    );
    expect(field("Password").readOnly).toBe(true);
    expect(field("User name").readOnly).toBe(true);
    expect(document.querySelector('[data-testid="address-match"]')?.textContent).toContain(
      "srv01.corp.example isn't one of this item's addresses.",
    );
    expect(maybeButton("Add srv01.corp.example to the item")).toBeUndefined();
  });

  it("names the organization and the collections a change reaches", async () => {
    creds = [FRONT_DESK];
    describeAnswer = (id) =>
      description({ ...SRV, id }, { organization: { id: "o1", name: "Acme" }, collections: [{ id: "c1", name: "Ops" }] });
    await openEditor(linkedHost());
    expect(section().textContent).toContain("In Acme (Ops): changes reach everyone using it.");
  });

  it("says when the item names this host on another port", async () => {
    creds = [FRONT_DESK];
    describeAnswer = (id) => description({ ...SRV, id, targets: [{ scheme: "rdp", address: "srv01.corp.example", port: 3390 }] });
    await openEditor(linkedHost());
    expect(document.querySelector('[data-testid="address-match"]')?.textContent).toContain(
      "names this host on another port.",
    );
  });
});

describe("picking an item", () => {
  function newHost(address = ""): HostDraft {
    return draftFromHost(null, { protocol: "rdp", address, port: 3389 });
  }

  it("fills an empty Address from an item with one address", async () => {
    await openEditor(newHost());
    act(() => radio("Bitwarden").click());
    await pick("Server room");
    expect(field("Address").value).toBe("srv01.corp.example");
  });

  it("asks which address to use when the item has several, and fills the one chosen", async () => {
    found = [
      vaultItem("item-two", "Two doors", [
        { scheme: "rdp", address: "a.corp.example", port: 3389 },
        { scheme: "rdp", address: "b.corp.example", port: 3390 },
      ]),
    ];
    describeAnswer = (id) => description({ ...found[0], id });
    await openEditor(newHost());
    act(() => radio("Bitwarden").click());
    await pick("Two doors", "tw");
    expect(field("Address").value).toBe("");
    expect(section().textContent).toContain("Use which address?");
    const use = [...document.querySelectorAll("button")].find((b) => b.textContent?.startsWith("Use rdp://b.corp.example"));
    expect(use).toBeDefined();
    act(() => use!.click());
    expect(field("Address").value).toBe("b.corp.example");
  });

  it("never fills the Address from an item that only has a similar name", async () => {
    found = [vaultItem("item-sim", "Server room 2", SRV.targets, { matchRank: 3 })];
    describeAnswer = (id) => description({ ...found[0], id });
    await openEditor(newHost());
    act(() => radio("Bitwarden").click());
    await pick("Server room 2");
    expect(field("Address").value).toBe("");
    expect(section().textContent).toContain("Use which address?");
    // Only a click uses it.
    act(() => [...document.querySelectorAll("button")].find((b) => b.textContent?.startsWith("Use rdp://srv01"))!.click());
    expect(field("Address").value).toBe("srv01.corp.example");
  });

  it("says the item does not name this host, and [Add] changes what Save does", async () => {
    await openEditor(newHost("10.0.0.5"));
    act(() => radio("Bitwarden").click());
    await pick("Server room");
    expect(document.querySelector('[data-testid="address-match"]')?.textContent).toContain(
      "10.0.0.5 isn't one of this item's addresses.",
    );
    const before = primary().textContent;
    act(() => button("Add 10.0.0.5 to the item").click());
    expect(section().textContent).toContain("10.0.0.5 will be added to the item when you save.");
    expect(primary().textContent).not.toBe(before);
    expect(primary().textContent).toContain("Bitwarden");
    // Undo puts it back as it was.
    act(() => button("Undo").click());
    expect(primary().textContent).toBe(before);
  });

  it("offers to create a new item only when Bitwarden can, with its rows inline", async () => {
    await openEditor(newHost("10.0.0.5"));
    act(() => radio("Bitwarden").click());
    const box = document.querySelector<HTMLInputElement>('[role="combobox"]')!;
    act(() => box.focus());
    const create = await vi.waitFor(() => {
      const o = [...document.querySelectorAll<HTMLElement>('[role="option"]')].find((x) =>
        x.textContent?.includes("Create a new item in Bitwarden"),
      );
      if (!o) throw new Error("no create row");
      return o;
    });
    act(() => create.click());
    await flush();
    expect(document.querySelector('[data-testid="create-rows"]')).not.toBeNull();
    expect(field("Item name").value).toBe("10.0.0.5");
    expect(primary().textContent).toBe("Add Host and Create Bitwarden Item");
    expect(document.querySelectorAll('[role="dialog"]')).toHaveLength(1);
  });

  it("has no create row when Bitwarden cannot make items", async () => {
    providerList = [{ ...BITWARDEN, capabilities: { ...ALL_CAPS, create: false } }];
    await openEditor(newHost("10.0.0.5"));
    act(() => radio("Bitwarden").click());
    const box = document.querySelector<HTMLInputElement>('[role="combobox"]')!;
    act(() => box.focus());
    await flush();
    expect(document.body.textContent).not.toContain("Create a new item");
  });
});

describe("where a shared login is kept", () => {
  it("says a switch to Bitwarden changes this host only, and how to move them all", async () => {
    creds = [ADMIN];
    const me = savedHost({ protocol: "rdp", port: 3389, credentialId: ADMIN.id });
    const hosts = [
      me,
      savedHost({ id: "h2", friendlyName: "B", credentialId: ADMIN.id }),
      savedHost({ id: "h3", friendlyName: "C", credentialId: ADMIN.id }),
    ];
    await openEditor(draftFromHost(me), hosts);
    act(() => radio("Bitwarden").click());
    expect(section().textContent).toContain(
      'Only this host changes. To move "Office admin" for all 3 hosts, use Change storage...',
    );
  });
});

describe("while a Save is running", () => {
  it("does not close on Escape or Cancel", async () => {
    let finish: () => void = () => {};
    const running = new Promise<void>((resolve) => {
      finish = resolve;
    });
    await openEditor(draftFromHost(null, { protocol: "rdp", address: "10.0.0.5", port: 3389 }), [], () => running);
    await act(async () => {
      primary().click();
    });
    expect(saves).toHaveLength(1);
    act(() => {
      window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }));
    });
    expect(closed).toBe(0);
    expect(button("Cancel").disabled).toBe(true);
    await act(async () => {
      finish();
      await running;
    });
    expect(button("Cancel").disabled).toBe(false);
  });

  it("keeps the editor open with the error under Sign in when the Save fails", async () => {
    await openEditor(draftFromHost(null, { protocol: "rdp", address: "10.0.0.5", port: 3389 }), [], () =>
      Promise.reject({ stage: "vault", code: "failed", message: "bw said no" }),
    );
    await save();
    expect(document.querySelector('[data-testid="sign-in-error"]')?.textContent).toContain("bw said no");
    expect(closed).toBe(0);
  });
});
