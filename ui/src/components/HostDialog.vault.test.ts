/**
 * The host editor with a password manager item linked: the item wins over a
 * saved credential, a saved SSH key wins over the item, and whichever wins
 * is what the editor shows. The same order as `vnc_store::vault_link_in_effect`.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createElement, act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { HostDialog, draftFromHost, type HostDraft } from "./HostDialog";
import { blankHostProfile, type HostProfile, type ProtocolKind } from "../lib/types";
import type { SavedCredential } from "../lib/savedCredentials";
import type { ProviderInfo } from "../lib/secretProviders";

const ADMIN: SavedCredential = {
  id: "cred-admin",
  name: "Office admin",
  kind: "password",
  username: "admin",
  domain: "CORP",
  keyPath: null,
  hasSecret: true,
  createdAt: 1,
  updatedAt: 1,
};
const LAB_KEY: SavedCredential = {
  id: "cred-key",
  name: "Lab key",
  kind: "ssh-key",
  username: "ops",
  domain: null,
  keyPath: "/home/you/.ssh/id_ed25519",
  hasSecret: false,
  createdAt: 1,
  updatedAt: 1,
};
const BITWARDEN: ProviderInfo = {
  id: "bitwarden",
  name: "Bitwarden",
  state: "ready",
  account: null,
  detail: null,
};
const SOURCE = JSON.stringify({ provider: "bitwarden", itemId: "item-1", itemName: "Lab admin" });

vi.mock("../lib/tauri", async (orig) => ({
  ...(await orig<typeof import("../lib/tauri")>()),
  savedUserNames: vi.fn(async () => null),
  // A secret in the keychain as well, which the link must still win over.
  hasSavedPassword: vi.fn(async () => true),
}));

vi.mock("../lib/savedCredentials", async (orig) => ({
  ...(await orig<typeof import("../lib/savedCredentials")>()),
  listSavedCredentials: vi.fn(async () => [ADMIN, LAB_KEY]),
  saveSavedCredential: vi.fn(async (c: SavedCredential, secret: string) => ({
    saved: { ...c, hasSecret: Boolean(secret), createdAt: 5, updatedAt: 5 },
    outcome: "saved" as const,
  })),
}));

// One provider, unlocked, without a shell to ask.
vi.mock("../lib/providerStore", async (orig) => ({
  ...(await orig<typeof import("../lib/providerStore")>()),
  cachedProviders: () => [BITWARDEN],
  subscribeProviders: (listener: (p: ProviderInfo[]) => void) => {
    listener([BITWARDEN]);
    return () => {};
  },
  providersChanged: () => {},
}));

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

let root: Root;
let host: HTMLDivElement;

beforeEach(() => {
  host = document.createElement("div");
  document.body.appendChild(host);
  root = createRoot(host);
});

afterEach(() => {
  act(() => root.unmount());
  host.remove();
});

function profile(
  protocol: ProtocolKind,
  extra: Partial<HostProfile> = {},
): HostProfile {
  return {
    ...blankHostProfile(protocol),
    id: `host-${protocol}`,
    friendlyName: "Box",
    address: "192.0.2.20",
    hasPassword: true,
    credentialSource: SOURCE,
    ...extra,
  };
}

const sshWith = (auth: string): string => JSON.stringify({ v: 1, auth });

async function open(d: HostDraft, onSave: (d: HostDraft) => void = () => {}): Promise<void> {
  await act(async () => {
    root.render(createElement(HostDialog, { draft: d, groups: [], tags: [], onSave, onClose: () => {} }));
  });
  await act(async () => {
    await Promise.resolve();
  });
}

function picker(): HTMLSelectElement {
  const s = document.querySelector('select[aria-label="Credential"]');
  if (!s) throw new Error("no credential picker");
  return s as HTMLSelectElement;
}

function sourceSelect(): HTMLSelectElement {
  const s = document.querySelector('[data-testid="password-source"] select');
  if (!s) throw new Error("no Password from field");
  return s as HTMLSelectElement;
}

function choose(select: HTMLSelectElement, value: string): void {
  const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")!.set!;
  act(() => {
    setter.call(select, value);
    select.dispatchEvent(new Event("change", { bubbles: true }));
  });
}

function type(input: HTMLInputElement, text: string): void {
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!;
  act(() => {
    setter.call(input, text);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
}

function button(text: string): HTMLButtonElement {
  const b = [...document.querySelectorAll("button")].find((x) => x.textContent?.trim() === text);
  if (!b) throw new Error(`no button ${text}`);
  return b as HTMLButtonElement;
}

/** The field names on screen, exactly: "Password" is not "Password from". */
function fields(): string[] {
  return [...document.querySelectorAll("label > span:first-child")].map((s) => s.textContent ?? "");
}

const linkedItem = (): Element | null =>
  document.querySelector('[data-testid="password-source-linked"]');

async function save(): Promise<void> {
  await act(async () => {
    button("Save Changes").click();
  });
}

describe("a host linked to a password manager item in the editor", () => {
  it("starts with no keychain secret claimed, since the link is what will not ask", () => {
    expect(draftFromHost(profile("rdp")).hasPassword).toBe(false);
    expect(draftFromHost(profile("rdp")).credentialSource?.itemId).toBe("item-1");
    expect(draftFromHost(profile("rdp", { credentialSource: null })).hasPassword).toBe(true);
  });

  it("shows the item and greys out the credential picker", async () => {
    const saved: HostDraft[] = [];
    await open(draftFromHost(profile("rdp")), (d) => saved.push(d));
    expect(linkedItem()?.textContent).toContain("Lab admin");
    expect(picker().disabled).toBe(true);
    expect(document.body.textContent).toContain("wins over a saved credential");
    // The item brings its own user name and password.
    expect(fields()).not.toContain("Password");
    expect(fields()).not.toContain("User name");
    await save();
    expect(saved[0].credentialSource?.itemId).toBe("item-1");
  });

  it("keeps the item in sight over a saved password credential", async () => {
    const saved: HostDraft[] = [];
    await open(draftFromHost(profile("rdp", { credentialId: ADMIN.id })), (d) => saved.push(d));
    expect(picker().value).toBe(ADMIN.id);
    expect(picker().disabled).toBe(true);
    expect(linkedItem()?.textContent).toContain("Lab admin");
    expect(document.body.textContent).toContain("wins over a saved credential");
    expect(document.body.textContent).not.toContain("Signs in as CORP\\admin");
    await save();
    // Both are saved: the item wins at connect time, and setting it back to
    // DeskVNC's own store brings the credential back without picking it again.
    expect(saved[0].credentialId).toBe(ADMIN.id);
    expect(saved[0].credentialSource?.itemId).toBe("item-1");
  });

  it("keeps the search in sight after Change over a saved password credential", async () => {
    const saved: HostDraft[] = [];
    await open(draftFromHost(profile("rdp", { credentialId: ADMIN.id })), (d) => saved.push(d));
    act(() => button("Change").click());
    // Nothing is linked while a new item is picked, so the saved credential
    // is what a save now would use, and the picker says so.
    expect(document.querySelector('[data-testid="password-source"]')).not.toBeNull();
    expect(document.querySelector('[data-testid="password-source"] input[type="search"]')).not.toBeNull();
    expect(sourceSelect().value).toBe("bitwarden");
    expect(linkedItem()).toBeNull();
    expect(picker().disabled).toBe(false);
    await save();
    expect(saved[0].credentialId).toBe(ADMIN.id);
    expect(saved[0].credentialSource).toBeNull();
  });

  it("keeps the link when a credential made in the editor makes it apply", async () => {
    const saved: HostDraft[] = [];
    await open(draftFromHost(profile("ssh", { sshSettings: sshWith("agent") })), (d) => saved.push(d));
    // An agent sign in has no password for the item to stand in for.
    expect(document.body.textContent).toContain("Saving unlinks it.");
    choose(picker(), "__new__");
    const dialog = document.querySelector('[role="dialog"][aria-label="New Saved Credential"]');
    expect(dialog).not.toBeNull();
    type(dialog!.querySelector("input") as HTMLInputElement, "Made here");
    await act(async () => {
      button("Add Credential").click();
    });
    // A password credential makes it a password sign in, so the item wins
    // again, and the save keeps what the editor shows, although the
    // library's own list of saved credentials has not heard of this one.
    expect(picker().disabled).toBe(true);
    expect(linkedItem()).not.toBeNull();
    await save();
    expect(saved[0].credentialId).not.toBeNull();
    expect(saved[0].credentialSource?.itemId).toBe("item-1");
  });

  it("does the same for an SSH host that signs in with a password", async () => {
    await open(
      draftFromHost(profile("ssh", { sshSettings: sshWith("agent"), credentialId: ADMIN.id })),
    );
    // A password credential makes it a password sign in, so the item applies.
    expect(picker().disabled).toBe(true);
    expect(linkedItem()).not.toBeNull();
  });

  it("gives the picker back once set to Saved in DeskVNC", async () => {
    const saved: HostDraft[] = [];
    await open(draftFromHost(profile("vnc")), (d) => saved.push(d));
    choose(sourceSelect(), "");
    expect(picker().disabled).toBe(false);
    expect(linkedItem()).toBeNull();
    expect(fields()).toContain("Password");
    await save();
    expect(saved[0].credentialSource).toBeNull();
  });

  it("lets a saved SSH key win and says the save drops the item", async () => {
    const saved: HostDraft[] = [];
    await open(
      draftFromHost(profile("ssh", { sshSettings: sshWith("password"), credentialId: LAB_KEY.id })),
      (d) => saved.push(d),
    );
    expect(picker().disabled).toBe(false);
    expect(picker().value).toBe(LAB_KEY.id);
    expect(document.querySelector('[data-testid="password-source"]')).toBeNull();
    expect(document.body.textContent).toContain("Saving unlinks it.");
    await save();
    expect(saved[0].credentialSource).toBeNull();
  });

  it("says the same for an SSH host switched to a key file", async () => {
    await open(draftFromHost(profile("ssh", { sshSettings: sshWith("password") })));
    expect(linkedItem()).not.toBeNull();
    act(() => button("Key file").click());
    expect(document.querySelector('[data-testid="password-source"]')).toBeNull();
    expect(document.body.textContent).toContain("Saving unlinks it.");
    // The box is the key's passphrase now, which the vault item is not.
    expect(fields()).toContain("Key passphrase");
  });
});
