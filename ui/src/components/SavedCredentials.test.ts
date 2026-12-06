/**
 * The Logins list in Preferences: what each row says and offers, and what
 * an edit is about to do before it does it. A login kept in a password
 * manager is never copied onto its hosts, deleting it changes nothing in
 * the vault, and its password is never copied into DeskVNC when Bitwarden
 * hides it.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createElement, act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { blankHostProfile, type HostProfile, type ItemDescription } from "../lib/types";
import type { SavedCredential } from "../lib/savedCredentials";
import type { ProviderInfo } from "../lib/secretProviders";

const FRONT_DESK: SavedCredential = {
  id: "cred-front-desk",
  name: "Front desk",
  kind: "password",
  username: null,
  domain: null,
  keyPath: null,
  hasSecret: false,
  vault: { provider: "bitwarden", itemId: "item-front", itemName: "Front desk" },
  createdAt: 1,
  updatedAt: 1,
};

const OFFICE: SavedCredential = {
  id: "cred-office",
  name: "Office admin",
  kind: "password",
  username: "admin",
  domain: null,
  keyPath: null,
  hasSecret: true,
  vault: null,
  createdAt: 1,
  updatedAt: 1,
};

const RECEPTION: HostProfile = {
  ...blankHostProfile("rdp"),
  id: "host-reception",
  friendlyName: "Reception",
  address: "192.0.2.20",
  credentialId: FRONT_DESK.id,
};

const PRINTER: HostProfile = {
  ...blankHostProfile("rdp"),
  id: "host-printer",
  friendlyName: "Printer",
  address: "192.0.2.21",
  credentialId: OFFICE.id,
};

const SCANNER: HostProfile = {
  ...blankHostProfile("rdp"),
  id: "host-scanner",
  friendlyName: "Scanner",
  address: "192.0.2.22",
  credentialId: OFFICE.id,
};

function description(over: Partial<ItemDescription> = {}): ItemDescription {
  return {
    state: "usable",
    id: "item-front",
    name: "Front desk",
    username: "frontdesk",
    uris: [],
    uriCount: 0,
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
    revision: null,
    stale: false,
    ...over,
  } as ItemDescription;
}

const READY: ProviderInfo = {
  id: "bitwarden",
  name: "Bitwarden",
  state: "ready",
  account: null,
  detail: null,
  capabilities: { describe: true, destinations: true, create: true, update: true, marker: true },
};

let providers: ProviderInfo[] = [READY];
let credentials: SavedCredential[] = [FRONT_DESK];
let described: ItemDescription | null = description();

const refresh = vi.fn(async () => {});
vi.mock("../state/HostsContext", () => ({
  useHosts: () => ({ hosts: [RECEPTION, PRINTER, SCANNER], savedCredentials: credentials, refresh }),
}));

// The picker is a button that picks "Reception desk", so a re-point can be made without a vault.
vi.mock("./PasswordSource", async () => {
  const { createElement: h } = await import("react");
  return {
    useProviders: () => providers,
    InlineUnlock: () => null,
    VaultItemPicker: ({ onPick }: { onPick: (ref: unknown, item: unknown) => void }) =>
      h(
        "button",
        {
          type: "button",
          onClick: () => onPick({}, { id: "item-reception", name: "Reception desk", username: "reception", targets: [] }),
        },
        "Pick Reception desk",
      ),
  };
});

const describeVaultItem = vi.fn(async (_provider: string, _itemId: string) => described);
const copyLoginFromVault = vi.fn(async (_id: string) => ({}));
const moveLoginToVault = vi.fn(async (_input: unknown): Promise<unknown> => ({
  status: "moved",
  credentialId: OFFICE.id,
  itemId: "item-new",
  warnings: [],
}));
vi.mock("../lib/tauri", async (orig) => ({
  ...(await orig<typeof import("../lib/tauri")>()),
  describeVaultItem: (provider: string, itemId: string) => describeVaultItem(provider, itemId),
  copyLoginFromVault: (id: string) => copyLoginFromVault(id),
  moveLoginToVault: (input: unknown) => moveLoginToVault(input),
  vaultDestinations: async () => ({ organizations: [] }),
}));

const deleteSavedCredential = vi.fn(async (_id: string, _keep: boolean) => [RECEPTION.id as string]);
const saveSavedCredential = vi.fn(async (_c: SavedCredential, _changes: unknown) => ({
  saved: null,
  outcome: "saved" as const,
}));
vi.mock("../lib/savedCredentials", async (orig) => ({
  ...(await orig<typeof import("../lib/savedCredentials")>()),
  deleteSavedCredential: (id: string, keep: boolean) => deleteSavedCredential(id, keep),
  saveSavedCredential: (c: SavedCredential, changes: unknown) => saveSavedCredential(c, changes),
}));

const { SavedCredentialsSection } = await import("./SavedCredentials");

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

let root: Root;
let host: HTMLDivElement;

beforeEach(() => {
  providers = [READY];
  credentials = [FRONT_DESK];
  described = description();
  for (const m of [deleteSavedCredential, saveSavedCredential, describeVaultItem, copyLoginFromVault, moveLoginToVault]) {
    m.mockClear();
  }
  host = document.createElement("div");
  document.body.appendChild(host);
  root = createRoot(host);
});

afterEach(() => {
  act(() => root.unmount());
  host.remove();
});

function buttons(): string[] {
  return [...document.querySelectorAll("button")].map((b) => b.textContent?.trim() ?? "");
}

function button(text: string): HTMLButtonElement {
  const b = [...document.querySelectorAll("button")].find((x) => x.textContent?.trim() === text);
  if (!b) throw new Error(`no button ${text}`);
  return b as HTMLButtonElement;
}

/** A button inside the open edit panel, where a row button may share its words. */
function panelButton(text: string): HTMLButtonElement {
  const b = [...document.querySelectorAll('[data-testid="login-edit"] button')].find((x) => x.textContent?.trim() === text);
  if (!b) throw new Error(`no panel button ${text}`);
  return b as HTMLButtonElement;
}

function type(input: HTMLInputElement, text: string): void {
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!;
  act(() => {
    setter.call(input, text);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
}

function passwordBox(): HTMLInputElement {
  const box = document.querySelector<HTMLInputElement>('[data-testid="login-edit"] input[type="password"]');
  if (!box) throw new Error("no password box");
  return box;
}

function pending(): string {
  return document.querySelector('[data-testid="pending-changes"]')?.textContent ?? "";
}

async function render(): Promise<void> {
  await act(async () => {
    root.render(createElement(SavedCredentialsSection));
  });
}

describe("the Logins list", () => {
  it("says who each row signs in as, where it is kept and how many hosts use it", async () => {
    credentials = [FRONT_DESK, OFFICE];
    await render();
    expect(document.body.textContent).toContain("Logins");
    const rows = [...document.querySelectorAll('[data-testid="login-row"]')].map((r) => r.textContent ?? "");
    expect(rows[0]).toContain("frontdesk");
    expect(rows[0]).toContain("Kept in Bitwarden");
    expect(rows[0]).toContain("Used by 1 host.");
    expect(rows[1]).toContain("admin");
    expect(rows[1]).toContain("Kept in DeskVNC");
    expect(rows[1]).toContain("Used by 2 hosts.");
    // Read without a credential id, so the read does not send the list round again.
    expect(describeVaultItem).toHaveBeenCalledWith("bitwarden", "item-front");
  });

  it("offers Move for a DeskVNC password and Copy for a Bitwarden item whose password shows", async () => {
    credentials = [FRONT_DESK, OFFICE];
    await render();
    expect(buttons()).toContain("Move to Bitwarden...");
    expect(buttons()).toContain("Copy into DeskVNC");
  });

  it("offers no Copy when Bitwarden hides the item's password", async () => {
    described = description({ hidePasswords: true });
    await render();
    expect(buttons()).not.toContain("Copy into DeskVNC");
  });

  it("offers no Move when Bitwarden cannot make items", async () => {
    credentials = [OFFICE];
    providers = [{ ...READY, capabilities: { describe: true, destinations: true, create: false, update: true, marker: true } }];
    await render();
    expect(buttons()).not.toContain("Move to Bitwarden...");
  });
});

describe("editing a login", () => {
  it("says a new password reaches every host on a DeskVNC login, then sends only the change", async () => {
    credentials = [OFFICE];
    await render();
    act(() => button("Edit").click());
    expect(panelButton("Save")).toBeTruthy();
    expect(pending()).toBe("");

    type(passwordBox(), "n3w");
    expect(pending()).toContain('change the shared login "Office admin" (2 hosts).');
    expect(panelButton("Save")).toBeTruthy();

    await act(async () => {
      panelButton("Save").click();
    });
    expect(saveSavedCredential).toHaveBeenCalledTimes(1);
    const [sent, changes] = saveSavedCredential.mock.calls[0];
    expect(sent.id).toBe(OFFICE.id);
    expect(changes).toEqual({ login: { password: { action: "set", value: "n3w" } }, vaultUpdate: undefined });
    expect(refresh).toHaveBeenCalled();
  });

  it("names the Bitwarden item a new password goes to, and the button says so", async () => {
    await render();
    act(() => button("Edit").click());
    type(passwordBox(), "n3w");
    expect(pending()).toContain("Front desk");
    expect(panelButton("Save and Update Bitwarden")).toBeTruthy();

    await act(async () => {
      panelButton("Save and Update Bitwarden").click();
    });
    const [, changes] = saveSavedCredential.mock.calls[0];
    expect(changes).toMatchObject({
      login: undefined,
      vaultUpdate: { userName: null, password: { action: "set", value: "n3w" }, addHostAddress: false },
    });
  });

  it("says when a login is pointed at another item, and sends the new item with the row", async () => {
    await render();
    act(() => button("Edit").click());
    act(() => button("Pick Reception desk").click());
    expect(pending()).toContain('point "Front desk" at another Bitwarden item (1 host).');
    expect(panelButton("Save and Update Bitwarden")).toBeTruthy();
    await act(async () => {
      panelButton("Save and Update Bitwarden").click();
    });
    const [sent] = saveSavedCredential.mock.calls[0];
    expect(sent.vault).toEqual({
      provider: "bitwarden",
      itemId: "item-reception",
      itemName: "Reception desk",
      username: "reception",
    });
  });

  it("cannot be typed into while the vault is locked", async () => {
    providers = [{ ...READY, state: "locked" }];
    await render();
    act(() => button("Edit").click());
    expect(passwordBox().readOnly).toBe(true);
    expect(passwordBox().placeholder).toBe("Kept in Bitwarden. You can't change it from here.");
  });
});

describe("moving and copying", () => {
  it("lists what a move does, and moves with the button named for it", async () => {
    credentials = [OFFICE];
    await render();
    act(() => button("Move to Bitwarden...").click());
    expect(document.querySelector('[data-testid="move-panel"]')).not.toBeNull();
    expect(pending()).not.toBe("");
    await act(async () => {
      panelButton("Move to Bitwarden").click();
    });
    expect(moveLoginToVault).toHaveBeenCalledWith(
      expect.objectContaining({
        credentialId: OFFICE.id,
        provider: "bitwarden",
        target: { create: { itemName: "Office admin", destination: expect.anything() } },
      }),
    );
  });

  it("asks which password to keep when the item's differs, and moves nothing until it is answered", async () => {
    credentials = [OFFICE];
    moveLoginToVault.mockResolvedValueOnce({
      status: "needsChoice",
      passwordDiffers: true,
      userNameDiffers: false,
      itemUserName: null,
      loginUserName: null,
    });
    await render();
    act(() => button("Move to Bitwarden...").click());
    await act(async () => {
      panelButton("Move to Bitwarden").click();
    });
    expect(document.querySelector('[data-testid="password-choice"]')).not.toBeNull();
    expect(panelButton("Move to Bitwarden").disabled).toBe(true);
  });

  it("copies a Bitwarden item's password into DeskVNC and says Bitwarden is not changed", async () => {
    await render();
    act(() => button("Copy into DeskVNC").click());
    expect(pending()).toContain("Bitwarden is not changed.");
    await act(async () => {
      panelButton("Copy into DeskVNC").click();
    });
    expect(copyLoginFromVault).toHaveBeenCalledWith(FRONT_DESK.id);
  });
});

describe("deleting a saved credential kept in Bitwarden", () => {
  it("offers no keep-a-copy delete for a Bitwarden credential and says Bitwarden is untouched", async () => {
    await render();
    expect(document.body.textContent).toContain("Kept in Bitwarden");
    act(() => button("Delete").click());

    const summary = document.querySelector('[data-testid="delete-credential-summary"]')?.textContent ?? "";
    expect(summary).toContain("1 host uses it: Reception.");
    expect(summary).toContain("Nothing is removed from Bitwarden.");
    expect(summary).not.toContain("Keep a copy");
    expect(buttons()).toContain("Delete, hosts will ask");
    expect(buttons()).not.toContain("Delete, keep a copy on each host");

    await act(async () => {
      button("Delete, hosts will ask").click();
    });
    expect(deleteSavedCredential).toHaveBeenCalledWith(FRONT_DESK.id, false);
  });
});
