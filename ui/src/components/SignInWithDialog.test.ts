/**
 * "Sign in with..." from the Library: one write for every selected host,
 * only the logins all of them can use, and a toast that names the hosts it
 * skipped and why.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createElement, act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { blankHostProfile, type HostProfile } from "../lib/types";
import type { SavedCredential } from "../lib/savedCredentials";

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

const DEPLOY_KEY: SavedCredential = { ...OFFICE, id: "cred-key", name: "Deploy key", kind: "ssh-key", username: "deploy" };

const RECEPTION: HostProfile = { ...blankHostProfile("rdp"), id: "host-reception", friendlyName: "Reception", address: "192.0.2.20" };
const PRINTER: HostProfile = { ...blankHostProfile("rdp"), id: "host-printer", friendlyName: "Printer", address: "192.0.2.21" };

vi.mock("../state/HostsContext", () => ({
  useHosts: () => ({ hosts: [RECEPTION, PRINTER], savedCredentials: [OFFICE, DEPLOY_KEY] }),
}));

const push = vi.fn();
vi.mock("../state/ToastContext", () => ({ useToasts: () => ({ push }) }));

vi.mock("./PasswordSource", () => ({
  useProviders: () => [],
  InlineUnlock: () => null,
  VaultItemPicker: () => null,
}));

let answer: { assigned: string[]; skipped: { hostId: string; reason: string }[]; credentialId: string | null } = {
  assigned: [],
  skipped: [],
  credentialId: null,
};
const assignSignIn = vi.fn(async (_ids: string[], _login: unknown) => answer);
vi.mock("../lib/tauri", async (orig) => ({
  ...(await orig<typeof import("../lib/tauri")>()),
  assignSignIn: (ids: string[], login: unknown) => assignSignIn(ids, login),
}));

const { SignInWithDialog } = await import("./SignInWithDialog");

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

let root: Root;
let host: HTMLDivElement;
const onClose = vi.fn();

beforeEach(() => {
  push.mockClear();
  onClose.mockClear();
  assignSignIn.mockClear();
  host = document.createElement("div");
  document.body.appendChild(host);
  root = createRoot(host);
});

afterEach(() => {
  act(() => root.unmount());
  host.remove();
});

function radio(label: string): HTMLInputElement {
  const l = [...document.querySelectorAll("label")].find((x) => x.textContent?.trim().startsWith(label));
  if (!l) throw new Error(`no choice ${label}`);
  return l.querySelector("input")!;
}

function labels(): string[] {
  return [...document.querySelectorAll('[role="radiogroup"] label')].map((l) => l.textContent?.trim() ?? "");
}

async function render(ids: string[]): Promise<void> {
  await act(async () => {
    root.render(createElement(SignInWithDialog, { hostIds: ids, onClose }));
  });
}

async function save(): Promise<void> {
  await act(async () => {
    [...document.querySelectorAll("button")].find((b) => b.textContent === "Save")!.click();
  });
}

describe("Sign in with...", () => {
  it("offers only the logins every selected host can use", async () => {
    await render([RECEPTION.id, PRINTER.id]);
    expect(labels()).toEqual(["Each host's own login", "Office admin (admin, 0 hosts)"]);
  });

  it("points every selected host at the login in one write, and says how many", async () => {
    answer = { assigned: [RECEPTION.id, PRINTER.id], skipped: [], credentialId: OFFICE.id };
    await render([RECEPTION.id, PRINTER.id]);
    act(() => radio("Office admin").click());
    await save();
    expect(assignSignIn).toHaveBeenCalledTimes(1);
    expect(assignSignIn).toHaveBeenCalledWith([RECEPTION.id, PRINTER.id], { credentialId: OFFICE.id });
    expect(push).toHaveBeenCalledWith("success", "2 hosts now sign in with Office admin.");
    expect(onClose).toHaveBeenCalled();
  });

  it("puts hosts back on their own logins", async () => {
    answer = { assigned: [RECEPTION.id], skipped: [], credentialId: null };
    await render([RECEPTION.id]);
    await save();
    expect(assignSignIn).toHaveBeenCalledWith([RECEPTION.id], { credentialId: null });
    expect(push).toHaveBeenCalledWith("success", "1 host now signs in with its own login.");
  });

  it("names the hosts it skipped and why", async () => {
    answer = { assigned: [RECEPTION.id], skipped: [{ hostId: PRINTER.id, reason: "key-only" }], credentialId: OFFICE.id };
    await render([RECEPTION.id, PRINTER.id]);
    act(() => radio("Office admin").click());
    await save();
    expect(push).toHaveBeenCalledWith("warning", "1 host was skipped: Printer: signs in with a key, not a password");
  });

  it("stays open with the failure when the write is refused", async () => {
    assignSignIn.mockRejectedValueOnce("the database is busy");
    await render([RECEPTION.id]);
    await save();
    expect(onClose).not.toHaveBeenCalled();
    expect(document.querySelector('[role="alert"]')?.textContent).toBe("the database is busy");
  });
});
