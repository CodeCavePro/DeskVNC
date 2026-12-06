/**
 * The Library's save path for the host editor: one `save_host_sign_in` for
 * the host and how it signs in, and what the editor does with each answer.
 * The editor stays open for anything that saved nothing, so what was typed
 * is not lost, and closes once the host is saved even when its password
 * could not be.
 */
import { beforeEach, describe, expect, it, vi } from "vitest";
import { blankHostProfile, type HostProfile, type SaveOutcome, type SignInError, type SignInPlan } from "../lib/types";
import type { HostSave } from "../components/HostDialog";

const saveHostSignIn = vi.fn(
  async (
    _host: HostProfile,
    _plan: SignInPlan,
    _gateway?: unknown,
    _tunnel?: unknown,
    _deleteOwn?: boolean,
  ): Promise<SaveOutcome> => ({ status: "saved", host: SAVED, credentialId: null, createdItemId: null, warnings: [] }) as SaveOutcome,
);
const invoked: string[] = [];
vi.mock("../lib/tauri", async (orig) => ({
  ...(await orig<typeof import("../lib/tauri")>()),
  saveHostSignIn: (host: HostProfile, plan: SignInPlan, gateway?: unknown, tunnel?: unknown, deleteOwn?: boolean) =>
    saveHostSignIn(host, plan, gateway, tunnel, deleteOwn),
  safeInvoke: async (cmd: string) => {
    invoked.push(cmd);
    return null;
  },
  mustInvoke: async (cmd: string) => {
    invoked.push(cmd);
    return null;
  },
}));

const { saveEditedHost } = await import("./Library");
const { draftFromHost } = await import("../components/HostDialog");

const SAVED: HostProfile = { ...blankHostProfile("rdp"), id: "host-1", friendlyName: "Reception", address: "192.0.2.20" };

function deps() {
  return {
    applySavedHost: vi.fn(),
    setHostTags: vi.fn(async () => {}),
    refresh: vi.fn(async () => {}),
    close: vi.fn(),
    push: vi.fn(),
  };
}

function save(over: Partial<HostSave> = {}): HostSave {
  return {
    host: { ...SAVED, favorite: true, online: true } as HostProfile,
    plan: { kind: "keep" } as unknown as SignInPlan,
    deleteOwnLogin: false,
    ...over,
  };
}

const draft = draftFromHost(SAVED);

beforeEach(() => {
  saveHostSignIn.mockClear();
  invoked.length = 0;
});

describe("saving the host editor", () => {
  it("saves the host and its sign in with one command and no separate password write", async () => {
    const d = deps();
    await saveEditedHost(draft, save(), d);
    expect(saveHostSignIn).toHaveBeenCalledTimes(1);
    expect(invoked).not.toContain("save_password");
    expect(invoked).not.toContain("save_ssh_passphrase");
    // UI-only fields are not the shell's to store.
    const [sent] = saveHostSignIn.mock.calls[0];
    expect("favorite" in sent).toBe(false);
    expect("online" in sent).toBe(false);
    expect(d.applySavedHost).toHaveBeenCalledWith(SAVED);
    expect(d.close).toHaveBeenCalled();
    expect(d.push).toHaveBeenCalledWith("success", "Host updated");
  });

  it("gives a new host an id of its own", async () => {
    await saveEditedHost(draft, save({ host: { ...SAVED, id: "" } }), deps());
    const [sent] = saveHostSignIn.mock.calls[0];
    expect(sent.id).not.toBe("");
  });

  it("sends the tunnel passphrase as the tunnel passphrase", async () => {
    const tunnelPassphrase = { action: "set" as const, value: "tunnel" };
    await saveEditedHost(draft, save({ tunnelPassphrase }), deps());
    expect(saveHostSignIn.mock.calls[0][3]).toEqual(tunnelPassphrase);
    expect(saveHostSignIn.mock.calls[0][2]).toBeUndefined();
  });

  it("hands a needed choice back to the editor and leaves it open", async () => {
    const needs = {
      status: "needsChoice",
      passwordDiffers: true,
      userNameDiffers: false,
      itemUserName: null,
      loginUserName: null,
    } as unknown as SaveOutcome;
    saveHostSignIn.mockResolvedValueOnce(needs);
    const d = deps();
    await expect(saveEditedHost(draft, save(), d)).resolves.toBe(needs);
    expect(d.close).not.toHaveBeenCalled();
    expect(d.applySavedHost).not.toHaveBeenCalled();
  });

  it("rethrows a vault failure so the editor stays open with it", async () => {
    const err: SignInError = { stage: "vault", code: "locked", message: "Bitwarden is locked", marker: "m-1" };
    saveHostSignIn.mockRejectedValueOnce(err);
    const d = deps();
    await expect(saveEditedHost(draft, save(), d)).rejects.toBe(err);
    expect(d.close).not.toHaveBeenCalled();
  });

  it("rethrows a keychain that was locked before anything was saved", async () => {
    const err: SignInError = { stage: "keychain", code: "store-locked", message: "The keychain is locked" };
    saveHostSignIn.mockRejectedValueOnce(err);
    const d = deps();
    await expect(saveEditedHost(draft, save(), d)).rejects.toBe(err);
    expect(d.close).not.toHaveBeenCalled();
  });

  it("rethrows a keychain refusal that came before the database step, so nothing typed is lost", async () => {
    // A new shared login's secret goes in first; a refusal there has the
    // keychain stage but saved no host.
    const err: SignInError = { stage: "keychain", code: "too-large", message: "The password is too long" };
    saveHostSignIn.mockRejectedValueOnce(err);
    const d = deps();
    await expect(saveEditedHost(draft, save(), d)).rejects.toBe(err);
    expect(d.close).not.toHaveBeenCalled();
    expect(d.refresh).not.toHaveBeenCalled();
  });

  it("closes and says so when the host was saved but its password was not", async () => {
    const err: SignInError = {
      stage: "keychain",
      code: "keychain",
      message: "The host was saved, but its password was not: access denied",
      hostSaved: true,
    };
    saveHostSignIn.mockRejectedValueOnce(err);
    const d = deps();
    await expect(saveEditedHost(draft, save(), d)).resolves.toBeUndefined();
    expect(d.refresh).toHaveBeenCalled();
    expect(d.close).toHaveBeenCalled();
    expect(d.push).toHaveBeenCalledWith("danger", err.message);
  });

  it("tells each warning as a toast", async () => {
    saveHostSignIn.mockResolvedValueOnce({
      status: "saved",
      host: SAVED,
      credentialId: null,
      createdItemId: null,
      warnings: ["keychain-parked"],
    } as unknown as SaveOutcome);
    const d = deps();
    await saveEditedHost(draft, save(), d);
    expect(d.push).toHaveBeenCalledWith("info", expect.any(String));
  });
});
