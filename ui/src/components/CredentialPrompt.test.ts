/**
 * The credential prompt: one User name box with the line saying who the
 * connect signs in as, and a "Save this login" choice that names what it
 * changes. Nothing shared (another host, a Bitwarden item, someone else's
 * vault) is written by default unless the person typed the login's own user
 * name and the item is theirs alone.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createElement, act } from "react";
import { createRoot, type Root } from "react-dom/client";
import type { CredentialRequest, SignInTarget, TypedLoginNotSaved } from "../lib/types";

let target: SignInTarget | null = null;
const signInTarget = vi.fn(async (_sessionId: string) => {
  if (!target) throw new Error("no such session");
  return target;
});
let notSaved: ((e: TypedLoginNotSaved) => void) | null = null;
vi.mock("../lib/tauri", async (orig) => ({
  ...(await orig<typeof import("../lib/tauri")>()),
  signInTarget: (id: string) => signInTarget(id),
  onTypedLoginNotSaved: async (handler: (e: TypedLoginNotSaved) => void) => {
    notSaved = handler;
    return () => {
      notSaved = null;
    };
  },
}));

const push = vi.fn();
vi.mock("../state/ToastContext", () => ({ useToasts: () => ({ push }) }));

const { CredentialPrompt, defaultSaveChoice, saveChoices, typedLoginNotSavedText, useTypedLoginNotSaved } = await import(
  "./CredentialPrompt"
);

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const REQUEST: CredentialRequest = {
  method: "NLA",
  kind: "username-and-password",
  attempt: 1,
  error: null,
  truncatesPassword: false,
  usernameHint: "CORP\\alice",
};

function shared(over: Partial<SignInTarget> = {}): SignInTarget {
  return {
    kind: "shared",
    credentialId: "cred-office",
    name: "Office admin",
    hostCount: 3,
    userName: "CORP\\alice",
    provider: null,
    organization: null,
    readOnly: false,
    passwordHidden: false,
    state: null,
    ...over,
  };
}

function vault(over: Partial<SignInTarget> = {}): SignInTarget {
  return { ...shared(), kind: "vault", name: "Front desk", provider: "bitwarden", state: "usable", ...over };
}

let root: Root;
let host: HTMLDivElement;
const onSubmit = vi.fn();

beforeEach(() => {
  target = null;
  notSaved = null;
  push.mockClear();
  onSubmit.mockClear();
  signInTarget.mockClear();
  host = document.createElement("div");
  document.body.appendChild(host);
  root = createRoot(host);
});

afterEach(() => {
  act(() => root.unmount());
  host.remove();
});

function type(input: HTMLInputElement, text: string): void {
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!;
  act(() => {
    setter.call(input, text);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
}

function input(name: string): HTMLInputElement {
  const el = document.querySelector<HTMLInputElement>(`input[name="${name}"]`);
  if (!el) throw new Error(`no input ${name}`);
  return el;
}

function select(): HTMLSelectElement {
  const el = document.querySelector<HTMLSelectElement>('select[name="save-typed-login"]');
  if (!el) throw new Error("no save choice");
  return el;
}

function options(): string[] {
  return [...select().options].map((o) => o.textContent ?? "");
}

function primary(): HTMLButtonElement {
  return document.querySelector<HTMLButtonElement>('button[type="submit"]')!;
}

async function render(
  sessionId: string | null = "s1",
  request: CredentialRequest = REQUEST,
  savedBefore = false,
): Promise<void> {
  await act(async () => {
    root.render(
      createElement(CredentialPrompt, {
        request,
        hostName: "Reception",
        protocol: "rdp",
        sessionId,
        savedBefore,
        onSubmit,
        onCancel: () => {},
      }),
    );
  });
}

describe("the User name box", () => {
  it("is one box, prefilled whole, with the line saying who the connect signs in as", async () => {
    await render(null);
    expect(input("username").value).toBe("CORP\\alice");
    expect(document.querySelector('input[name="domain"]')).toBeNull();
    expect(input("username").placeholder).toBe("CORP\\alice or alice@corp.example");
    expect(document.querySelector('[data-testid="logon-line"]')?.textContent).toBe("Signs in as alice on domain CORP.");
  });

  it("sends the whole box as the user name and no domain", async () => {
    await render(null);
    type(input("username"), "alice@corp.example");
    type(input("password"), "pw");
    act(() => primary().click());
    expect(onSubmit).toHaveBeenCalledWith("alice@corp.example", null, "pw", false, "none");
  });
});

describe("the save choices", () => {
  it("offers a host's own login what it always had", async () => {
    target = { ...shared(), kind: "own", name: null, credentialId: null, hostCount: 1 };
    await render();
    expect(options()).toEqual(["Don't save", "Save for this host"]);
    expect(select().value).toBe("none");
  });

  it("names a shared login and its hosts, and updates it by default when the user name is the login's", async () => {
    target = shared();
    await render();
    expect(options()).toEqual([
      "Don't save",
      'Update the shared login "Office admin" (3 hosts)',
      'Save for this host only (stops using "Office admin")',
    ]);
    expect(select().value).toBe("credential");
    expect(primary().textContent).toBe("Connect");
  });

  it("does not touch a shared login by default once the user name is changed, whatever its case", async () => {
    target = shared();
    await render();
    type(input("username"), "corp\\ALICE");
    expect(select().value).toBe("credential");
    type(input("username"), "CORP\\bob");
    expect(select().value).toBe("none");
  });

  it("updates a personal Bitwarden item by default, and the button says so", async () => {
    target = vault();
    await render();
    expect(options()).toEqual([
      "Don't save",
      'Update the Bitwarden item "Front desk" (3 hosts)',
      "Save in DeskVNC for this host only (stops using the item)",
    ]);
    expect(select().value).toBe("vault");
    expect(primary().textContent).toBe("Connect and Update Bitwarden");
    type(input("password"), "pw");
    act(() => primary().click());
    expect(onSubmit).toHaveBeenCalledWith("CORP\\alice", null, "pw", true, "vault");
  });

  it("does not write to an organization's item by default, and says who it reaches when chosen", async () => {
    target = vault({ organization: "Acme" });
    await render();
    expect(select().value).toBe("none");
    act(() => {
      select().value = "vault";
      select().dispatchEvent(new Event("change", { bubbles: true }));
    });
    expect(document.querySelector('[data-testid="organization-line"]')?.textContent).toBe(
      "In Acme: changes reach everyone using it.",
    );
  });

  it("counts an item it could not describe as an organization's", () => {
    expect(defaultSaveChoice(vault({ state: null }), false, false)).toBe("none");
    expect(defaultSaveChoice(vault(), false, true)).toBe("none");
    expect(defaultSaveChoice(vault(), false, false)).toBe("vault");
  });

  it("hides the update for a read only, archived or hidden-password item", () => {
    for (const t of [vault({ readOnly: true }), vault({ state: "archived" }), vault({ passwordHidden: true })]) {
      expect(saveChoices(t).map((c) => c.value)).toEqual(["none", "host"]);
      expect(defaultSaveChoice(t, false, false)).toBe("none");
    }
  });

  it("offers only Don't save when the session cannot say which login the host uses", async () => {
    // A host save unlinks a shared login or a Bitwarden item, so it is not
    // offered while the prompt does not know whether the host uses one.
    target = null;
    await render("s1", REQUEST, true);
    expect(signInTarget).toHaveBeenCalledWith("s1");
    expect(options()).toEqual(["Don't save"]);
    type(input("password"), "pw");
    act(() => primary().click());
    expect(onSubmit).toHaveBeenCalledWith("CORP\\alice", null, "pw", false, "none");
  });

  it("does not start on Save for this host while it is still asking, even when the host saved before", async () => {
    let answer: (t: SignInTarget) => void = () => {};
    signInTarget.mockImplementationOnce(() => new Promise<SignInTarget>((resolve) => (answer = resolve)));
    await render("s1", REQUEST, true);
    expect(options()).toEqual(["Don't save"]);
    expect(select().value).toBe("none");
    await act(async () => answer(shared()));
    expect(select().value).toBe("credential");
  });

  it("keeps a host's own choices when no session is named", async () => {
    await render(null, REQUEST, true);
    expect(signInTarget).not.toHaveBeenCalled();
    expect(options()).toEqual(["Don't save", "Save for this host"]);
    expect(select().value).toBe("host");
  });
});

describe("a typed login that could not be saved", () => {
  function Listener({ sessionId }: { sessionId: string }) {
    useTypedLoginNotSaved(sessionId);
    return null;
  }

  it("is a toast with no action, for this session only", async () => {
    await act(async () => {
      root.render(createElement(Listener, { sessionId: "s1" }));
    });
    act(() => notSaved?.({ sessionId: "s2", hostId: "h", code: "provider", message: "locked" }));
    expect(push).not.toHaveBeenCalled();
    act(() => notSaved?.({ sessionId: "s1", hostId: "h", code: "provider", message: "Bitwarden is locked" }));
    expect(push).toHaveBeenCalledTimes(1);
    expect(push.mock.calls[0]).toEqual([
      "warning",
      "Bitwarden was not updated: Bitwarden is locked. Edit the host to save the password.",
    ]);
  });

  it("passes on the event's own sentence when the host's login changed meanwhile", () => {
    expect(typedLoginNotSavedText({ code: "target-changed", message: "The host's login changed. Nothing was saved." })).toBe(
      "The host's login changed. Nothing was saved.",
    );
  });
});
