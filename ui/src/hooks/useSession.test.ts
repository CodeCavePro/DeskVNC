import { act, createElement, type ReactNode } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// The shell, faked at the IPC boundary.
const calls: { cmd: string; args: Record<string, unknown> }[] = [];
// The id `connect_session` hands back.
let connectedAs = "s1";

vi.mock("@tauri-apps/api/core", () => ({
  isTauri: () => true,
  invoke: async (cmd: string, args?: Record<string, unknown>) => {
    calls.push({ cmd, args: args ?? {} });
    if (cmd === "connect_session") return { status: "connected", sessionId: connectedAs };
    return null;
  },
  Channel: class {
    onmessage: ((data: unknown) => void) | null = null;
  },
}));
vi.mock("@tauri-apps/api/event", () => ({
  listen: async () => () => {},
  emit: async () => {},
}));

const { useSession, tabNameFor, BOUNDARY_GENERIC_NAME } = await import("./useSession");
type Params = Parameters<typeof useSession>[0];
type Api = ReturnType<typeof useSession>;

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const bridge = {
  onFrame: () => {},
  onDesktopResize: () => {},
  onCursorShape: () => {},
  onCursorPosition: () => {},
  onPty: () => {},
};

let api: Api;
function Viewer({ params }: { params: Params }): ReactNode {
  api = useSession(params, bridge);
  return null;
}

let host: HTMLDivElement;
let root: Root;

beforeEach(() => {
  calls.length = 0;
  connectedAs = "s1";
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
});

afterEach(() => {
  act(() => root.unmount());
  host.remove();
});

async function flush(): Promise<void> {
  for (let i = 0; i < 8; i++) await act(async () => await Promise.resolve());
}

const adHoc: Params = {
  sessionId: "s1",
  profileId: null,
  address: "192.0.2.10",
  port: 5900,
  name: "192.0.2.10",
  protocol: "vnc",
};

const connects = (): Record<string, unknown>[] =>
  calls.filter((c) => c.cmd === "connect_session").map((c) => c.args);

describe("a session saved as a host while it is connected", () => {
  it("keeps its connection, and reconnects as the saved host", async () => {
    act(() => root.render(createElement(Viewer, { params: adHoc })));
    await flush();
    expect(connects()).toHaveLength(1);
    expect(connects()[0].profileId).toBeNull();

    // What "Add to saved hosts" does to the tab's params.
    act(() => root.render(createElement(Viewer, { params: { ...adHoc, profileId: "h1", name: "Studio" } })));
    await flush();
    expect(connects()).toHaveLength(1);
    expect(calls.some((c) => c.cmd === "disconnect_session")).toBe(false);

    // The next connect is the saved host's, so it reads its stored password.
    act(() => api.retryConnect());
    await flush();
    expect(connects()).toHaveLength(2);
    expect(connects()[1].profileId).toBe("h1");
  });
});

describe("the credential prompt's session", () => {
  const provided = (): Record<string, unknown>[] =>
    calls.filter((c) => c.cmd === "provide_credentials").map((c) => c.args);

  it("knows the id the connect handed back, so the prompt can ask which login the host uses", async () => {
    connectedAs = "shell-7";
    act(() => root.render(createElement(Viewer, { params: { ...adHoc, sessionId: null } })));
    expect(api.sessionId).toBeNull();
    await flush();
    expect(api.sessionId).toBe("shell-7");
  });

  it("sends where an accepted password goes, under that id", async () => {
    connectedAs = "shell-7";
    act(() => root.render(createElement(Viewer, { params: { ...adHoc, sessionId: null } })));
    await flush();
    act(() => api.submitCredentials("CORP\\alice", null, "pw", true, "vault"));
    await flush();
    expect(provided()).toEqual([
      { sessionId: "shell-7", username: "CORP\\alice", domain: null, password: "pw", save: true, saveTypedLogin: "vault" },
    ]);
    // What the next prompt in this window starts from; the password is not kept.
    expect(api.lastCredentialAnswer).toEqual({ username: "CORP\\alice", domain: null, save: true });
  });

  it("leaves the choice out for a caller that names none, so the shell reads save as this host", async () => {
    act(() => root.render(createElement(Viewer, { params: adHoc })));
    await flush();
    act(() => api.submitCredentials(null, null, "pw", false));
    await flush();
    expect(provided()).toHaveLength(1);
    expect("saveTypedLogin" in provided()[0]).toBe(false);
    expect(provided()[0].sessionId).toBe("s1");
  });
});

describe("the name a Boundary tab shows", () => {
  const id = "5a1e0c3d00000000000000000000000000000000000000000000000000000001";

  it("keeps a saved host's name, whatever the computer calls itself", () => {
    expect(tabNameFor("boundary", "h1", id, BOUNDARY_GENERIC_NAME)).toBeNull();
    expect(tabNameFor("boundary", "h1", id, "FRONTDESK")).toBeNull();
  });

  it("uses the name the computer says", () => {
    expect(tabNameFor("boundary", null, id, "FRONTDESK")).toBe("FRONTDESK");
    expect(tabNameFor("boundary", null, "boundary-6f1c2d3e", "Front Desk")).toBe("Front Desk");
  });

  it("names an older computer opened by machine ID after its ID", () => {
    expect(tabNameFor("boundary", null, id, BOUNDARY_GENERIC_NAME)).toBe("Boundary 5a1e0c3d");
    expect(tabNameFor("boundary", null, `${id}@192.0.2.10:5940`, BOUNDARY_GENERIC_NAME)).toBe("Boundary 5a1e0c3d");
  });

  it("keeps the generic name for an invitation to an older computer", () => {
    expect(tabNameFor("boundary", null, "boundary-6f1c2d3e", BOUNDARY_GENERIC_NAME)).toBe(BOUNDARY_GENERIC_NAME);
  });

  it("leaves other protocols to the server", () => {
    expect(tabNameFor("vnc", "h1", "192.0.2.10", "Studio")).toBe("Studio");
  });
});
