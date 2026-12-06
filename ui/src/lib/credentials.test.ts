import { describe, expect, it } from "vitest";
import {
  describeLogon,
  joinDomainUser,
  logonAccount,
  logonLine,
  promptStart,
  type LogonAccount,
} from "./credentials";

describe("joinDomainUser", () => {
  it("qualifies a bare name", () => {
    expect(joinDomainUser("CORP", "alice")).toBe("CORP\\alice");
  });

  it("leaves a UPN and an already-qualified name alone", () => {
    expect(joinDomainUser("CORP", "alice@corp.com")).toBe("alice@corp.com");
    expect(joinDomainUser("CORP", "OTHER\\alice")).toBe("OTHER\\alice");
  });

  it("does nothing without a domain", () => {
    expect(joinDomainUser(null, "alice")).toBe("alice");
    expect(joinDomainUser("  ", "alice")).toBe("alice");
  });
});

describe("promptStart", () => {
  it("starts with Remember ticked when the host already has a saved password", () => {
    expect(promptStart("tester", null, true).save).toBe(true);
    expect(promptStart("tester", null, false).save).toBe(false);
    // An explicit untick in this window still wins.
    const previous = { username: "tester", domain: "", save: false };
    expect(promptStart("tester", previous, true).save).toBe(false);
  });

  it("opens the first prompt from the hint, with Remember off", () => {
    expect(promptStart("alex", null)).toEqual({ username: "alex", domain: "", save: false });
    expect(promptStart(null, undefined)).toEqual({ username: "", domain: "", save: false });
  });

  // Issue #9. The dialog unmounts when answered, so the next prompt used to
  // open with Remember unticked. Ticking it, mistyping once and then typing
  // the right password saved nothing.
  it("keeps Remember ticked for the next prompt in the same window", () => {
    const previous = { username: "mac-user", domain: null, save: true };
    expect(promptStart("mac-user", previous).save).toBe(true);
  });

  it("keeps the user name and domain typed last ahead of the hint", () => {
    const previous = { username: "alice", domain: "CORP", save: false };
    expect(promptStart("Administrator", previous)).toEqual({
      username: "alice",
      domain: "CORP",
      save: false,
    });
  });

  it("falls back to the hint when the last answer had no user name", () => {
    // A password only prompt (VNC Authentication) answers with no user name.
    const previous = { username: null, domain: null, save: true };
    expect(promptStart("alex", previous)).toEqual({ username: "alex", domain: "", save: true });
    expect(promptStart("alex", { ...previous, username: "  " }).username).toBe("alex");
  });
});

describe("logonAccount", () => {
  // The same table as the `logon_account` tests in
  // crates/rdp-auth/src/identity.rs. Change both or neither: the line under
  // the User name box must say what the connect really sends.
  const vectors: [string, string | null, string | null, LogonAccount][] = [
    ["CORP\\alice", "OTHER", "SAVED", { user: "alice", domain: "CORP", from: "userName" }],
    ["alice", "CORP", "SAVED", { user: "alice", domain: "CORP", from: "preferred" }],
    ["alice", null, "SAVED", { user: "alice", domain: "SAVED", from: "fallback" }],
    ["alice", "", "", { user: "alice", domain: "", from: "nowhere" }],
    ["alice@corp.example", "CORP", "SAVED", { user: "alice@corp.example", domain: "", from: "principal" }],
    [".\\alice", "CORP", null, { user: "alice", domain: ".", from: "userName" }],
    ["DOMAIN\\user@corp", null, null, { user: "user@corp", domain: "DOMAIN", from: "userName" }],
    ["CORP\\", null, null, { user: "", domain: "CORP", from: "userName" }],
  ];
  for (const [box, preferred, fallback, want] of vectors) {
    it(`reads ${JSON.stringify(box)} with ${preferred} then ${fallback}`, () => {
      expect(logonAccount(box, preferred, fallback)).toEqual(want);
    });
  }

  it("cuts at the first backslash, as Rust does", () => {
    // A name may hold a backslash of its own, but the logon cuts at the
    // first, and the line has to agree with the logon.
    expect(logonAccount("A\\B\\c", null, null)).toEqual({ user: "B\\c", domain: "A", from: "userName" });
  });

  it("reads a leading backslash as no prefix", () => {
    expect(logonAccount("\\alice", "CORP", null)).toEqual({ user: "alice", domain: "CORP", from: "preferred" });
  });
});

describe("describeLogon", () => {
  it("names the domain", () => {
    expect(describeLogon(logonAccount("CORP\\alice", null, null))).toBe("Signs in as alice on domain CORP.");
    expect(describeLogon(logonAccount("alice", "OTHER", null))).toBe("Signs in as alice on domain OTHER.");
  });

  it("says a principal name carries its domain", () => {
    expect(describeLogon(logonAccount("alice@corp.example", "CORP", null))).toBe(
      "Signs in as alice@corp.example. The domain is part of the name.",
    );
  });

  it("calls a dot or no domain a local account", () => {
    const local = "Signs in as alice, a local account on the remote computer.";
    expect(describeLogon(logonAccount(".\\alice", null, null))).toBe(local);
    expect(describeLogon(logonAccount("alice", null, null))).toBe(local);
  });

  it("asks for a user name when there is none", () => {
    expect(describeLogon(logonAccount("", "CORP", null))).toBe("Type a user name.");
    expect(describeLogon(logonAccount("CORP\\", null, null))).toBe("Type a user name.");
  });

  it("shows no line for SSH, where corp\\alice is a literal user", () => {
    expect(logonLine("ssh", "corp\\alice", "CORP", null)).toBeNull();
  });

  it("shows no line for VNC, which sends no domain", () => {
    expect(logonLine("vnc", "alice", "CORP", null)).toBeNull();
  });

  it("shows the line for RDP", () => {
    expect(logonLine("rdp", "alice", "CORP", null)).toBe("Signs in as alice on domain CORP.");
  });
});
