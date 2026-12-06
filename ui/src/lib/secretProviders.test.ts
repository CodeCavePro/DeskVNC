import { describe, expect, it } from "vitest";
import {
  addressFromTarget,
  canUnlock,
  describeProvider,
  hostRank,
  isProviderLockedError,
  isSimilarName,
  itemAddressLabel,
  nearFor,
  normalizeAddress,
  parseVaultTarget,
  providerCaps,
  schemeFits,
  targetUri,
  vaultRefFromItem,
  type ProviderInfo,
  type VaultItem,
  type VaultTarget,
} from "./secretProviders";

function provider(patch: Partial<ProviderInfo>): ProviderInfo {
  return { id: "bitwarden", name: "Bitwarden", state: "ready", account: null, detail: null, ...patch };
}

function item(targets: VaultTarget[], patch: Partial<VaultItem> = {}): VaultItem {
  return { id: "abc", name: "Front desk", username: "reception", targets, matchesHost: false, ...patch };
}

const target = (scheme: string | null, address: string, port: number | null = null): VaultTarget => ({
  scheme,
  address,
  port,
});

describe("a picked vault item", () => {
  it("builds a vault reference from a picked item, with what the picker showed", () => {
    expect(vaultRefFromItem("bitwarden", item([target("rdp", "srv01.corp", 3389)]))).toEqual({
      provider: "bitwarden",
      itemId: "abc",
      itemName: "Front desk",
      username: "reception",
      uris: ["rdp://srv01.corp:3389"],
    });
    expect(vaultRefFromItem("bitwarden", item([], { name: "" })).itemName).toBeNull();
  });

  // Which item fills Address, and from how many usable targets, is
  // `addressMatch` in signIn.ts (its tests hold the rank 3 rule). This is
  // what one target gives.
  it("takes a port only from a target of that protocol or with no scheme", () => {
    expect(addressFromTarget(target("https", "portal.example", 8443), "rdp")).toEqual({
      address: "portal.example",
      port: null,
    });
    expect(addressFromTarget(target("ssh", "box.example", 2222), "rdp")).toEqual({
      address: "box.example",
      port: null,
    });
    expect(addressFromTarget(target(null, "box.example", 3390), "rdp")).toEqual({
      address: "box.example",
      port: 3390,
    });
    // rdps is not Remote Desktop's scheme here, as in Rust's scheme_fits.
    expect(addressFromTarget(target("rdps", "gw.example", 3391), "rdp")).toEqual({
      address: "gw.example",
      port: null,
    });
    // sftp is SSH's.
    expect(addressFromTarget(target("sftp", "files.example", 2222), "ssh")).toEqual({
      address: "files.example",
      port: 2222,
    });
    // A bare IPv6 address keeps its port when it gets one.
    expect(addressFromTarget(target("rdp", "fe80::1", 3390), "rdp")).toEqual({
      address: "fe80::1",
      port: 3390,
    });
  });

  it("reads a VNC display number in a target as the editor does", () => {
    expect(addressFromTarget(target("vnc", "lab.example", 1), "vnc")).toEqual({
      address: "lab.example",
      port: 5901,
    });
    expect(addressFromTarget(target("vnc", "lab.example", 5902), "vnc")).toEqual({
      address: "lab.example",
      port: 5902,
    });
  });

  it("gives nothing for a target that does not parse", () => {
    expect(addressFromTarget(target(null, "has space"), "rdp")).toBeNull();
  });
});

describe("hostRank", () => {
  // The same table as `rank_vectors` in crates/vnc-store/src/providers/mod.rs.
  // Change both or neither: this copy decides the editor's address line, and
  // Rust decides which items the picker lists first.
  const vectors: [string, string, number | null, string, number | null][] = [
    ["rdp://srv01.corp:3389", "srv01.corp", 3389, "rdp", 0],
    ["srv01.corp:3389", "srv01.corp", 3389, "rdp", 0],
    ["rdp://SRV01.corp.:3389", "srv01.corp", 3389, "rdp", 0],
    ["rdp://srv01.corp:3389", "srv01.corp", null, "rdp", 0],
    ["rdp://srv01.corp", "srv01.corp", 3389, "rdp", 1],
    ["srv01.corp", "srv01.corp", 3389, "rdp", 1],
    ["sftp://srv01.corp", "srv01.corp", 22, "ssh", 1],
    ["rdp://srv01", "srv01", 3389, "rdp", 1],
    ["rdp://srv01.corp:3390", "srv01.corp", 3389, "rdp", 2],
    ["https://srv01.corp/rdweb", "srv01.corp", 3389, "rdp", 2],
    ["ssh://srv01.corp:22", "srv01.corp", 3389, "rdp", 2],
    ["rdp://srv01.corp.example:3389", "srv01", 3389, "rdp", 3],
    ["rdp://srv01", "srv01.corp.example", 3389, "rdp", 3],
    ["rdp://srv01.other.example", "srv01.corp.example", 3389, "rdp", null],
    ["rdp://srv012.corp", "srv01", 3389, "rdp", null],
    ["10.0.0.5", "10.0.0.5", 3389, "rdp", 1],
    ["rdp://10.0.0.5:3389", "10", 3389, "rdp", null],
    ["rdp://10.0.0.5", "10.0.0.50", 3389, "rdp", null],
    ["rdp://10", "10.0.0.5", 3389, "rdp", null],
    ["rdp://10.0.0.5:3389", "10.corp.example", 3389, "rdp", null],
    ["rdp://[fe80::1]:3389", "fe80::1", 3389, "rdp", 0],
    ["vnc://mac.local:5900", "mac.local.", 5900, "vnc", 0],
  ];
  for (const [uri, address, port, scheme, want] of vectors) {
    it(`ranks ${uri} against ${address}:${port ?? "none"} (${scheme}) as ${want ?? "none"}`, () => {
      const t = parseVaultTarget(uri);
      expect(t).not.toBeNull();
      expect(hostRank(t!, { address, port, scheme })).toBe(want);
    });
  }

  it("reads a bracketed host address the same as a bare one", () => {
    expect(hostRank(target("rdp", "fe80::1", 3389), { address: "[fe80::1]", port: 3389, scheme: "rdp" })).toBe(0);
  });

  it("does not hold another protocol against a URI or host that names none", () => {
    expect(hostRank(target(null, "srv01.corp", 3389), { address: "srv01.corp", port: 3389, scheme: "rdp" })).toBe(0);
    expect(hostRank(target("ssh", "srv01.corp", 22), { address: "srv01.corp", port: 22 })).toBe(0);
  });
});

describe("schemeFits", () => {
  it("knows each protocol's own schemes and nothing else", () => {
    expect(schemeFits("rdp", "rdp")).toBe(true);
    expect(schemeFits("RDP", "rdp")).toBe(true);
    expect(schemeFits("ssh", "ssh")).toBe(true);
    expect(schemeFits("sftp", "ssh")).toBe(true);
    expect(schemeFits("vnc", "vnc")).toBe(true);
    for (const [scheme, protocol] of [
      ["rdps", "rdp"],
      ["https", "rdp"],
      ["vncs", "vnc"],
      ["rfb", "vnc"],
      ["ssh", "rdp"],
      ["vnc", "boundary"],
    ]) {
      expect(schemeFits(scheme, protocol)).toBe(false);
    }
  });
});

describe("parseVaultTarget", () => {
  it("reads the machine a URI names, as Rust does", () => {
    expect(parseVaultTarget(" rdp://srv01.corp:3389/path?q#f ")).toEqual(target("rdp", "srv01.corp", 3389));
    expect(parseVaultTarget("HTTPS://srv01.corp")).toEqual(target("https", "srv01.corp", null));
    expect(parseVaultTarget("srv01.corp:3390")).toEqual(target(null, "srv01.corp", 3390));
    expect(parseVaultTarget("://srv01")).toEqual(target(null, "srv01", null));
    expect(parseVaultTarget("rdp://[fe80::1]:3389")).toEqual(target("rdp", "fe80::1", 3389));
    expect(parseVaultTarget("fe80::1")).toEqual(target(null, "fe80::1", null));
  });

  it("drops a user name and password in the URI", () => {
    expect(parseVaultTarget("rdp://u:S3cret@srv01")).toEqual(target("rdp", "srv01", null));
    expect(parseVaultTarget("rdp://alice@corp@srv01:3389")).toEqual(target("rdp", "srv01", 3389));
  });

  it("names no machine for what is not one", () => {
    for (const uri of [
      "",
      "   ",
      "has space",
      "androidapp://com.example",
      "iosapp://com.example",
      "rdp://",
      "rdp://srv01:0",
      "rdp://srv01:65536",
      "rdp://srv01:",
      "rdp://srv01:x",
      "rdp://[fe80::1",
      "rdp://[fe80::1]x",
      "rdp://" + "a".repeat(600),
    ]) {
      expect(parseVaultTarget(uri)).toBeNull();
    }
  });

  it("writes a target back the way Rust renders it", () => {
    expect(targetUri(target("rdp", "srv01.corp", 3389))).toBe("rdp://srv01.corp:3389");
    expect(targetUri(target(null, "srv01.corp", null))).toBe("srv01.corp");
    expect(targetUri(target("rdp", "fe80::1", 3389))).toBe("rdp://[fe80::1]:3389");
  });

  it("normalizes an address as the store does", () => {
    expect(normalizeAddress("  SRV01.Corp.. ")).toBe("srv01.corp");
  });
});

describe("the picker row", () => {
  it("shows the address that matched the host, not simply the first", () => {
    const row = item([target("rdp", "srv01.corp", 3389), target("https", "portal.example", null)], {
      matchRank: 0,
      matchedTarget: 0,
      uriCount: 12,
    });
    expect(itemAddressLabel(row)).toBe("rdp://srv01.corp:3389 +11 more");
    expect(itemAddressLabel({ ...row, matchedTarget: 1 })).toBe("https://portal.example +11 more");
    expect(itemAddressLabel(item([target("rdp", "srv01.corp", 3389)]))).toBe("rdp://srv01.corp:3389");
    expect(itemAddressLabel(item([]))).toBeNull();
  });

  it("marks an item found only by a similar name", () => {
    expect(isSimilarName(item([], { matchRank: 3 }))).toBe(true);
    expect(isSimilarName(item([], { matchRank: 2 }))).toBe(false);
    expect(isSimilarName(item([]))).toBe(false);
  });

  it("searches for a host with its protocol, and none for Boundary", () => {
    expect(nearFor("srv01", 3389, "rdp")).toEqual({ address: "srv01", port: 3389, scheme: "rdp" });
    expect(nearFor("m-1", null, "boundary")).toEqual({ address: "m-1", port: null, scheme: null });
  });
});

describe("a provider's capabilities", () => {
  it("are all off when an older shell did not send them", () => {
    expect(providerCaps(provider({}))).toEqual({
      describe: false,
      destinations: false,
      create: false,
      update: false,
      marker: false,
    });
    expect(providerCaps(null).create).toBe(false);
    const caps = { describe: true, destinations: true, create: true, update: false, marker: true };
    expect(providerCaps(provider({ capabilities: caps }))).toEqual(caps);
  });
});

describe("what a provider's state means to the person", () => {
  it("offers Unlock only for a locked provider", () => {
    expect(canUnlock(provider({ state: "locked" }))).toBe(true);
    for (const state of ["ready", "signed-out", "not-installed", "error"] as const) {
      expect(canUnlock(provider({ state }))).toBe(false);
    }
  });

  it("names the account when there is one", () => {
    expect(describeProvider(provider({ state: "ready", account: "me@example.com" }))).toContain(
      "as me@example.com",
    );
    expect(describeProvider(provider({ state: "locked" }))).toContain("Unlock it");
  });

  it("prefers the shell's own sentence where it has one", () => {
    expect(describeProvider(provider({ state: "signed-out", detail: "Run `bw login` once." }))).toBe(
      "Run `bw login` once.",
    );
    expect(describeProvider(provider({ state: "error", detail: "boom" }))).toBe("It could not be read: boom");
  });
});

describe("small things", () => {
  it("recognises the shell's locked provider message", () => {
    // The text of `vnc_store::Error::ProviderLocked`.
    expect(isProviderLockedError("Bitwarden is locked; unlock it to use the passwords it holds")).toBe(true);
    expect(isProviderLockedError("Bitwarden: that master password was not accepted")).toBe(false);
  });
});
