import { describe, expect, it } from "vitest";
import {
  canUnlock,
  describeProvider,
  isProviderLockedError,
  isUsable,
  itemLabel,
  parseCredentialSource,
  serializeCredentialSource,
  sourceFromItem,
  type ProviderInfo,
} from "./secretProviders";

function provider(patch: Partial<ProviderInfo>): ProviderInfo {
  return { id: "bitwarden", name: "Bitwarden", state: "ready", account: null, detail: null, ...patch };
}

describe("the credentialSource column", () => {
  it("reads nothing as no link", () => {
    expect(parseCredentialSource(null)).toBeNull();
    expect(parseCredentialSource(undefined)).toBeNull();
    expect(parseCredentialSource("  ")).toBeNull();
    expect(parseCredentialSource("null")).toBeNull();
  });

  it("round trips a link in the shape the shell parses", () => {
    const source = { provider: "bitwarden", itemId: "abc-123", itemName: "Front desk" };
    const raw = serializeCredentialSource(source);
    // The exact keys `CredentialSource` in vnc-store deserializes.
    expect(raw).toBe('{"provider":"bitwarden","itemId":"abc-123","itemName":"Front desk"}');
    expect(parseCredentialSource(raw)).toEqual(source);
  });

  it("reads a link without a name, and refuses one without a provider or an item", () => {
    expect(parseCredentialSource('{"provider":"bitwarden","itemId":"x"}')).toEqual({
      provider: "bitwarden",
      itemId: "x",
      itemName: null,
    });
    expect(parseCredentialSource('{"provider":"","itemId":"x"}')).toBeNull();
    expect(parseCredentialSource('{"provider":"bitwarden"}')).toBeNull();
    expect(parseCredentialSource("{")).toBeNull();
    expect(parseCredentialSource('"bitwarden"')).toBeNull();
  });

  it("serializes no link as null, so the column is cleared", () => {
    expect(serializeCredentialSource(null)).toBeNull();
    expect(serializeCredentialSource({ provider: "bitwarden", itemId: "", itemName: null })).toBeNull();
  });

  it("links a picked item by id and keeps its name for display", () => {
    expect(sourceFromItem("bitwarden", { id: "abc", name: "Front desk", username: "reception" })).toEqual({
      provider: "bitwarden",
      itemId: "abc",
      itemName: "Front desk",
    });
  });
});

describe("what a provider's state means to the person", () => {
  it("offers Unlock only for a locked provider", () => {
    expect(canUnlock(provider({ state: "locked" }))).toBe(true);
    for (const state of ["ready", "signed-out", "not-installed", "not-implemented", "error"] as const) {
      expect(canUnlock(provider({ state }))).toBe(false);
    }
  });

  it("treats only a placeholder as unusable", () => {
    expect(isUsable(provider({ state: "locked" }))).toBe(true);
    expect(isUsable(provider({ state: "not-installed" }))).toBe(true);
    expect(isUsable(provider({ id: "1password", name: "1Password", state: "not-implemented" }))).toBe(false);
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
    expect(describeProvider(provider({ state: "not-implemented" }))).toBe("Not available in this version.");
  });
});

describe("small things", () => {
  it("labels an item with who it signs in as", () => {
    expect(itemLabel({ name: "Front desk", username: "reception" })).toBe("Front desk (reception)");
    expect(itemLabel({ name: "Front desk", username: null })).toBe("Front desk");
  });

  it("recognises the shell's locked provider message", () => {
    // The text of `vnc_store::Error::ProviderLocked`.
    expect(isProviderLockedError("Bitwarden is locked; unlock it to use the passwords it holds")).toBe(true);
    expect(isProviderLockedError("Bitwarden: that master password was not accepted")).toBe(false);
  });
});
