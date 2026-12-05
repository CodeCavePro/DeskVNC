/**
 * Password managers a host can take its sign in from.
 *
 * DeskVNC's own store (the system keychain, see `credentialStore.ts`) holds
 * what somebody typed into it. A provider is the other direction: the login
 * already lives in Bitwarden, and the host only says which item it is. That
 * link is the `credentialSource` blob on the profile: a provider id, an item
 * id and the item's name for display. No secret.
 *
 * The webview never sees a password from a provider either. It can list the
 * providers, unlock one, and search for an item (ids, names and user names).
 * The shell fetches the login itself when a session connects.
 */
import { mustInvoke, safeInvoke } from "./tauri";

/** Mirrors `vnc_store::ProviderState`. */
export type ProviderState =
  | "ready"
  | "locked"
  | "signed-out"
  | "not-installed"
  | "not-implemented"
  | "error";

/** Mirrors `commands::providers::ProviderInfo`. */
export interface ProviderInfo {
  id: string;
  name: string;
  state: ProviderState;
  /** The account signed in, when the provider says. */
  account: string | null;
  /** A sentence from the shell when the state alone does not say enough. */
  detail: string | null;
}

/** Mirrors `vnc_store::VaultItem`: one login, without its password. */
export interface VaultItem {
  id: string;
  name: string;
  username: string | null;
}

/** The typed form of `HostProfile.credentialSource`. */
export interface CredentialSource {
  provider: string;
  itemId: string;
  itemName: string | null;
}

/** The shell's event for a connect that needed a locked provider. */
export const SECRET_PROVIDER_LOCKED = "secret-provider-locked";
/** A window event that opens the unlock dialog for `detail.provider`. */
export const OPEN_PROVIDER_UNLOCK = "deskvnc:open-provider-unlock";

export function secretProviders(): Promise<ProviderInfo[]> {
  return safeInvoke<ProviderInfo[]>("secret_providers", undefined, []);
}

/** Throws with the provider's own sentence on a wrong master password. */
export async function unlockSecretProvider(provider: string, masterPassword: string): Promise<void> {
  await mustInvoke("unlock_secret_provider", { provider, masterPassword });
}

export async function lockSecretProvider(provider: string): Promise<void> {
  await mustInvoke("lock_secret_provider", { provider });
}

/** Logins matching `query`. Throws when the provider is locked or failed. */
export function searchSecretProvider(provider: string, query: string): Promise<VaultItem[]> {
  return mustInvoke<VaultItem[]>("search_secret_provider", { provider, query });
}

/**
 * Read the `credentialSource` column.
 *
 * `null` for a host with no link, and also for a blob this build cannot
 * read: the editor then shows the host as using DeskVNC's own store, and the
 * shell, which refuses a broken link at connect time, is what says so.
 */
export function parseCredentialSource(raw: string | null | undefined): CredentialSource | null {
  if (!raw || !raw.trim()) return null;
  try {
    const v: unknown = JSON.parse(raw);
    if (!v || typeof v !== "object") return null;
    const o = v as Record<string, unknown>;
    if (typeof o.provider !== "string" || !o.provider.trim()) return null;
    if (typeof o.itemId !== "string" || !o.itemId.trim()) return null;
    return {
      provider: o.provider,
      itemId: o.itemId,
      itemName: typeof o.itemName === "string" && o.itemName.trim() ? o.itemName : null,
    };
  } catch {
    return null;
  }
}

/** Serialize for the `credentialSource` column; `null` clears the link. */
export function serializeCredentialSource(source: CredentialSource | null): string | null {
  if (!source || !source.provider || !source.itemId) return null;
  return JSON.stringify({
    provider: source.provider,
    itemId: source.itemId,
    itemName: source.itemName,
  });
}

/** The link a picked item becomes. */
export function sourceFromItem(provider: string, item: VaultItem): CredentialSource {
  return { provider, itemId: item.id, itemName: item.name || null };
}

/** A provider this build can actually use, whatever state it is in now. */
export function isUsable(p: ProviderInfo): boolean {
  return p.state !== "not-implemented";
}

/** Whether an Unlock button makes sense for this provider right now. */
export function canUnlock(p: ProviderInfo): boolean {
  return p.state === "locked";
}

/** One plain sentence about a provider's state, for Preferences and the editor. */
export function describeProvider(p: ProviderInfo): string {
  const who = p.account ? ` as ${p.account}` : "";
  switch (p.state) {
    case "ready":
      return `Unlocked${who}. Hosts linked to it sign in without asking.`;
    case "locked":
      return `Signed in${who} and locked. Unlock it to use the passwords it holds.`;
    case "signed-out":
      return p.detail ?? "Nobody is signed in to it on this computer.";
    case "not-installed":
      return p.detail ?? "Its command line client is not installed on this computer.";
    case "not-implemented":
      return p.detail ?? "Not available in this version.";
    case "error":
      return p.detail ? `It could not be read: ${p.detail}` : "It could not be read.";
  }
}

/** How a linked item reads in the editor: its name, and who it signs in as. */
export function itemLabel(item: Pick<VaultItem, "name" | "username">): string {
  return item.username ? `${item.name} (${item.username})` : item.name;
}

/** The shell's message for a provider that needs its master password. */
export function isProviderLockedError(err: unknown): boolean {
  return /is locked; unlock it/i.test(String(err));
}
