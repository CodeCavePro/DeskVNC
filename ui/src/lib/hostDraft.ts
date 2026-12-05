/**
 * Decisions the host editor makes, as pure functions.
 *
 * They live here rather than inside `HostDialog.tsx` so they can be tested
 * without rendering: the vitest `include` pattern is `src/**` + `.test.ts`,
 * so nothing in a `.tsx` file is collected at all, and these are exactly the
 * rules that are easy to get subtly wrong.
 */

import {
  DEFAULT_PORT,
  hostProtocol,
  type HostProfile,
  type OsHint,
  type ProtocolKind,
  type StoredCredentials,
} from "./types";
import { parseSshSettings } from "./ssh";
import { parseCredentialSource, type CredentialSource } from "./secretProviders";
import type { SavedCredential } from "./savedCredentials";

/**
 * What the port becomes when the user switches protocol.
 *
 * > Switching protocol changes the port only when the port is still the
 * > outgoing protocol's default and the user has not deliberately set it.
 *
 * So a VNC host saved on 5900 moves to 3389 when switched, and one saved on
 * 5901 keeps 5901, which is what somebody who deliberately chose 5901
 * expects.
 */
export function portOnProtocolChange(
  from: ProtocolKind,
  to: ProtocolKind,
  port: number,
  portTouched: boolean,
): number {
  if (portTouched) return port;
  if (port === DEFAULT_PORT[from]) return DEFAULT_PORT[to];
  return port;
}

/**
 * Whether an existing host's port counts as deliberately set.
 *
 * Seeded from the saved row rather than tracked from scratch: a host already
 * on a non-default port was put there on purpose, and switching its protocol
 * must not move it. This is the rule most likely to be got wrong, which is
 * why it is one line with a test rather than a condition inside a handler.
 */
export function portWasTouched(host: HostProfile | null | undefined): boolean {
  if (!host) return false;
  return host.port !== DEFAULT_PORT[hostProtocol(host)];
}

/**
 * Whether a host can take its sign in from a password manager item.
 *
 * A vault item is a user name and a password. A Boundary computer has
 * neither, and an SSH host that signs in with a key or an agent has no
 * account password: the secret box under a key is the key's passphrase, which
 * is a different thing and stays in DeskVNC's own store. Saving a host clears a
 * link that no longer applies, so switching an SSH host from a password to a
 * key cannot leave a vault password to be offered as a passphrase.
 *
 * `sshAuth` is the sign in the host will actually use: see
 * `effectiveSshAuth`.
 */
export function vaultLinkApplies(
  protocol: ProtocolKind,
  sshAuth: string | null | undefined,
): boolean {
  if (protocol === "boundary") return false;
  if (protocol === "ssh") return sshAuth === "password";
  return true;
}

/** The parts of a saved credential that decide how an SSH host signs in. */
export type CredentialSignIn = Pick<SavedCredential, "kind" | "keyPath">;

/**
 * How an SSH host signs in once the saved credential it uses is applied: a
 * key credential with a key file makes it a key file sign in, a password
 * credential a password one, and otherwise the host's own choice stands.
 *
 * The same rule as `CredentialProfile::apply_ssh_options` in the store,
 * because the editor has to show what the connect will do. `credential` is
 * the saved credential the host uses, already checked to fit its protocol,
 * or null.
 */
export function effectiveSshAuth(
  sshAuth: string | null | undefined,
  credential: CredentialSignIn | null | undefined,
): string | null | undefined {
  if (credential?.kind === "ssh-key" && credential.keyPath?.trim()) return "key-file";
  if (credential?.kind === "password") return "password";
  return sshAuth;
}

/**
 * Whether a host signs in with its password manager item.
 *
 * The order is the shell's (`vnc_store::vault_link_in_effect`): the vault
 * item, then the saved credential, then the host's own login. The vault item
 * wins over a saved password credential, but not over a saved SSH key: a key
 * signs in with its key file, and a vault password is not its passphrase.
 */
export function vaultLinkInEffect(
  protocol: ProtocolKind,
  sshAuth: string | null | undefined,
  credential: CredentialSignIn | null | undefined,
  source: CredentialSource | null | undefined,
): boolean {
  return Boolean(source) && vaultLinkApplies(protocol, effectiveSshAuth(sshAuth, credential));
}

/**
 * The link a save writes: the editor's choice where it still applies, and
 * nothing where it no longer does (the host became a Boundary computer, an
 * SSH host signs in with a key, or its saved credential is an SSH key). A
 * link that cannot be used is cleared rather than kept out of sight.
 */
export function vaultSourceToSave(
  protocol: ProtocolKind,
  sshAuth: string | null | undefined,
  credential: CredentialSignIn | null | undefined,
  source: CredentialSource | null,
): CredentialSource | null {
  return vaultLinkInEffect(protocol, sshAuth, credential, source) ? source : null;
}

/**
 * Whether a saved host signs in with its password manager item, read from
 * the profile itself: for the library, which has no draft. `credential` is
 * the saved credential the host uses (`linkedCredential`), or null.
 */
export function hostSignsInFromVault(
  host: HostProfile,
  credential: CredentialSignIn | null | undefined,
): boolean {
  const protocol = hostProtocol(host);
  const sshAuth = protocol === "ssh" ? parseSshSettings(host.sshSettings)?.auth : undefined;
  return vaultLinkInEffect(protocol, sshAuth, credential, parseCredentialSource(host.credentialSource));
}

/**
 * Whether a VNC host's security type signs in with an account name.
 *
 * RFB is mostly password only, but not always. Apple's Screen Sharing auth
 * (types 30, 33 and 36) wants a macOS account and its password, and so do VeNCrypt's
 * `*Plain` subtypes and RA2's subtype 1. A pinned VeNCrypt or RA2 may still
 * end up asking for a password alone, which is why a blank user name keeps
 * meaning "ask me if the server wants one" rather than being required.
 *
 * Auto counts when the host is a Mac, because Auto against macOS negotiates
 * Apple auth: it is the strongest type a Mac offers that this app speaks.
 * Without this there was no way to save the account name for a Mac at all,
 * only to type it into the prompt on every connect (issue #9).
 */
export function vncTakesUsername(securityPref: string | null, osHint: OsHint): boolean {
  switch (securityPref ?? "auto") {
    case "apple-dh":
    case "apple-srp-rsa":
    case "apple-srp":
    case "vencrypt-x509":
    case "ra2":
      return true;
    case "auto":
      return osHint === "macos";
    default:
      return false;
  }
}

/**
 * The `save_password` payload for a VNC host's editor, or `null` when there
 * is nothing to write.
 *
 * Only non-empty fields are sent, the same rule as the RDP and SSH saves: an
 * empty box means "keep what is stored", and the Rust side merges.
 *
 * When the security type signs in with a user name, the password goes in the
 * `vencrypt*` pair beside it. That is the slot the connect path reads first,
 * and the one a post-connect save writes for these methods, so a password
 * typed here replaces the one a prompt saved earlier instead of sitting
 * behind it unused.
 */
export function vncCredentialPayload(
  user: string,
  password: string,
  takesUsername: boolean,
): StoredCredentials | null {
  const payload: StoredCredentials = {};
  if (takesUsername) {
    if (user.trim()) payload.vencryptUser = user.trim();
    if (password) payload.vencryptPass = password;
  } else if (password) {
    payload.vncPassword = password;
  }
  return Object.keys(payload).length > 0 ? payload : null;
}
