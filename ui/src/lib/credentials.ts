/**
 * Reading and joining a typed Windows logon name.
 *
 * Its own module, and a plain `.ts` one, so the rule can be tested without
 * rendering a dialog: the vitest `include` pattern is `.test.ts`, so a rule
 * that lives inside a `.tsx` component is a rule nothing can check.
 */

import { t } from "../i18n";
import type { ProtocolKind } from "./types";

/**
 * Put a domain and a user name together the way the wire wants them.
 *
 * Left alone when the name already carries a domain, and when it is a UPN.
 * An RDP server accepts a UPN as the user name with an empty domain;
 * sending `corp.com\alice` instead fails against Entra ID and against any
 * forest whose NetBIOS name is not the DNS label.
 */
export function joinDomainUser(domain: string | null, user: string): string {
  const d = domain?.trim() ?? "";
  if (!d || !user || user.includes("\\") || user.includes("@")) return user;
  return `${d}\\${user}`;
}

/** Where the domain of an RDP logon came from. Mirrors `rdp_auth::DomainFrom`. */
export type DomainFrom = "userName" | "principal" | "preferred" | "fallback" | "nowhere";

/** The account an RDP logon signs in as. Mirrors `rdp_auth::LogonAccount`. */
export interface LogonAccount {
  user: string;
  domain: string;
  from: DomainFrom;
}

/**
 * The one order for an RDP logon's domain, the TS copy of
 * `rdp_auth::logon_account` (`crates/rdp-auth/src/identity.rs`). The vector
 * table in `credentials.test.ts` is the same as the Rust one, so the line
 * under the User name box says what the connect will really send.
 *
 * A `DOMAIN\` prefix in the box wins, then `preferred` (the .rdp file's
 * domain), then `fallback`. A user principal name goes whole with an empty
 * domain whatever else is set. Empty strings count as unset.
 *
 * The box is cut at the FIRST backslash, as Rust's
 * `split_qualified_username` cuts it, not at the last: a name may contain a
 * backslash of its own, but what matters here is agreeing with the code
 * that signs in. A
 * leading backslash leaves an empty prefix, which is no prefix, as in Rust.
 * `.\alice` keeps "." as its domain; the logon itself normalises it later.
 */
export function logonAccount(userBox: string, preferred: string | null, fallback: string | null): LogonAccount {
  const cut = userBox.indexOf("\\");
  const user = cut >= 0 ? userBox.slice(cut + 1) : userBox;
  const prefix = cut >= 0 ? userBox.slice(0, cut) : "";
  if (prefix !== "") return { user, domain: prefix, from: "userName" };
  if (user.includes("@")) return { user, domain: "", from: "principal" };
  if (preferred) return { user, domain: preferred, from: "preferred" };
  if (fallback) return { user, domain: fallback, from: "fallback" };
  return { user, domain: "", from: "nowhere" };
}

/** The line under the User name box: who the connect signs in as. */
export function describeLogon(a: LogonAccount): string {
  if (a.user === "") return t("Type a user name.");
  if (a.from === "principal") return t("Signs in as {user}. The domain is part of the name.", { user: a.user });
  if (a.domain !== "" && a.domain !== ".") {
    return t("Signs in as {user} on domain {domain}.", { user: a.user, domain: a.domain });
  }
  return t("Signs in as {user}, a local account on the remote computer.", { user: a.user });
}

/**
 * The identity line for a protocol, or null when the section shows none.
 * Only RDP has a domain: an SSH name is a literal user, backslash and all,
 * and VNC sends no domain at all, so a line there would describe something
 * the connect never does.
 */
export function logonLine(
  protocol: ProtocolKind,
  userBox: string,
  preferred: string | null,
  fallback: string | null,
): string | null {
  if (protocol !== "rdp") return null;
  return describeLogon(logonAccount(userBox, preferred, fallback));
}

/**
 * What the person put into the last credential prompt in this window, minus
 * the password. Held by `useSession` so the next prompt can start from it.
 */
export interface PromptAnswer {
  username: string | null;
  domain: string | null;
  save: boolean;
}

export interface PromptStart {
  username: string;
  domain: string;
  save: boolean;
}

/**
 * What a credential prompt opens with.
 *
 * The prompt is unmounted the moment it is answered, so every later prompt
 * (a rejected password asked again, or the first prompt of a Reconnect after
 * the connection failed) used to open from nothing: the domain blank and
 * "Remember" unticked. Somebody who ticked it, mistyped once and then typed
 * the right password got nothing saved, because the second answer went out
 * as "do not remember" and revoked the first (issue #9).
 *
 * The user name the person typed last wins over the hint, which is only the
 * stored or local account name. "Remember" stays an opt in: it starts ticked
 * when this person ticked it in this window, or when they already saved a
 * password for this host. The saved one was refused or is missing, and the
 * right one typed here should replace it rather than be forgotten after this
 * connection, which is what "I have to fill in passwords again" was
 * (issue #9). The password is never carried, and there is nowhere here to
 * carry it.
 */
export function promptStart(
  usernameHint: string | null | undefined,
  previous: PromptAnswer | null | undefined,
  savedBefore = false,
): PromptStart {
  const typed = previous?.username?.trim() ? previous.username : null;
  return {
    username: typed ?? usernameHint ?? "",
    domain: previous?.domain ?? "",
    save: previous?.save ?? savedBefore,
  };
}
