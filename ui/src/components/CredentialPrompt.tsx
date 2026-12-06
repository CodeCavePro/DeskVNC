/**
 * Interactive authentication prompt (PRD/10 §3.4).
 *
 * Raised by `session://event` `credentials-required` while the handshake is
 * PAUSED. Answering sends `provide_credentials`; dismissing sends
 * `cancel_credentials` and abandons the attempt.
 *
 * Notes that matter:
 * - The username field exists ONLY for identity-carrying methods
 *   (`kind === "username-and-password"`).
 * - One User name box, as in the host editor: `CORP\alice` stays whole and
 *   goes out with `domain: null`; the line under the box says who the
 *   connect signs in as. The shell joins an older caller's domain itself.
 * - "Save this login" is opt-in for a host's own login and defaults to
 *   "Don't save", unless this host already has a saved password
 *   (`savedBefore`): that person opted in when they saved it. For a shared
 *   login or a Bitwarden item the choice names what would change and for
 *   how many hosts (`signInTarget`), and defaults to not touching anything
 *   shared when the user name was changed or the item belongs to an
 *   organization. The choice is a *request*: the shell holds the value in
 *   memory and writes it only after the server accepts it, so a wrong
 *   password is never persisted. It carries over to the next prompt in this
 *   window, along with the user name (`previous`, see `promptStart`).
 * - The 8-character notice is a hard requirement for DES-based methods, which
 *   truncate silently, a 20-character password that "works" here would fail
 *   confusingly elsewhere.
 * - Nothing is echoed back out: this component is the only place the secret
 *   exists in JS, and it lives in state that unmounts with the dialog.
 */
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Dialog, Select } from "./primitives";
import { IconAlert, IconLock } from "./icons";
import type { CredentialRequest, ProtocolKind, SaveTypedLogin, SignInTarget, TypedLoginNotSaved } from "../lib/types";
import { promptNeedsDomain } from "../lib/types";
import { joinDomainUser, logonLine, promptStart, type PromptAnswer } from "../lib/credentials";
import { onTypedLoginNotSaved, signInTarget } from "../lib/tauri";
import { useToasts } from "../state/ToastContext";
import { t, tn, useT } from "../i18n";

/** DES truncation point for VncAuth / TLSVnc / X509Vnc. */
const VNC_PASSWORD_LIMIT = 8;

/** One "Save this login" choice: where an accepted password goes, and how it reads. */
export interface SaveChoice {
  value: SaveTypedLogin;
  label: string;
}

/** Windows user names are not case sensitive, so neither is "the user name changed". */
function sameUser(a: string, b: string): boolean {
  return a.trim().toLowerCase() === b.trim().toLowerCase();
}

/**
 * Whether the vault item counts as an organization's. One that could not be
 * described (locked, or the read failed) counts too: not knowing who else
 * uses an item is no reason to write to it by default.
 */
function organizationItem(target: SignInTarget): boolean {
  return target.organization !== null || target.state === null;
}

/**
 * The "Save this login" choices for the login the host uses (6.8). The
 * vault's update is left out when the write would be refused (read only,
 * archived), and when Bitwarden hides the password, because writing one
 * would overwrite a password the person cannot see.
 */
export function saveChoices(target: SignInTarget | null): SaveChoice[] {
  const none: SaveChoice = { value: "none", label: t("Don't save") };
  if (!target || target.kind === "own") return [none, { value: "host", label: t("Save for this host") }];
  const name = target.name ?? "";
  if (target.kind === "shared") {
    return [
      none,
      {
        value: "credential",
        label: tn(target.hostCount, 'Update the shared login "{name}" (1 host)', 'Update the shared login "{name}" ({count} hosts)', {
          name,
        }),
      },
      { value: "host", label: t('Save for this host only (stops using "{name}")', { name }) },
    ];
  }
  // An item that is gone, in the trash or not a login refuses the write as
  // surely as a read only one does.
  const canUpdate = !target.readOnly && !target.passwordHidden && (target.state === null || target.state === "usable");
  return [
    none,
    ...(canUpdate
      ? [
          {
            value: "vault" as const,
            label: tn(
              target.hostCount,
              'Update the Bitwarden item "{name}" (1 host)',
              'Update the Bitwarden item "{name}" ({count} hosts)',
              { name },
            ),
          },
        ]
      : []),
    { value: "host", label: t("Save in DeskVNC for this host only (stops using the item)") },
  ];
}

/**
 * Which choice the prompt starts on (6.8): a host's own login as it always
 * has (`savedBefore`, or the last answer); a shared login's update only
 * when the user name is the login's; a vault item's update only for a
 * personal item with the same user name. Anything else is "Don't save":
 * a password typed for one machine should not reach other hosts, or other
 * people, without being asked for.
 */
export function defaultSaveChoice(
  target: SignInTarget | null,
  ownDefault: boolean,
  userNameChanged: boolean,
): SaveTypedLogin {
  if (!target || target.kind === "own") return ownDefault ? "host" : "none";
  if (target.kind === "shared") return userNameChanged ? "none" : "credential";
  if (userNameChanged || organizationItem(target)) return "none";
  return saveChoices(target).some((c) => c.value === "vault") ? "vault" : "none";
}

/** The toast for a `typed-login-not-saved` event. It has no action: nothing retries it (decision 11.1). */
export function typedLoginNotSavedText(e: Pick<TypedLoginNotSaved, "code" | "message">): string {
  if (e.code === "target-changed") return e.message;
  return t("Bitwarden was not updated: {message}. Edit the host to save the password.", { message: e.message });
}

/**
 * Toast a password typed at this session's prompt that could not be saved.
 *
 * The event arrives after the server accepted the password, by which time
 * the prompt is gone, so this lives in the session window rather than in
 * the prompt. Every window hears the event; only the one whose session it
 * names says anything.
 */
export function useTypedLoginNotSaved(sessionId: string | null | undefined): void {
  const { push } = useToasts();
  useEffect(() => {
    if (!sessionId) return;
    let unlisten: (() => void) | undefined;
    let cancelled = false;
    void onTypedLoginNotSaved((e) => {
      if (cancelled || e?.sessionId !== sessionId) return;
      push("warning", typedLoginNotSavedText(e));
    }).then((fn) => {
      if (cancelled) fn();
      else unlisten = fn;
    });
    return () => {
      cancelled = true;
      unlisten?.();
    };
  }, [sessionId, push]);
}

export function CredentialPrompt({
  request,
  hostName,
  protocol,
  sessionId,
  previous,
  savedBefore = false,
  onSubmit,
  onCancel,
}: {
  request: CredentialRequest;
  hostName: string;
  /**
   * The session asking, for `signInTarget`: which login the host uses, so
   * the save choices can name it. Without it the prompt offers a host's own
   * choices only.
   */
  sessionId?: string | null;
  /** The last answer given in this window, so this prompt starts from it. */
  previous?: PromptAnswer | null;
  /** This host already has a saved password, so "Save this login" starts on saving it. */
  savedBefore?: boolean;
  /** Which protocol is asking. RDP is the one that takes a logon domain. */
  protocol: ProtocolKind;
  onSubmit: (
    username: string | null,
    domain: string | null,
    password: string,
    save: boolean,
    saveTypedLogin: SaveTypedLogin,
  ) => void;
  onCancel: () => void;
}): ReactNode {
  useT();
  const needsDomain = promptNeedsDomain(protocol);
  // An RDP logon is always user-first, whatever kind the request names.
  const needsUsername = needsDomain || request.kind === "username-and-password";
  // Computed once, on mount: what the person types after that is theirs.
  // One box: an older answer's separate domain is joined in front, the way
  // the shell joins it (`qualified_username`).
  const [start] = useState(() => {
    const s = promptStart(request.usernameHint, previous, savedBefore);
    return { ...s, username: joinDomainUser(s.domain || null, s.username) };
  });
  const [username, setUsername] = useState(start.username);
  const [password, setPassword] = useState("");
  const [target, setTarget] = useState<SignInTarget | null>(null);
  // Whether `signInTarget` has said which login the host uses. Until it has
  // (still asking, or it failed), "Save for this host" could unlink a shared
  // login or a Bitwarden item without the prompt ever saying so, because
  // Rust writes a host save as the host's own login. So an unknown target
  // offers "Don't save" only, the way an organization item defaults to it.
  const [targetKnown, setTargetKnown] = useState(!sessionId);
  // Until the person picks one, the choice follows the default, which
  // changes when the user name does.
  const [picked, setPicked] = useState<SaveTypedLogin | null>(null);
  const submitted = useRef(false);

  // What the host signs in with, so the choices can say what they change.
  // No secret crosses: kind, name, host count and the item's flags.
  useEffect(() => {
    if (!sessionId) return;
    let live = true;
    void signInTarget(sessionId).then(
      (got) => {
        if (!live) return;
        setTarget(got);
        setTargetKnown(true);
      },
      // An ended session: nothing is known, so "Don't save" stays the only
      // choice.
      () => undefined,
    );
    return () => {
      live = false;
    };
  }, [sessionId]);

  const choices = targetKnown ? saveChoices(target) : saveChoices(null).filter((c) => c.value === "none");
  // "Changed" is against the hint, the user name the login itself carries,
  // not against what an earlier answer in this window prefilled.
  const reference = request.usernameHint ?? target?.userName ?? "";
  const userNameChanged = needsUsername && !sameUser(username, reference);
  const fallback = targetKnown ? defaultSaveChoice(target, start.save, userNameChanged) : "none";
  const choice = picked !== null && choices.some((c) => c.value === picked) ? picked : fallback;

  // A rejected attempt re-raises the prompt with a higher `attempt`. Clear the
  // password (it was wrong) and re-arm submission, but keep what the user
  // typed for the user name and their save choice. A rejected password
  // rarely means the user name was wrong.
  useEffect(() => {
    submitted.current = false;
    setPassword("");
  }, [request.attempt]);

  const logon = needsUsername ? logonLine(protocol, username, null, null) : null;
  const retry = request.attempt > 1;
  const truncating = request.truncatesPassword && password.length > VNC_PASSWORD_LIMIT;

  const submit = (e: FormEvent): void => {
    e.preventDefault();
    if (submitted.current || password.length === 0) return;
    submitted.current = true;
    // The whole box as the user name and no domain: the shell splits a
    // `CORP\alice` at connect and writes it whole.
    onSubmit(needsUsername ? username : null, null, password, choice !== "none", choice);
  };

  return (
    <Dialog title={t("Authentication required")} onClose={onCancel} width={460}>
      {/* A <form> so Enter submits from either field for free. Escape is
          handled by Dialog and maps to Cancel. */}
      <form className="space-y-4" onSubmit={submit}>
        <div className="flex items-start gap-3">
          <span className="mt-0.5 shrink-0 text-accent">
            <IconLock size={20} />
          </span>
          <div className="min-w-0">
            <p className="text-sm text-primary">
              {/* The host name goes where the translation puts {name}, in bold. */}
              {(needsDomain
                ? t("{name} needs your Windows sign-in before it will let you in.")
                : needsUsername
                  ? t("{name} needs a user name and password before it will let you in.")
                  : t("{name} needs a password before it will let you in.")
              )
                .split("{name}")
                .map((piece, i) => (
                  <span key={i}>
                    {i > 0 ? <strong className="break-words">{hostName}</strong> : null}
                    {piece}
                  </span>
                ))}
            </p>
            <p className="mt-0.5 text-xs text-tertiary">{request.method}</p>
          </div>
        </div>

        {retry ? (
          <div
            className="flex items-start gap-2.5 rounded-md bg-danger-subtle p-3"
            role="alert"
            aria-live="assertive"
          >
            <span className="mt-0.5 shrink-0 text-danger">
              <IconAlert size={16} />
            </span>
            <p className="text-sm text-primary">
              {request.error?.trim() || t("Incorrect password. Try again.")}
              <span className="mt-0.5 block text-xs text-secondary">
                {t("Attempt {count}", { count: request.attempt })}
              </span>
            </p>
          </div>
        ) : null}

        {needsUsername ? (
          <label className="block">
            <span className="mb-1 block text-xs font-medium text-secondary">{t("User name")}</span>
            <input
              data-autofocus
              className="field"
              type="text"
              name="username"
              autoComplete="username"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              placeholder={needsDomain ? t("CORP\\alice or alice@corp.example") : undefined}
              aria-describedby={logon ? "logon-line" : undefined}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
            {logon ? (
              <span id="logon-line" className="mt-1 block text-xs text-tertiary" data-testid="logon-line">
                {logon}
              </span>
            ) : null}
          </label>
        ) : null}

        <label className="block">
          <span className="mb-1 block text-xs font-medium text-secondary">{t("Password")}</span>
          <input
            data-autofocus={needsUsername ? undefined : true}
            className="field"
            type="password"
            name="password"
            autoComplete="current-password"
            spellCheck={false}
            aria-describedby={truncating ? "vnc-truncation-warning" : undefined}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </label>

        {truncating ? (
          <p
            id="vnc-truncation-warning"
            className="flex items-start gap-2 rounded-md bg-warning-subtle p-2.5 text-xs text-primary"
            role="status"
            aria-live="polite"
          >
            <span className="mt-px shrink-0 text-warning">
              <IconAlert size={14} />
            </span>
            <span>
              {t("This server uses legacy VNC authentication, only the first {count} characters are used.", {
                count: VNC_PASSWORD_LIMIT,
              })}
            </span>
          </p>
        ) : null}

        <label className="block">
          <span className="mb-1 block text-xs font-medium text-secondary">{t("Save this login")}</span>
          <Select
            name="save-typed-login"
            value={choice}
            onChange={(e) => setPicked(e.target.value as SaveTypedLogin)}
          >
            {choices.map((c) => (
              <option key={c.value} value={c.value}>
                {c.label}
              </option>
            ))}
          </Select>
          {choice === "vault" && target?.organization ? (
            <span className="mt-1 block text-xs text-tertiary" data-testid="organization-line">
              {t("In {organization}: changes reach everyone using it.", { organization: target.organization })}
            </span>
          ) : choice === "host" || choice === "credential" ? (
            <span className="mt-1 block text-xs text-tertiary">
              {t("Stored in your system keychain, never in a file. Saved only if this password works.")}
            </span>
          ) : null}
        </label>

        <div className="flex justify-end gap-2.5 pt-1">
          <button type="button" className="btn-secondary" onClick={onCancel}>
            {t("Cancel")}
          </button>
          <button type="submit" className="btn-primary disabled:opacity-40" disabled={!password}>
            {choice === "vault" ? t("Connect and Update Bitwarden") : t("Connect")}
          </button>
        </div>
      </form>
    </Dialog>
  );
}
