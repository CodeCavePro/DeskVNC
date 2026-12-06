/**
 * The boxes of one login: User name, with the line saying who the connect
 * signs in as, then Password, or Key file and Key passphrase.
 *
 * Shared by the host editor's Sign in section and the Logins screen, so a
 * login reads the same wherever it is edited. Which login it is and where it
 * is kept are decided around it; this only edits what is typed.
 *
 * A secret box is never filled in. It starts empty and its placeholder says
 * whether something is stored; whatever is typed goes out once with the Save
 * and nothing stored is ever read back into it.
 */
import { useEffect, useState, type ReactNode } from "react";
import { useT } from "../i18n";
import { logonLine } from "../lib/credentials";
import type { Choice, NeedsChoice, ProtocolKind } from "../lib/types";
import type { LocalKeys } from "../lib/tauri";
import { pickPrivateKeyFile, sshListLocalKeys } from "../lib/tauri";
import { MOCK_LOCAL_KEYS, useMockData } from "../lib/mock";
import { Select } from "./primitives";

/**
 * What the boxes edit. The Sign in draft and the Logins screen's edit both
 * have this shape, so either can be handed over as it is.
 */
export interface LoginFieldsValue {
  userName: string;
  userNameTouched?: boolean;
  password: string;
  passwordTouched?: boolean;
  keyPath?: string;
  passphrase?: string;
  passphraseTouched?: boolean;
}

/** How the login proves itself: a password, a key file, or an SSH agent (no secret at all). */
export type LoginMethod = "password" | "key-file" | "agent";

/** Which boxes are read only: both, or each on its own (a hidden password locks only its box). */
export type LoginReadOnly = boolean | { userName?: boolean; password?: boolean };

export function LoginFields<D extends LoginFieldsValue>({
  protocol,
  draft,
  onChange,
  readOnly = false,
  method = "password",
  userName: showUserName = protocol !== "boundary",
  passwordPlaceholder = "",
  rdpDomain = null,
  fromVault = false,
  belowUserName,
}: {
  protocol: ProtocolKind;
  draft: D;
  onChange: (d: D) => void;
  readOnly?: LoginReadOnly;
  method?: LoginMethod;
  /** Whether there is a User name box. VNC has one only for the security types that sign in with an account. */
  userName?: boolean;
  /** What the Password (or Key passphrase) box says while empty: what is stored, without showing it. */
  passwordPlaceholder?: string;
  /** The imported .rdp file's domain, which the logon prefers to none. */
  rdpDomain?: string | null;
  /** The user name is the Bitwarden item's, so the line says where it comes from. */
  fromVault?: boolean;
  /** Under the User name line: the .rdp domain line and its [Clear]. */
  belowUserName?: ReactNode;
}): ReactNode {
  const t = useT();
  const userLocked = readOnly === true || (typeof readOnly === "object" && Boolean(readOnly.userName));
  const secretLocked = readOnly === true || (typeof readOnly === "object" && Boolean(readOnly.password));

  // Only RDP has a domain, so only RDP says who the connect signs in as:
  // an SSH name is a literal user and VNC sends no domain at all.
  const line = logonLine(protocol, draft.userName, rdpDomain, null);
  const fromLine = fromVault && draft.userName !== "" ? t("From Bitwarden.") : null;
  const userHint = [line, fromLine].filter((x): x is string => Boolean(x)).join(" ") || null;

  const userPlaceholder =
    protocol === "rdp"
      ? t("CORP\\alice or alice@corp.example")
      : protocol === "ssh"
        ? t("Blank means your user on this computer.")
        : "";

  return (
    <div className="space-y-3" data-testid="login-fields">
      {showUserName ? (
        <div>
          <Field label={t("User name")} hint={userHint ?? undefined}>
            <input
              className="field"
              value={draft.userName}
              placeholder={userPlaceholder}
              readOnly={userLocked}
              aria-readonly={userLocked || undefined}
              autoComplete="off"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              onChange={(e) => onChange({ ...draft, userName: e.target.value, userNameTouched: true })}
            />
          </Field>
          {belowUserName}
        </div>
      ) : protocol === "vnc" ? (
        <p className="text-xs text-tertiary">{t("This server asks for a password only.")}</p>
      ) : null}

      {method === "key-file" ? (
        <>
          <KeyFileField
            label={t("Key file")}
            value={draft.keyPath ?? ""}
            onChange={(keyPath) => onChange({ ...draft, keyPath: keyPath ?? "" })}
          />
          <Field
            label={t("Key passphrase")}
            hint={t("Only needed if the key itself is protected. Stored in your system keychain, never in a file.")}
          >
            <input
              className="field"
              type="password"
              value={draft.passphrase ?? ""}
              placeholder={passwordPlaceholder}
              readOnly={secretLocked}
              autoComplete="off"
              onChange={(e) => onChange({ ...draft, passphrase: e.target.value, passphraseTouched: true })}
            />
          </Field>
        </>
      ) : method === "password" ? (
        <Field label={protocol === "boundary" ? t("Unattended password") : t("Password")}>
          <input
            className="field"
            type="password"
            value={draft.password}
            placeholder={passwordPlaceholder}
            readOnly={secretLocked}
            aria-readonly={secretLocked || undefined}
            autoComplete="off"
            onChange={(e) => onChange({ ...draft, password: e.target.value, passwordTouched: true })}
          />
        </Field>
      ) : null}
    </div>
  );
}

/** A labelled box with a hint or an error under it. The markup every editor field shares. */
export function Field({
  label,
  hint,
  error,
  children,
}: {
  label: string;
  hint?: string;
  error?: string | null;
  children: ReactNode;
}): ReactNode {
  return (
    <label className="block">
      <span className="mb-1 block text-xs font-medium text-secondary">{label}</span>
      {children}
      {error ? (
        <span className="mt-1 block text-xs text-danger" role="alert">
          {error}
        </span>
      ) : hint ? (
        <span className="mt-1 block text-xs text-tertiary">{hint}</span>
      ) : null}
    </label>
  );
}

/** The key picker's "pick a file" entry; never a path. */
const BROWSE = "__browse__";

/**
 * Pick a private key the way people actually have them.
 *
 * A free-text path box alone asked the user to remember a path from
 * memory, which is a fine control for somebody who knows their key is at
 * `~/.ssh/id_ed25519` and a dead end for everybody else. Almost every key on
 * a personal machine is in `~/.ssh`, so the list is nearly always the whole
 * answer; Browse is there for the key on a USB stick, and the path box for
 * the person who would rather type it anyway.
 *
 * The path field appears on its own whenever the chosen key is not one of
 * the listed ones, so a browsed or typed path is always visible and always
 * editable rather than hiding behind a select that cannot represent it.
 */
export function KeyFileField({
  value,
  onChange,
  label,
}: {
  value: string | null;
  onChange: (path: string | null) => void;
  /** "Key file" in Sign in, "Private key" in the SSH tunnel. */
  label?: string;
}): ReactNode {
  const t = useT();
  const [found, setFound] = useState<LocalKeys>({ dir: "", keys: [] });
  // Sticky once the user has gone off-list: cancelling the file dialog, or
  // typing a path by hand, must not bounce the field back to the list and
  // silently re-select somebody else's key.
  const [manual, setManual] = useState(false);
  // In a plain browser there is no Rust side to ask, so the dev server shows
  // the same three-state list the real one would, exactly as the library
  // shows mock hosts.
  const mock = useMockData();

  useEffect(() => {
    let live = true;
    void sshListLocalKeys().then((keys) => {
      if (!live) return;
      setFound(mock ? { dir: "/Users/you/.ssh", keys: MOCK_LOCAL_KEYS } : keys);
    });
    return () => {
      live = false;
    };
  }, [mock]);

  const path = value ?? "";
  const chosen = found.keys.find((k) => k.path === path) ?? null;
  const offList = path !== "" && chosen === null;
  const showPath = manual || offList || found.keys.length === 0;

  const browse = async (): Promise<void> => {
    const picked = await pickPrivateKeyFile(found.dir);
    if (picked) {
      onChange(picked);
      setManual(false);
    }
  };

  return (
    <Field
      label={label ?? t("Private key")}
      hint={
        chosen?.encrypted
          ? t("This key is protected by a passphrase. Put the passphrase in the box below and it is kept in your system keychain.")
          : found.keys.length === 0
            ? t("An OpenSSH or PuTTY (.ppk) private key on this computer.")
            : t("Keys found in your .ssh folder, or browse for one somewhere else.")
      }
    >
      <div className="space-y-2">
        {found.keys.length > 0 ? (
          <div className="flex gap-2">
            <Select
              value={offList || manual ? BROWSE : path}
              onChange={(e) => {
                const picked = e.target.value;
                if (picked === BROWSE) {
                  setManual(true);
                  void browse();
                  return;
                }
                setManual(false);
                onChange(picked || null);
              }}
            >
              <option value="">{t("Choose a key...")}</option>
              {found.keys.map((k) => (
                <option key={k.path} value={k.path}>
                  {keyLabel(k.name, k.kind, k.comment)}
                </option>
              ))}
              <option value={BROWSE}>{t("Another file...")}</option>
            </Select>
            <button type="button" className="btn-secondary shrink-0" onClick={() => void browse()}>
              {t("Browse...")}
            </button>
          </div>
        ) : null}
        {showPath ? (
          <div className="flex gap-2">
            <input
              className="field mono"
              value={path}
              placeholder={t("~/.ssh/id_ed25519")}
              spellCheck={false}
              autoCapitalize="none"
              autoCorrect="off"
              aria-label={t("Private key path")}
              onChange={(e) => {
                setManual(true);
                onChange(e.target.value || null);
              }}
            />
            {found.keys.length > 0 ? null : (
              <button type="button" className="btn-secondary shrink-0" onClick={() => void browse()}>
                {t("Browse...")}
              </button>
            )}
          </div>
        ) : null}
      </div>
    </Field>
  );
}

/** `id_ed25519 (ed25519, me@laptop)`: the file name, then whatever else there
 *  is to tell two generated names apart. */
function keyLabel(name: string, kind: string, comment: string | null): string {
  const extra = [kind, comment].filter((part) => part && part.length > 0);
  return extra.length > 0 ? `${name}  (${extra.join(", ")})` : name;
}

/**
 * The questions a move into an existing item asks when Rust found a
 * difference (`needsChoice`): which password and which user name the item
 * keeps. One component for the host editor and the Logins screen, so a move
 * asks the same questions wherever it starts.
 */
export function MoveChoices({
  needsChoice,
  passwordChoice,
  userNameChoice,
  onPassword,
  onUserName,
}: {
  needsChoice: NeedsChoice | null;
  passwordChoice: Choice | null;
  userNameChoice: Choice | null;
  onPassword: (c: Choice) => void;
  onUserName: (c: Choice) => void;
}): ReactNode {
  const t = useT();
  if (!needsChoice) return null;
  return (
    <>
      {needsChoice.passwordDiffers ? (
        <ChoiceRow
          name="password-choice"
          text={t("The item's password differs from the one DeskVNC keeps.")}
          value={passwordChoice}
          options={[
            { value: "keepItem", label: t("Keep the item's password") },
            { value: "replaceWithDeskvnc", label: t("Replace it with DeskVNC's") },
          ]}
          onChange={onPassword}
        />
      ) : null}
      {needsChoice.userNameDiffers ? (
        <ChoiceRow
          name="user-name-choice"
          text={t("The item's user name is {itemUser}; DeskVNC's is {loginUser}.", {
            itemUser: needsChoice.itemUserName ?? "",
            loginUser: needsChoice.loginUserName ?? "",
          })}
          value={userNameChoice}
          options={[
            { value: "keepItem", label: t("Keep the item's user name") },
            { value: "replaceWithDeskvnc", label: t("Use DeskVNC's") },
          ]}
          onChange={onUserName}
        />
      ) : null}
    </>
  );
}

/** One difference a move found, with its two answers. */
function ChoiceRow({
  name,
  text,
  value,
  options,
  onChange,
}: {
  name: string;
  text: string;
  value: Choice | null;
  options: { value: Choice; label: string }[];
  onChange: (c: Choice) => void;
}): ReactNode {
  return (
    <fieldset className="space-y-1" data-testid={name}>
      <legend className="text-xs text-secondary">{text}</legend>
      {options.map((o) => (
        <label key={o.value} className="flex items-center gap-2 text-sm text-primary">
          <input type="radio" name={name} checked={value === o.value} onChange={() => onChange(o.value)} />
          {o.label}
        </label>
      ))}
    </fieldset>
  );
}
