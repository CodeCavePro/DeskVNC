/**
 * The Logins list in Preferences > Security (issue #98): the shared logins
 * hosts sign in with, kept in DeskVNC or in a Bitwarden item. Editing one
 * here changes it for every host that uses it.
 *
 * Edit opens under its row rather than in a dialog over Preferences, and
 * says what a Save is about to do before it does it (`PendingChanges`), the
 * same rule as the host editor: nothing reaches a Bitwarden item, or the
 * other hosts on a login, without a line saying so first. The lines and the
 * button's words come from `lib/signIn.ts`, which also builds what is sent,
 * so the two cannot disagree.
 */
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { useHosts } from "../state/HostsContext";
import {
  blankSavedCredential,
  deleteSavedCredential,
  deleteSummary,
  hostsUsing,
  isInVault,
  loginUserName,
  saveSavedCredential,
  type SavedCredential,
  type SavedCredentialKind,
} from "../lib/savedCredentials";
import { providerCaps, type ProviderInfo, type VaultRef } from "../lib/secretProviders";
import { copyLoginFromVault, describeVaultItem, moveLoginToVault, vaultDestinations } from "../lib/tauri";
import {
  hostProtocol,
  isSignInError,
  type Choice,
  type Destination,
  type Destinations,
  type HostProfile,
  type ItemDescription,
  type LoginInput,
  type ProtocolKind,
} from "../lib/types";
import {
  loginsButtonLabel,
  loginsEditFor,
  loginsLoginInput,
  loginsPendingChanges,
  loginsVaultUpdate,
  myVault,
  organizationLine,
  pickFromItem,
  signInErrorText,
  warningText,
  type LoginsEdit,
} from "../lib/signIn";
import { Dialog, Select } from "./primitives";
import { Field, LoginFields, MoveChoices, type LoginFieldsValue } from "./LoginFields";
import { InlineUnlock, VaultItemPicker, useProviders } from "./PasswordSource";
import { PendingChanges } from "./PendingChanges";
import { t, tn, useT } from "../i18n";

/** The key a description is kept under: one per item, whichever rows point at it. */
function itemKey(v: Pick<VaultRef, "provider" | "itemId">): string {
  return `${v.provider}\u0000${v.itemId}`;
}

/** A failure from a write here, as a sentence. */
function errorText(err: unknown): string {
  return isSignInError(err) ? signInErrorText(err) : String(err);
}

/**
 * Which protocol the boxes are shown for. A shared password login can serve
 * VNC, RDP and SSH hosts; RDP's line (who it signs in as, domain included)
 * says the most, so it is used unless every host on the login is something
 * else.
 */
function editProtocol(c: SavedCredential, using: HostProfile[]): ProtocolKind {
  if (c.kind === "ssh-key") return "ssh";
  const protocols = using.map(hostProtocol);
  if (protocols.length === 0 || protocols.includes("rdp")) return "rdp";
  return protocols[0];
}

/** The distinct host addresses a move adds to the item, one per host using the login. */
function addressCount(using: HostProfile[]): number {
  const seen = new Set<string>();
  for (const h of using) {
    const p = hostProtocol(h);
    if (p === "boundary") continue;
    seen.add(`${p} ${h.address.trim().toLowerCase()} ${h.port}`);
  }
  return seen.size;
}

/**
 * The user a row signs in as. A vault row's is the item's: read just now
 * when the vault is open, otherwise the copy last seen, which says so.
 */
function rowUser(c: SavedCredential, desc: ItemDescription | null | undefined): string | null {
  if (!c.vault) {
    return loginUserName(c) ?? (c.kind === "ssh-key" ? (c.keyPath?.split(/[\\/]/).pop() ?? null) : null);
  }
  const user = desc ? desc.username : loginUserName(c);
  if (!user) return null;
  return desc && !desc.stale ? user : `${user} ${t("(as last seen)")}`;
}

/** The panel's own state beside the shared `LoginsEdit`. */
interface PanelState {
  edit: LoginsEdit;
  isNew: boolean;
  /** The move's password choice, which `LoginsEdit.move` does not carry. */
  passwordChoice: Choice | null;
  destination: Destination;
  /** From a create that failed after Bitwarden made the item: sent back so a retry links it. */
  marker: string | null;
}

export function SavedCredentialsSection(): ReactNode {
  useT();
  const { hosts, savedCredentials, refresh } = useHosts();
  const providers = useProviders();
  const provider: ProviderInfo | null = providers.find((p) => p.id === "bitwarden") ?? providers[0] ?? null;
  const caps = providerCaps(provider);
  const ready = provider?.state === "ready";
  const [panel, setPanel] = useState<PanelState | null>(null);
  const [deleting, setDeleting] = useState<SavedCredential | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const [descriptions, setDescriptions] = useState<Record<string, ItemDescription | null>>({});
  const [destinations, setDestinations] = useState<Destinations | null>(null);
  const list = useMemo(() => savedCredentials ?? [], [savedCredentials]);

  // What each vault row's item says about itself: its user name, and whether
  // Bitwarden hides its password, which decides [Copy into DeskVNC]. Read
  // once per item while the vault is open, and without a credential id, so
  // the read does not rewrite the row's caches and send this list round
  // again through `credentials-changed`.
  const vaultKeys = useMemo(
    () => [...new Set(list.flatMap((c) => (c.vault ? [itemKey(c.vault)] : [])))].sort(),
    [list],
  );
  const vaultKeysText = vaultKeys.join("\n");
  useEffect(() => {
    if (!ready || !caps.describe || vaultKeys.length === 0) return;
    let live = true;
    for (const key of vaultKeys) {
      if (key in descriptions) continue;
      const [providerId, itemId] = key.split("\u0000");
      void describeVaultItem(providerId, itemId).then(
        (desc) => {
          if (live) setDescriptions((prev) => ({ ...prev, [key]: desc }));
        },
        () => {
          if (live) setDescriptions((prev) => ({ ...prev, [key]: null }));
        },
      );
    }
    return () => {
      live = false;
    };
    // `descriptions` is read, not followed: a new answer must not start the reads again.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ready, caps.describe, vaultKeysText]);

  // Where a new item can go, for the move panel's "Save to".
  const moving = Boolean(panel?.edit.move);
  useEffect(() => {
    if (!moving || !ready || !caps.destinations || !provider || destinations) return;
    let live = true;
    void vaultDestinations(provider.id).then(
      (d) => {
        if (live) setDestinations(d);
      },
      () => undefined,
    );
    return () => {
      live = false;
    };
  }, [moving, ready, caps.destinations, provider, destinations]);

  const descFor = (c: SavedCredential): ItemDescription | null | undefined =>
    c.vault ? descriptions[itemKey(c.vault)] : undefined;

  const start = (edit: LoginsEdit, isNew: boolean): void => {
    setPanel({ edit, isNew, passwordChoice: null, destination: myVault(), marker: null });
    setError(null);
    setNotice(null);
  };

  const open = (c: SavedCredential, mode: "edit" | "move" | "copy"): void => {
    const using = hostsUsing(c.id, hosts);
    const edit = loginsEditFor(c, using.length);
    if (mode === "move") {
      edit.move = {
        target: "create",
        itemName: c.name,
        userNameChoice: null,
        needsChoice: null,
        addressCount: addressCount(using),
      };
    }
    if (mode === "copy") edit.copy = true;
    start(edit, false);
  };

  const setEdit = (edit: LoginsEdit): void => setPanel((p) => (p ? { ...p, edit } : p));

  const remove = async (c: SavedCredential, keepOnHosts: boolean): Promise<void> => {
    try {
      await deleteSavedCredential(c.id, keepOnHosts);
      setDeleting(null);
      setError(null);
    } catch (err) {
      setError(String(err));
    }
    await refresh();
  };

  /** The Edit panel's write: the row, and the login kept in DeskVNC or the item it points at. */
  const saveEdit = async (state: PanelState): Promise<void> => {
    const { edit } = state;
    const c = edit.credential;
    const repoint = Boolean(
      c.vault && edit.item && (edit.item.provider !== c.vault.provider || edit.item.itemId !== c.vault.itemId),
    );
    const credential: SavedCredential = {
      ...c,
      vault:
        c.vault && edit.item && repoint
          ? {
              provider: edit.item.provider,
              itemId: edit.item.itemId,
              itemName: edit.item.itemName,
              username: edit.item.username,
            }
          : (c.vault ?? null),
    };
    let login: LoginInput | undefined = loginsLoginInput(edit);
    // A key login's file goes with the login: the row Rust keeps takes its
    // path from there, not from the row sent.
    const keyPathBefore = state.isNew ? "" : (list.find((x) => x.id === c.id)?.keyPath ?? "");
    if (!c.vault && c.kind === "ssh-key" && (c.keyPath ?? "") !== keyPathBefore) {
      login = { ...(login ?? {}), keyPath: c.keyPath ?? "" };
    }
    const { outcome } = await saveSavedCredential(credential, {
      login,
      vaultUpdate: loginsVaultUpdate(edit),
    });
    if (outcome === "waiting-for-unlock") setNotice(warningText("keychain-parked"));
  };

  const save = async (): Promise<void> => {
    if (!panel || running) return;
    const { edit } = panel;
    const c = edit.credential;
    setRunning(true);
    setError(null);
    try {
      if (edit.move) {
        if (!provider) return;
        const move = edit.move;
        const result = await moveLoginToVault({
          credentialId: c.id,
          provider: provider.id,
          target:
            move.target === "create"
              ? { create: { itemName: move.itemName.trim(), destination: panel.destination } }
              : { itemId: move.target.itemId },
          passwordChoice: panel.passwordChoice,
          userNameChoice: move.userNameChoice,
          marker: panel.marker,
        });
        if (result.status === "needsChoice") {
          // Nothing was written: the choices appear, and the same button moves again.
          const { status: _status, ...needsChoice } = result;
          setEdit({ ...edit, move: { ...move, needsChoice } });
          return;
        }
        setNotice(result.warnings.map(warningText).join(" ") || null);
      } else if (edit.copy) {
        await copyLoginFromVault(c.id);
      } else {
        await saveEdit(panel);
      }
      setPanel(null);
      await refresh();
    } catch (err) {
      if (isSignInError(err) && err.marker) {
        const marker = err.marker;
        setPanel((p) => (p ? { ...p, marker } : p));
      }
      setError(errorText(err));
    } finally {
      setRunning(false);
    }
  };

  const using = deleting ? hostsUsing(deleting.id, hosts) : [];

  const editPanel = (state: PanelState): ReactNode => {
    const { edit, isNew } = state;
    const c = edit.credential;
    const desc = descFor(c);
    const protocol = editProtocol(c, hostsUsing(c.id, hosts));
    const lines = isNew ? [] : loginsPendingChanges(edit);
    const move = edit.move;
    const choicesMade =
      !move ||
      ((!move.needsChoice?.passwordDiffers || state.passwordChoice !== null) &&
        (!move.needsChoice?.userNameDiffers || move.userNameChoice !== null));
    const targetReady =
      !move ||
      (move.target === "create"
        ? move.itemName.trim() !== "" &&
          (!state.destination.organizationId || state.destination.collectionIds.length > 0)
        : move.target.itemId !== "");
    const canSave = !running && (move ? targetReady && choicesMade : edit.copy || c.name.trim() !== "");

    // The boxes edit a password, or for a key login its passphrase: the
    // shared `LoginsEdit` keeps either one in `password`.
    const fields: LoginFieldsValue = {
      userName: edit.userName,
      userNameTouched: edit.userNameTouched,
      password: edit.password,
      passwordTouched: edit.passwordTouched,
      keyPath: c.keyPath ?? "",
      passphrase: edit.password,
      passphraseTouched: edit.passwordTouched,
    };
    // A vault row is changed in the vault, so it can be typed in only while
    // the vault is open and the item lets this account change it.
    const vaultClosed = Boolean(c.vault) && (!ready || !caps.update);
    const readOnly = c.vault
      ? vaultClosed || desc?.readOnly
        ? true
        : { password: Boolean(desc?.hidePasswords) }
      : false;
    const placeholder = c.vault
      ? readOnly === true
        ? t("Kept in Bitwarden. You can't change it from here.")
        : t("Kept in Bitwarden. Type to change it there.")
      : c.hasSecret
        ? t("Saved. Type to replace it.")
        : "";
    const orgLine = organizationLine(desc ?? null);

    return (
      <form
        className="space-y-3 rounded-md border border-subtle bg-inset p-3"
        data-testid="login-edit"
        onSubmit={(e) => {
          e.preventDefault();
          void save();
        }}
      >
        {move ? (
          <div className="space-y-2" data-testid="move-panel">
            <p className="text-sm font-medium text-primary">{t("Move this login to Bitwarden")}</p>
            <label className="flex items-center gap-2 text-sm text-primary">
              <input
                type="radio"
                name="move-target"
                checked={move.target === "create"}
                onChange={() =>
                  setEdit({ ...edit, move: { ...move, target: "create", itemName: c.name, needsChoice: null } })
                }
              />
              {t("Create a new item")}
            </label>
            {move.target === "create" ? (
              <div className="space-y-2 pl-6">
                <Field label={t("Item name")}>
                  <input
                    className="field"
                    value={move.itemName}
                    onChange={(e) => setEdit({ ...edit, move: { ...move, itemName: e.target.value } })}
                  />
                </Field>
                {destinations && destinations.organizations.length > 0 ? (
                  <Field label={t("Save to")}>
                    <Select
                      value={
                        state.destination.organizationId
                          ? `${state.destination.organizationId}\u0000${state.destination.collectionIds[0] ?? ""}`
                          : ""
                      }
                      onChange={(e) => {
                        const [organizationId, collectionId] = e.target.value.split("\u0000");
                        const destination: Destination = organizationId
                          ? { organizationId, collectionIds: collectionId ? [collectionId] : [], folderId: null }
                          : myVault();
                        setPanel((p) => (p ? { ...p, destination } : p));
                      }}
                    >
                      <option value="">{t("My vault")}</option>
                      {destinations.organizations.flatMap((o) =>
                        o.collections.map((col) => (
                          <option key={`${o.id} ${col.id}`} value={`${o.id}\u0000${col.id}`}>
                            {`${o.name} / ${col.name ?? t("a collection you cannot see")}`}
                          </option>
                        )),
                      )}
                    </Select>
                  </Field>
                ) : null}
              </div>
            ) : null}
            <label className="flex items-center gap-2 text-sm text-primary">
              <input
                type="radio"
                name="move-target"
                checked={move.target !== "create"}
                onChange={() =>
                  setEdit({ ...edit, move: { ...move, target: { itemId: "" }, itemName: "", needsChoice: null } })
                }
              />
              {t("Use an item already there")}
            </label>
            {move.target !== "create" ? (
              <div className="space-y-1.5 pl-6">
                {move.target.itemId ? <p className="text-sm text-primary">{move.itemName}</p> : null}
                {ready && provider ? (
                  <VaultItemPicker
                    provider={provider.id}
                    onPick={(_ref, item) =>
                      setEdit({
                        ...edit,
                        move: { ...move, target: { itemId: item.id }, itemName: item.name, needsChoice: null },
                      })
                    }
                  />
                ) : provider ? (
                  <InlineUnlock provider={provider} />
                ) : null}
              </div>
            ) : null}
            <MoveChoices
              needsChoice={move.needsChoice}
              passwordChoice={state.passwordChoice}
              userNameChoice={move.userNameChoice}
              onPassword={(passwordChoice) => setPanel((p) => (p ? { ...p, passwordChoice } : p))}
              onUserName={(userNameChoice) => setEdit({ ...edit, move: { ...move, userNameChoice } })}
            />
          </div>
        ) : edit.copy ? null : (
          <>
            <Field label={t("Login name")}>
              <input
                className="field"
                data-autofocus
                value={c.name}
                onChange={(e) => setEdit({ ...edit, credential: { ...c, name: e.target.value } })}
              />
            </Field>
            {isNew ? (
              <Field label={t("Sign in with")}>
                <Select
                  value={c.kind}
                  onChange={(e) =>
                    setEdit({
                      ...edit,
                      credential: { ...c, kind: e.target.value as SavedCredentialKind, keyPath: null },
                    })
                  }
                >
                  <option value="password">{t("Password")}</option>
                  <option value="ssh-key">{t("Key file")}</option>
                </Select>
              </Field>
            ) : null}
            {c.vault ? (
              <div className="space-y-1.5" data-testid="login-item">
                <p className="text-sm text-primary">{edit.item?.itemName ?? c.vault.itemName ?? c.vault.itemId}</p>
                {orgLine ? <p className="text-xs text-tertiary">{orgLine}</p> : null}
                {ready && provider ? (
                  <VaultItemPicker
                    provider={provider.id}
                    onPick={(_ref, item) => setEdit({ ...edit, item: pickFromItem(provider.id, item) })}
                  />
                ) : provider ? (
                  <InlineUnlock provider={provider} />
                ) : null}
              </div>
            ) : null}
            <LoginFields
              protocol={protocol}
              draft={fields}
              readOnly={readOnly}
              method={c.kind === "ssh-key" ? "key-file" : "password"}
              userName
              passwordPlaceholder={placeholder}
              fromVault={Boolean(c.vault)}
              onChange={(f) => {
                const key = c.kind === "ssh-key";
                setEdit({
                  ...edit,
                  credential: key ? { ...c, keyPath: f.keyPath || null } : c,
                  userName: f.userName,
                  userNameTouched: Boolean(f.userNameTouched),
                  password: key ? (f.passphrase ?? "") : f.password,
                  passwordTouched: key ? Boolean(f.passphraseTouched) : Boolean(f.passwordTouched),
                });
              }}
            />
          </>
        )}
        <PendingChanges lines={lines} />
        {error ? (
          <p className="text-xs text-danger" role="alert">
            {error}
          </p>
        ) : null}
        <div className="flex justify-end gap-2">
          <button type="button" className="btn-secondary" disabled={running} onClick={() => setPanel(null)}>
            {t("Cancel")}
          </button>
          <button type="submit" className="btn-primary" disabled={!canSave}>
            {loginsButtonLabel(edit)}
          </button>
        </div>
      </form>
    );
  };

  return (
    <div>
      <p className="text-sm font-medium text-primary">{t("Logins")}</p>
      <p className="text-xs text-tertiary">
        {t(
          "A user name and password, or an SSH key, saved once and picked in any host's editor. Change it here and every host that uses it signs in with the new one.",
        )}
      </p>
      {list.length === 0 ? (
        <p className="mt-2 text-xs text-secondary">
          {t("None yet. Add one here, or share a login from a host's editor.")}
        </p>
      ) : (
        <ul className="mt-2 divide-y divide-subtle rounded-md border border-subtle" aria-label={t("Logins")}>
          {list.map((c) => {
            const n = hostsUsing(c.id, hosts).length;
            const desc = descFor(c);
            const user = rowUser(c, desc);
            // A key login stays on this computer; only a password can move.
            const canMove = !c.vault && c.kind === "password" && caps.create && provider !== null;
            // Bitwarden hiding the password is a refusal to hand it out, so
            // copying it would be the leak the hiding is there to stop.
            const canCopy = Boolean(c.vault) && desc !== undefined && desc !== null && !desc.hidePasswords;
            const editingThis = panel !== null && !panel.isNew && panel.edit.credential.id === c.id;
            return (
              <li key={c.id} className="px-3 py-2" data-testid="login-row">
                <div className="flex items-center gap-3">
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-sm text-primary">{c.name}</p>
                    <p className="flex flex-wrap gap-x-2 text-xs text-tertiary">
                      {user ? <span className="truncate">{user}</span> : null}
                      <span>{c.vault ? t("Kept in Bitwarden") : t("Kept in DeskVNC")}</span>
                      <span>{n === 0 ? t("No host uses it.") : tn(n, "Used by 1 host.", "Used by {count} hosts.")}</span>
                    </p>
                  </div>
                  <button type="button" className="btn-secondary" disabled={editingThis} onClick={() => open(c, "edit")}>
                    {t("Edit")}
                  </button>
                  {canMove ? (
                    <button type="button" className="btn-secondary" disabled={editingThis} onClick={() => open(c, "move")}>
                      {t("Move to Bitwarden...")}
                    </button>
                  ) : null}
                  {canCopy ? (
                    <button type="button" className="btn-secondary" disabled={editingThis} onClick={() => open(c, "copy")}>
                      {t("Copy into DeskVNC")}
                    </button>
                  ) : null}
                  <button type="button" className="btn-secondary" onClick={() => setDeleting(c)}>
                    {t("Delete")}
                  </button>
                </div>
                {editingThis && panel ? <div className="mt-2">{editPanel(panel)}</div> : null}
              </li>
            );
          })}
        </ul>
      )}
      {panel?.isNew ? (
        <div className="mt-2">{editPanel(panel)}</div>
      ) : (
        <button type="button" className="btn-secondary mt-2" onClick={() => start(loginsEditFor(blankSavedCredential(), 0), true)}>
          {t("Add login")}
        </button>
      )}
      {error && !panel ? (
        <p className="mt-2 text-xs text-danger" role="alert">
          {error}
        </p>
      ) : null}
      {notice ? <p className="mt-2 text-xs text-secondary">{notice}</p> : null}

      {deleting ? (
        <Dialog title={t("Delete {name}?", { name: deleting.name })} onClose={() => setDeleting(null)} danger width={460}>
          <p className="text-sm text-secondary" data-testid="delete-credential-summary">
            {deleteSummary(deleting, using)}
          </p>
          <div className="mt-4 flex flex-wrap justify-end gap-2">
            <button type="button" className="btn-secondary" onClick={() => setDeleting(null)}>
              {t("Cancel")}
            </button>
            {using.length > 0 ? (
              <>
                <button type="button" className={isInVault(deleting) ? "btn-danger" : "btn-secondary"} onClick={() => void remove(deleting, false)}>
                  {t("Delete, hosts will ask")}
                </button>
                {/* A password manager item is never copied onto its hosts. */}
                {isInVault(deleting) ? null : (
                  <button type="button" className="btn-danger" onClick={() => void remove(deleting, true)}>
                    {t("Delete, keep a copy on each host")}
                  </button>
                )}
              </>
            ) : (
              <button type="button" className="btn-danger" onClick={() => void remove(deleting, false)}>
                {t("Delete")}
              </button>
            )}
          </div>
        </Dialog>
      ) : null}
    </div>
  );
}

