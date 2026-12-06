/**
 * Password managers: where a login can be kept instead of DeskVNC.
 *
 * Four pieces, all reading the same provider list:
 *
 * - `VaultItemPicker`, in the host editor's Sign in section (and wherever
 *   else a Bitwarden item is picked), a search box whose list opens in place.
 * - `InlineUnlock`, the master password row that stands in for the picker
 *   while the vault is locked, so unlocking never opens a dialog over the
 *   editor.
 * - `ProviderList`, in Preferences, shows each provider's state.
 * - `ProviderUnlockHost`, mounted once in the main window, asks for a
 *   provider's master password when a connect needed it and it was locked,
 *   or when the Preferences list asks.
 *
 * Nothing here ever holds a password from a vault. A search returns names,
 * user names and the machines an item's links name; the shell fetches the
 * login when a session connects.
 */
import { useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Dialog, claimEscape, useModalLayer } from "./primitives";
import { IconLock } from "./icons";
import { safeListenHere } from "../lib/tauri";
import { cachedProviders, providerName, providersChanged, subscribeProviders } from "../lib/providerStore";
import {
  OPEN_PROVIDER_UNLOCK,
  SECRET_PROVIDER_LOCKED,
  canUnlock,
  describeProvider,
  isProviderLockedError,
  isSimilarName,
  itemAddressLabel,
  lockSecretProvider,
  searchSecretProvider,
  unlockSecretProvider,
  vaultRefFromItem,
  type ProviderInfo,
  type VaultItem,
  type VaultNear,
  type VaultRef,
} from "../lib/secretProviders";
import { useToasts } from "../state/ToastContext";
import { useT } from "../i18n";
import { classNames } from "../lib/util";

/** Shorter than this and a search would list most of a vault. */
const MIN_QUERY = 2;
const SEARCH_DELAY_MS = 300;

/**
 * The provider list, shared with everything else in this window that shows
 * it (see `providerStore.ts`), and kept current when a provider is unlocked
 * or locked here or in another window.
 */
export function useProviders(): ProviderInfo[] {
  const [providers, setProviders] = useState<ProviderInfo[]>(() => cachedProviders() ?? []);
  useEffect(() => subscribeProviders(setProviders), []);
  return providers;
}

function askToUnlock(provider: ProviderInfo): void {
  window.dispatchEvent(
    new CustomEvent(OPEN_PROVIDER_UNLOCK, { detail: { provider: provider.id, name: provider.name } }),
  );
}

// ------------------------------------------------------------ item picker

/** One row of the open list: an item, or the create row at the end. */
type Row = { kind: "item"; item: VaultItem } | { kind: "create" };

/**
 * Pick the Bitwarden item a login is kept in.
 *
 * A search box whose list opens under it, inside the form it sits in, so
 * nothing is stacked over the editor. With the host's address known
 * (`near`), opening it lists the logins whose addresses name that host
 * before anything is typed, the closest first and a similar name last and
 * marked. Two letters or more search the whole vault and add the other
 * logins after them. Each row shows the address that matched, not merely
 * the item's first.
 *
 * Escape closes the list and only the list: the list counts as a layer of
 * its own while it is open (`useModalLayer`), so the dialog under it does
 * not take that Escape as its own.
 */
export function VaultItemPicker({
  provider: providerId,
  near,
  onPick,
  onCreate,
  disabled = false,
}: {
  /** The provider's id. */
  provider: string;
  /** The host being edited, if any. */
  near?: VaultNear | null;
  onPick: (ref: VaultRef, item: VaultItem) => void;
  /** "+ Create a new item in Bitwarden": offered only when given. */
  onCreate?: () => void;
  disabled?: boolean;
}): ReactNode {
  const t = useT();
  const providers = useProviders();
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState(false);
  const [results, setResults] = useState<VaultItem[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [searching, setSearching] = useState(false);
  const [active, setActive] = useState(-1);
  const boxRef = useRef<HTMLDivElement>(null);
  const listId = useId();

  const provider = providers.find((p) => p.id === providerId) ?? null;
  const ready = provider?.state === "ready";
  const name = provider?.name ?? providerName(providerId);
  const nearAddress = near?.address.trim() ?? "";
  const nearPort = near?.port ?? null;
  const nearScheme = near?.scheme ?? null;
  const q = query.trim();
  // An empty box lists the logins for the host, when there is one to name.
  const forHost = q.length === 0 && nearAddress.length >= MIN_QUERY;
  const searchable = q.length >= MIN_QUERY || forHost;

  useEffect(() => {
    if (!open || !ready || !searchable) {
      setResults(null);
      setError(null);
      setSearching(false);
      return;
    }
    const at: VaultNear | null = nearAddress ? { address: nearAddress, port: nearPort, scheme: nearScheme } : null;
    let live = true;
    setSearching(true);
    const timer = window.setTimeout(() => {
      searchSecretProvider(providerId, forHost ? "" : q, at)
        .then((found) => {
          if (!live) return;
          setResults(found);
          setError(null);
        })
        .catch((err: unknown) => {
          if (!live) return;
          setResults(null);
          if (isProviderLockedError(err)) {
            // Locked since the list was read: say so through the list. The
            // shell announces unlocks and locks made here, but not a vault
            // that locked itself (a timeout, `bw lock` in a terminal).
            providersChanged();
          } else {
            setError(String(err));
          }
        })
        .finally(() => {
          if (live) setSearching(false);
        });
    }, SEARCH_DELAY_MS);
    return () => {
      // A search answered after this one was replaced is not shown.
      live = false;
      window.clearTimeout(timer);
    };
  }, [open, providerId, ready, searchable, q, forHost, nearAddress, nearPort, nearScheme]);

  // While the list is open it is the layer on top, so one Escape closes it
  // and leaves the editor open.
  const onTop = useModalLayer(open);
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent): void => {
      if (e.key !== "Escape" || !onTop()) return;
      if (!claimEscape(e)) return;
      e.stopPropagation();
      setOpen(false);
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [open, onTop]);

  const forThisHost = (results ?? []).filter((item) => item.matchesHost || isSimilarName(item));
  const others = forHost ? [] : (results ?? []).filter((item) => !item.matchesHost && !isSimilarName(item));
  const rows: Row[] = [
    ...forThisHost.map((item): Row => ({ kind: "item", item })),
    ...others.map((item): Row => ({ kind: "item", item })),
    ...(onCreate ? [{ kind: "create" } as Row] : []),
  ];

  const pick = (row: Row): void => {
    setOpen(false);
    setQuery("");
    setActive(-1);
    if (row.kind === "create") onCreate?.();
    else onPick(vaultRefFromItem(providerId, row.item), row.item);
  };

  if (!provider) {
    return (
      <p className="text-xs text-tertiary" data-testid="vault-item-state">
        {t("{name} is not available on this computer.", { name })}
      </p>
    );
  }
  if (!ready) {
    return canUnlock(provider) ? (
      <InlineUnlock provider={provider} />
    ) : (
      <p className="text-xs text-tertiary" data-testid="vault-item-state">
        {describeProvider(provider)}
      </p>
    );
  }

  const rowId = (i: number): string => `${listId}-${i}`;
  const itemRow = (item: VaultItem, i: number): ReactNode => {
    const address = itemAddressLabel(item);
    return (
      <li
        key={item.id}
        id={rowId(i)}
        role="option"
        aria-selected={active === i}
        className={classNames(
          "flex cursor-default items-baseline gap-2 rounded-sm px-2 py-1.5 text-sm text-primary",
          active === i ? "bg-accent/12" : "hover:bg-accent/12",
        )}
        // Keep the focus in the box, so the list does not close under the click.
        onMouseDown={(e) => e.preventDefault()}
        onClick={() => pick({ kind: "item", item })}
      >
        <span className="min-w-0 flex-1 truncate">
          {item.name}
          {item.username ? <span className="ml-2 text-xs text-secondary">{item.username}</span> : null}
        </span>
        {address ? <span className="mono shrink-0 truncate text-xs text-tertiary">{address}</span> : null}
        {isSimilarName(item) ? <span className="shrink-0 text-xs text-warning">{t("similar name")}</span> : null}
      </li>
    );
  };

  const heading = (text: string): ReactNode => (
    <li role="presentation" className="px-2 pt-1.5 pb-0.5 text-xs font-medium text-secondary">
      {text}
    </li>
  );

  const note = (text: string, testId?: string, alert = false): ReactNode => (
    <li
      role={alert ? "alert" : "presentation"}
      className={classNames("px-2 py-1.5 text-xs", alert ? "text-danger" : "text-tertiary")}
      data-testid={testId}
    >
      {text}
    </li>
  );

  return (
    <div ref={boxRef} className="relative" data-testid="vault-item-picker">
      <input
        className="field"
        type="search"
        role="combobox"
        aria-expanded={open}
        aria-controls={listId}
        aria-autocomplete="list"
        aria-activedescendant={open && active >= 0 ? rowId(active) : undefined}
        aria-label={t("Search {name}", { name })}
        placeholder={t("Search {name}", { name })}
        value={query}
        disabled={disabled}
        autoComplete="off"
        autoCapitalize="none"
        autoCorrect="off"
        spellCheck={false}
        onFocus={() => setOpen(true)}
        onClick={() => setOpen(true)}
        onBlur={(e) => {
          if (!boxRef.current?.contains(e.relatedTarget as Node | null)) setOpen(false);
        }}
        onChange={(e) => {
          setQuery(e.target.value);
          setActive(-1);
          setOpen(true);
        }}
        onKeyDown={(e) => {
          // This box sits inside the editor's form, whose Save button is the
          // default one. Enter here picks the row in focus, or nothing. Left
          // alone it would save the host with no item picked.
          if (e.key === "Enter") {
            e.preventDefault();
            if (open && active >= 0 && rows[active]) pick(rows[active]);
            return;
          }
          if (e.key === "ArrowDown" || e.key === "ArrowUp") {
            e.preventDefault();
            if (!open) {
              setOpen(true);
              return;
            }
            if (rows.length === 0) return;
            const step = e.key === "ArrowDown" ? 1 : -1;
            setActive((i) => (i + step + rows.length) % rows.length);
          }
        }}
      />
      {open ? (
        <ul
          id={listId}
          role="listbox"
          aria-label={t("Matching logins")}
          className="absolute right-0 left-0 z-10 mt-1 max-h-60 overflow-y-auto rounded-md border border-subtle bg-surface p-1 shadow-(--shadow-pop)"
        >
          {error ? (
            note(error, undefined, true)
          ) : searching && !results ? (
            note(t("Searching..."))
          ) : (
            <>
              {forThisHost.length > 0 ? (
                <>
                  {heading(nearAddress ? t("Logins for {host}", { host: nearAddress }) : t("Matching logins"))}
                  {forThisHost.map((item, i) => itemRow(item, i))}
                </>
              ) : null}
              {others.length > 0 ? (
                <>
                  {heading(t("Other logins"))}
                  {others.map((item, i) => itemRow(item, forThisHost.length + i))}
                </>
              ) : null}
              {results && forThisHost.length === 0 && others.length === 0
                ? note(t("No logins match."), "vault-item-none")
                : null}
              {q.length < MIN_QUERY ? note(t("Type 2 or more letters to see other logins.")) : null}
            </>
          )}
          {onCreate ? (
            <li
              id={rowId(rows.length - 1)}
              role="option"
              aria-selected={active === rows.length - 1}
              className={classNames(
                "mt-1 cursor-default rounded-sm border-t border-subtle px-2 py-1.5 text-sm text-accent",
                active === rows.length - 1 ? "bg-accent/12" : "hover:bg-accent/12",
              )}
              onMouseDown={(e) => e.preventDefault()}
              onClick={() => pick({ kind: "create" })}
            >
              {t("+ Create a new item in {name}", { name })}
            </li>
          ) : null}
        </ul>
      ) : null}
    </div>
  );
}

// ------------------------------------------------------------ inline unlock

/**
 * "Bitwarden is locked. Master password [ ] [Unlock]", in place of the
 * picker. The master password goes to the shell once and is not kept here
 * after the call; the shell tells every window that the vault is unlocked,
 * this one included, and the section reads the item again from that.
 */
export function InlineUnlock({ provider }: { provider: ProviderInfo }): ReactNode {
  const t = useT();
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const ready = password.length > 0 && !busy;

  const unlock = async (): Promise<void> => {
    if (!ready) return;
    setBusy(true);
    setError(null);
    try {
      await unlockSecretProvider(provider.id, password);
      setPassword("");
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-1.5" data-testid="inline-unlock">
      <p className="flex items-center gap-1.5 text-xs text-secondary">
        <IconLock size={14} />
        {t("{name} is locked.", { name: provider.name })}
      </p>
      <div className="flex items-end gap-2">
        <label className="block min-w-0 flex-1">
          <span className="mb-1 block text-xs font-medium text-secondary">{t("Master password")}</span>
          <input
            className="field"
            type="password"
            name="provider-master-password"
            autoComplete="off"
            spellCheck={false}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            onKeyDown={(e) => {
              // Enter unlocks; it must not submit the editor's form.
              if (e.key === "Enter") {
                e.preventDefault();
                void unlock();
              }
            }}
          />
        </label>
        <button type="button" className="btn-secondary shrink-0 disabled:opacity-40" disabled={!ready} onClick={() => void unlock()}>
          {busy ? t("Unlocking...") : t("Unlock")}
        </button>
      </div>
      {error ? (
        <p className="text-xs text-danger" role="alert">
          {error}
        </p>
      ) : null}
    </div>
  );
}

// ------------------------------------------------------------ preferences

export function ProviderList(): ReactNode {
  const t = useT();
  const providers = useProviders();
  const { push } = useToasts();
  if (providers.length === 0) return null;
  return (
    <div data-testid="provider-list">
      <p className="text-sm font-medium text-primary">{t("Password managers")}</p>
      <p className="text-xs text-tertiary">
        {t(
          "Keep a login's user name and password in a password manager instead of DeskVNC. Choose it under Keep login in, in a host's Sign in section.",
        )}
      </p>
      <ul className="mt-2 space-y-2">
        {providers.map((p) => (
          <li key={p.id} className="flex items-center justify-between gap-3 rounded-md border border-subtle p-2.5">
            <div className="min-w-0">
              <p className="text-sm text-primary">{p.name}</p>
              <p className="text-xs text-tertiary" data-testid={`provider-state-${p.id}`}>
                {describeProvider(p)}
              </p>
            </div>
            {canUnlock(p) ? (
              <button type="button" className="btn-secondary shrink-0" onClick={() => askToUnlock(p)}>
                {t("Unlock")}
              </button>
            ) : p.state === "ready" ? (
              <button
                type="button"
                className="btn-secondary shrink-0"
                onClick={() => {
                  // The shell announces the lock to every window, this one
                  // included, so nothing is re-read from here.
                  void lockSecretProvider(p.id).catch((err: unknown) =>
                    push("danger", t("Could not lock {name}: {error}", { name: p.name, error: String(err) })),
                  );
                }}
              >
                {t("Lock")}
              </button>
            ) : null}
          </li>
        ))}
      </ul>
    </div>
  );
}

// ------------------------------------------------------------ unlock dialog

interface UnlockAsk {
  provider: string;
  name: string;
}

/** The unlock a connect asks for. The editor unlocks in place instead ({@link InlineUnlock}). */
export function ProviderUnlockDialog({
  name,
  onUnlock,
  onClose,
}: {
  name: string;
  onUnlock: (masterPassword: string) => Promise<void>;
  onClose: () => void;
}): ReactNode {
  const t = useT();
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const ready = password.length > 0 && !busy;

  const submit = async (e: FormEvent): Promise<void> => {
    e.preventDefault();
    if (!ready) return;
    setBusy(true);
    setError(null);
    try {
      await onUnlock(password);
    } catch (err) {
      setError(String(err));
      setBusy(false);
    }
  };

  return (
    <Dialog title={t("Unlock {name}", { name })} onClose={onClose} width={460}>
      <form className="space-y-4" onSubmit={(e) => void submit(e)}>
        <div className="flex items-start gap-3">
          <span className="mt-0.5 shrink-0 text-accent">
            <IconLock size={20} />
          </span>
          <p className="text-sm text-primary" data-testid="provider-unlock-explainer">
            {t(
              "A computer you are connecting to signs in with a login kept in {name}. Enter your {name} master password to unlock it until DeskVNC closes.",
              { name },
            )}
            <span className="mt-1 block text-xs text-secondary">
              {t("It is handed to {name} and is not saved by DeskVNC.", { name })}
            </span>
          </p>
        </div>

        <label className="block">
          <span className="mb-1 block text-xs font-medium text-secondary">
            {t("{name} master password", { name })}
          </span>
          <input
            data-autofocus
            className="field"
            type="password"
            name="provider-master-password"
            autoComplete="off"
            spellCheck={false}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </label>

        {error ? (
          <p className="rounded-md bg-danger-subtle p-2.5 text-xs text-primary" role="alert">
            {error}
          </p>
        ) : null}

        <div className="flex justify-end gap-2.5 pt-1">
          <button type="button" className="btn-secondary" onClick={onClose}>
            {t("Not now")}
          </button>
          <button type="submit" className="btn-primary disabled:opacity-40" disabled={!ready}>
            {busy ? t("Unlocking...") : t("Unlock")}
          </button>
        </div>
      </form>
    </Dialog>
  );
}

export function ProviderUnlockHost(): ReactNode {
  const t = useT();
  const [ask, setAsk] = useState<UnlockAsk | null>(null);
  /** Opened because a connect failed on the lock, so success says "try again". */
  const fromConnect = useRef(false);
  const { push } = useToasts();

  useEffect(() => {
    // Heard by the window the shell sent it to and by no other. Every window
    // mounts one of these, and a listener that hears every window's events
    // opened this dialog in all of them: over sessions that had asked for
    // nothing, and left open in the rest once one of them had been answered.
    const unlisten = safeListenHere<UnlockAsk>(SECRET_PROVIDER_LOCKED, (payload) => {
      if (!payload?.provider) return;
      fromConnect.current = true;
      setAsk({ provider: payload.provider, name: payload.name || payload.provider });
    });
    return () => {
      void unlisten.then((f) => f());
    };
  }, []);

  useEffect(() => {
    const onAsk = (e: Event): void => {
      const detail = (e as CustomEvent<UnlockAsk | undefined>).detail;
      if (!detail?.provider) return;
      fromConnect.current = false;
      setAsk({ provider: detail.provider, name: detail.name || detail.provider });
    };
    window.addEventListener(OPEN_PROVIDER_UNLOCK, onAsk);
    return () => window.removeEventListener(OPEN_PROVIDER_UNLOCK, onAsk);
  }, []);

  if (!ask) return null;
  return (
    <ProviderUnlockDialog
      name={ask.name}
      onUnlock={async (pw) => {
        // The shell announces the unlock to every window, this one included.
        await unlockSecretProvider(ask.provider, pw);
        setAsk(null);
        push(
          "success",
          fromConnect.current
            ? t("{name} is unlocked. Connect again.", { name: ask.name })
            : t("{name} is unlocked.", { name: ask.name }),
        );
      }}
      onClose={() => setAsk(null)}
    />
  );
}
