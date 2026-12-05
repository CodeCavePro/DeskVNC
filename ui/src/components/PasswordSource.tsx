/**
 * Where a host's sign in comes from: DeskVNC's own store, or an item in a
 * password manager.
 *
 * Three pieces, all reading the same provider list:
 *
 * - `PasswordSourceField`, in the host editor, links a host to a vault item.
 * - `ProviderList`, in Preferences, shows each provider's state.
 * - `ProviderUnlockHost`, mounted once in the main window, asks for a
 *   provider's master password when a connect needed it and it was locked,
 *   or when either of the other two asks.
 *
 * Nothing here ever holds a password from a vault. A search returns names
 * and user names; the shell fetches the login when a session connects.
 */
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Dialog, Select } from "./primitives";
import { IconLock } from "./icons";
import { safeListenHere } from "../lib/tauri";
import { cachedProviders, providersChanged, subscribeProviders } from "../lib/providerStore";
import {
  OPEN_PROVIDER_UNLOCK,
  SECRET_PROVIDER_LOCKED,
  canUnlock,
  describeProvider,
  isProviderLockedError,
  isUsable,
  itemLabel,
  lockSecretProvider,
  searchSecretProvider,
  sourceFromItem,
  unlockSecretProvider,
  type CredentialSource,
  type ProviderInfo,
  type VaultItem,
} from "../lib/secretProviders";
import { useToasts } from "../state/ToastContext";

/** Shorter than this and a search would list most of a vault. */
const MIN_QUERY = 2;
const SEARCH_DELAY_MS = 300;

/**
 * The provider list, shared with everything else in this window that shows
 * it (see `providerStore.ts`), and kept current when a provider is unlocked
 * or locked here or in another window.
 */
function useProviders(): ProviderInfo[] {
  const [providers, setProviders] = useState<ProviderInfo[]>(() => cachedProviders() ?? []);
  useEffect(() => subscribeProviders(setProviders), []);
  return providers;
}

function askToUnlock(provider: ProviderInfo): void {
  window.dispatchEvent(
    new CustomEvent(OPEN_PROVIDER_UNLOCK, { detail: { provider: provider.id, name: provider.name } }),
  );
}

// ------------------------------------------------------------ host editor

export function PasswordSourceField({
  value,
  onChange,
  providerId: heldProviderId,
  onProviderChange,
}: {
  value: CredentialSource | null;
  onChange: (source: CredentialSource | null) => void;
  /**
   * The provider chosen in the select, when the parent holds it. The host
   * editor does, because whether it shows this field at all depends on it:
   * after Change nothing is linked, and the search must stay on screen.
   */
  providerId?: string;
  onProviderChange?: (id: string) => void;
}): ReactNode {
  const providers = useProviders();
  // The provider chosen in the select. It can be ahead of `value`: choosing
  // Bitwarden links nothing until an item is picked.
  const [ownProviderId, setOwnProviderId] = useState<string>(value?.provider ?? "");
  const providerId = heldProviderId ?? ownProviderId;
  const setProviderId = onProviderChange ?? setOwnProviderId;
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<VaultItem[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [searching, setSearching] = useState(false);

  const provider = providers.find((p) => p.id === providerId) ?? null;
  const ready = provider?.state === "ready";

  useEffect(() => {
    const q = query.trim();
    if (!providerId || !ready || q.length < MIN_QUERY) {
      setResults(null);
      setError(null);
      setSearching(false);
      return;
    }
    let live = true;
    setSearching(true);
    const timer = window.setTimeout(() => {
      searchSecretProvider(providerId, q)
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
      live = false;
      window.clearTimeout(timer);
    };
  }, [providerId, ready, query]);

  // With no shell (a plain browser) or a shell that predates providers there
  // is nothing to choose between, and the editor looks as it always has.
  if (providers.length === 0 && !value) return null;

  const choose = (id: string): void => {
    setProviderId(id);
    setQuery("");
    setResults(null);
    setError(null);
    // Leaving a provider drops its link; DeskVNC's own store takes over.
    if (value && value.provider !== id) onChange(null);
  };

  const linked = value && value.provider === providerId ? value : null;
  const providerName = provider?.name ?? value?.provider ?? "the password manager";

  return (
    <div className="space-y-2" data-testid="password-source">
      <label className="block">
        <span className="mb-1 block text-xs font-medium text-secondary">Password from</span>
        <Select value={providerId} onChange={(e) => choose(e.target.value)}>
          <option value="">Saved in DeskVNC</option>
          {providers.map((p) => (
            // A placeholder is listed and cannot be chosen, unless a host is
            // already linked to it: then it stays selected so the link shows.
            <option key={p.id} value={p.id} disabled={!isUsable(p) && p.id !== providerId}>
              {isUsable(p) ? p.name : `${p.name} (not available yet)`}
            </option>
          ))}
          {/* A link to a provider this build does not list stays visible. */}
          {value && !providers.some((p) => p.id === value.provider) ? (
            <option value={value.provider}>{value.provider}</option>
          ) : null}
        </Select>
      </label>

      {providerId ? (
        <div className="rounded-md border border-subtle p-2.5">
          {linked ? (
            <div className="flex items-center justify-between gap-3">
              <p className="min-w-0 text-sm text-primary" data-testid="password-source-linked">
                <span className="block truncate font-medium">{linked.itemName ?? "Linked item"}</span>
                <span className="block text-xs text-tertiary">
                  The user name and password come from this {providerName} item each time you connect.
                </span>
              </p>
              <button type="button" className="btn-secondary shrink-0" onClick={() => onChange(null)}>
                Change
              </button>
            </div>
          ) : null}

          {provider && !ready ? (
            <div className={linked ? "mt-2 flex items-center justify-between gap-3" : "flex items-center justify-between gap-3"}>
              <p className="text-xs text-tertiary" data-testid="password-source-state">
                {describeProvider(provider)}
              </p>
              {canUnlock(provider) ? (
                <button type="button" className="btn-secondary shrink-0" onClick={() => askToUnlock(provider)}>
                  Unlock
                </button>
              ) : null}
            </div>
          ) : null}

          {!linked && ready ? (
            <>
              {/*
                This box sits inside the host editor's form, whose Save button
                is the default one. Enter here means "search". Left alone it
                would save the host with no item picked, which after Change
                unlinks an already linked host, and close the editor.
              */}
              <input
                className="field"
                type="search"
                value={query}
                placeholder={`Search ${providerName} for this computer's login`}
                autoComplete="off"
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                aria-label={`Search ${providerName}`}
                onChange={(e) => setQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") e.preventDefault();
                }}
              />
              {error ? (
                <p className="mt-1.5 text-xs text-danger" role="alert">
                  {error}
                </p>
              ) : searching ? (
                <p className="mt-1.5 text-xs text-tertiary">Searching…</p>
              ) : results && results.length === 0 ? (
                <p className="mt-1.5 text-xs text-tertiary">No login matches that.</p>
              ) : results ? (
                <ul className="mt-1.5 max-h-40 overflow-y-auto" aria-label="Matching logins">
                  {results.map((item) => (
                    <li key={item.id}>
                      <button
                        type="button"
                        className="block w-full truncate rounded-sm px-2 py-1.5 text-left text-sm text-primary hover:bg-accent/12"
                        onClick={() => {
                          onChange(sourceFromItem(providerId, item));
                          setQuery("");
                          setResults(null);
                        }}
                      >
                        {itemLabel(item)}
                      </button>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-1.5 text-xs text-tertiary">
                  Type part of the item's name. Only its name is stored with this host, never its password.
                </p>
              )}
            </>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

// ------------------------------------------------------------ preferences

export function ProviderList(): ReactNode {
  const providers = useProviders();
  const { push } = useToasts();
  if (providers.length === 0) return null;
  return (
    <div data-testid="provider-list">
      <p className="text-sm font-medium text-primary">Password managers</p>
      <p className="text-xs text-tertiary">
        A host can sign in with a login kept in a password manager instead of one saved here. Choose it under
        "Password from" when you edit the host.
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
                Unlock
              </button>
            ) : p.state === "ready" ? (
              <button
                type="button"
                className="btn-secondary shrink-0"
                onClick={() => {
                  // The shell announces the lock to every window, this one
                  // included, so nothing is re-read from here.
                  void lockSecretProvider(p.id).catch((err: unknown) =>
                    push("danger", `Could not lock ${p.name}: ${String(err)}`),
                  );
                }}
              >
                Lock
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

export function ProviderUnlockDialog({
  name,
  onUnlock,
  onClose,
}: {
  name: string;
  onUnlock: (masterPassword: string) => Promise<void>;
  onClose: () => void;
}): ReactNode {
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
    <Dialog title={`Unlock ${name}`} onClose={onClose} width={460}>
      <form className="space-y-4" onSubmit={(e) => void submit(e)}>
        <div className="flex items-start gap-3">
          <span className="mt-0.5 shrink-0 text-accent">
            <IconLock size={20} />
          </span>
          <p className="text-sm text-primary" data-testid="provider-unlock-explainer">
            A computer you are connecting to signs in with a login kept in {name}. Enter your {name} master
            password to unlock it until DeskVNC closes.
            <span className="mt-1 block text-xs text-secondary">
              It is handed to {name} and is not saved by DeskVNC.
            </span>
          </p>
        </div>

        <label className="block">
          <span className="mb-1 block text-xs font-medium text-secondary">{name} master password</span>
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
            Not now
          </button>
          <button type="submit" className="btn-primary disabled:opacity-40" disabled={!ready}>
            {busy ? "Unlocking…" : "Unlock"}
          </button>
        </div>
      </form>
    </Dialog>
  );
}

export function ProviderUnlockHost(): ReactNode {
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
          fromConnect.current ? `${ask.name} is unlocked. Connect again.` : `${ask.name} is unlocked.`,
        );
      }}
      onClose={() => setAsk(null)}
    />
  );
}
