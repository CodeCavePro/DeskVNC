/**
 * The host editor's Sign in section: how the host signs in, where its login
 * is kept, which login it is, and the boxes of that login, in one place
 * under Address and Port, with nothing opened on top of the editor.
 *
 * The rows always come in the same order (spec 1): how you sign in (VNC
 * Security, SSH Sign in with), where the login is kept, which login, User
 * name and the line saying who that is, Password or Key file, then sharing,
 * upgrade lines and the gateway note.
 *
 * Everything that decides what a Save does is in `lib/signIn.ts`; this file
 * only lays the draft out and turns clicks into its `with*` functions, so
 * the lines shown, the plan sent and the button's label cannot disagree.
 *
 * No password read from a vault or the keychain ever reaches this file. The
 * section knows that one is stored and says so in a placeholder; whatever is
 * typed goes out once with the Save.
 */
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { tn, useT } from "../i18n";
import type { HostDraft } from "./HostDialog";
import { Field, LoginFields, MoveChoices, type LoginMethod } from "./LoginFields";
import { InlineUnlock, VaultItemPicker, useProviders } from "./PasswordSource";
import { Select } from "./primitives";
import { classNames } from "../lib/util";
import { vncTakesUsername } from "../lib/hostDraft";
import type { RdpSettings } from "../lib/rdp";
import type { SshAuthKind, SshSettings } from "../lib/ssh";
import {
  describeVaultItem,
  hasSavedPassword,
  savedUserNames,
  vaultDestinations,
  type SavedUserNames,
} from "../lib/tauri";
import {
  credentialsFor,
  hostsUsing,
  listSavedCredentials,
  loginOptionLabel,
  type SavedCredential,
} from "../lib/savedCredentials";
import { itemAddressLabel, nearFor, providerCaps, type ProviderInfo } from "../lib/secretProviders";
import { providerName, providersChanged } from "../lib/providerStore";
import type { Destination, Destinations, HostProfile, ItemDescription, ProtocolKind } from "../lib/types";
import { isSignInError } from "../lib/types";
import {
  addUriLine,
  addressChoices,
  addressMatch,
  addressMatchLine,
  canAddUri,
  gatewayNote,
  itemStateLine,
  keptInNote,
  myVault,
  olderLoginLine,
  organizationLine,
  passwordPlaceholder,
  passwordReadOnly,
  pickFromItem,
  rdpDomainLine,
  userNameReadOnly,
  withAddUri,
  withCreating,
  withDeleteOlderLogin,
  withItem,
  withKeepInDeskvnc,
  withKeptIn,
  withLogin,
  withMove,
  withMoveChoice,
  withOlderLogin,
  withShareOwn,
  withoutPendingCreate,
  type AddressChoice,
  type AddressMatch,
  type ItemStateAction,
  type KeptIn,
  type PlanContext,
  type SignInDraft,
} from "../lib/signIn";

// ---------------------------------------------------------------------------
// What the section reads
// ---------------------------------------------------------------------------

/** What the keychain and the database said when the editor opened. */
export interface SignInLoaded {
  credentials: SavedCredential[];
  own: SavedUserNames | null;
  /** The keychain holds a secret this host's protocol could use. */
  hostHasPassword: boolean;
}

export interface SignInData extends SignInLoaded {
  /** The logins and the host's own names have arrived. Save waits for it. */
  loaded: boolean;
  /** The password manager the section offers, as `secret_providers` last said. */
  provider: ProviderInfo | null;
  /** Any password manager at all: without one there is no "Keep login in" row. */
  hasProviders: boolean;
  /** `describe_vault_item` for the picked item, or null when it could not be read. */
  description: ItemDescription | null;
  /** `vault_destinations`, while the create rows are open. */
  destinations: Destinations | null;
  /** [Check again]: read the provider and the item again. */
  checkAgain: () => void;
}

/**
 * Load what the section needs: the shared logins, the host's own user names
 * and whether it keeps a password, the provider's state, and the picked
 * item's description and the places a new item can go.
 *
 * `onLoaded` runs once, when the logins and names have arrived, so the
 * editor can open the draft on what the host really signs in with. Nothing
 * here is a password: the keychain answers names and yes or no.
 */
export function useSignInData({
  hostId,
  protocol,
  signIn,
  onLoaded,
}: {
  hostId: string | null;
  protocol: ProtocolKind;
  signIn: SignInDraft;
  onLoaded: (loaded: SignInLoaded) => void;
}): SignInData {
  const [loaded, setLoaded] = useState<SignInLoaded | null>(null);
  const onLoadedRef = useRef(onLoaded);
  onLoadedRef.current = onLoaded;

  // Once, for the host the editor opened on. The protocol it was saved with
  // is the one whose password the keychain is asked about.
  const [openedAs] = useState(() => ({ hostId, protocol }));
  useEffect(() => {
    let live = true;
    const id = openedAs.hostId;
    void Promise.all([
      listSavedCredentials(),
      id ? savedUserNames(id) : Promise.resolve(null),
      id && openedAs.protocol !== "boundary" ? hasSavedPassword(id, openedAs.protocol) : Promise.resolve(false),
    ]).then(([credentials, own, saved]) => {
      if (!live) return;
      const answer = { credentials, own, hostHasPassword: Boolean(saved) };
      setLoaded(answer);
      onLoadedRef.current(answer);
    });
    return () => {
      live = false;
    };
  }, [openedAs]);

  const providers = useProviders();
  const providerId = signIn.item?.provider ?? signIn.initial.vault?.provider ?? "bitwarden";
  const provider = providers.find((p) => p.id === providerId) ?? providers[0] ?? null;
  const caps = providerCaps(provider);
  const ready = provider?.state === "ready";

  const [checks, setChecks] = useState(0);
  const checkAgain = useCallback(() => {
    providersChanged();
    setChecks((n) => n + 1);
  }, []);

  // The picked item, read fresh on open, on a pick and on unlock. Locked is
  // not an error here: the unlock row says it, and the item stays greyed
  // from its cache until the vault opens.
  const [description, setDescription] = useState<ItemDescription | null>(null);
  const itemId = signIn.item?.itemId ?? null;
  const itemProvider = signIn.item?.provider ?? null;
  const linkedId =
    signIn.item && signIn.initial.vault?.itemId === signIn.item.itemId ? signIn.initial.credentialId : null;
  useEffect(() => {
    setDescription(null);
    if (!itemId || !itemProvider || !ready || !caps.describe) return;
    let live = true;
    describeVaultItem(itemProvider, itemId, linkedId ?? undefined)
      .then((d) => {
        if (live) setDescription(d);
      })
      .catch((err: unknown) => {
        if (!live) return;
        // Locked since the list was read: the provider row turns into the
        // unlock row once the list is read again.
        if (isSignInError(err) && err.code === "locked") providersChanged();
      });
    return () => {
      live = false;
    };
  }, [itemId, itemProvider, linkedId, ready, caps.describe, checks]);

  const [destinations, setDestinations] = useState<Destinations | null>(null);
  const creating = signIn.creating !== null;
  useEffect(() => {
    if (!creating || !provider || !ready || !caps.destinations) return;
    let live = true;
    vaultDestinations(provider.id)
      .then((d) => {
        if (live) setDestinations(d);
      })
      .catch(() => {
        // My vault is always there; organizations are simply not offered.
      });
    return () => {
      live = false;
    };
  }, [creating, provider, ready, caps.destinations, checks]);

  return {
    loaded: loaded !== null,
    credentials: loaded?.credentials ?? [],
    own: loaded?.own ?? null,
    hostHasPassword: loaded?.hostHasPassword ?? false,
    provider,
    hasProviders: providers.length > 0,
    description: description && description.id === itemId ? description : null,
    destinations,
    checkAgain,
  };
}

// ---------------------------------------------------------------------------
// The section
// ---------------------------------------------------------------------------

/** The three ways to sign in to an SSH host, the two everybody knows first. */
const SSH_AUTH_CHOICES: ReadonlyArray<SshAuthKind> = ["password", "key-file", "agent"];

/** The host fields the section shows or changes besides the login. */
type HostFields = Pick<
  HostDraft,
  "id" | "protocol" | "address" | "port" | "securityPref" | "osHint" | "friendlyName" | "ssh" | "rdp"
>;

export function SignInSection({
  host,
  address,
  onHost,
  signIn,
  onSignIn,
  data,
  ctx,
  hosts,
  error,
  running = false,
}: {
  host: HostFields;
  /** The Address as it would be dialled, or "" while it does not parse. */
  address: string;
  /** Change a host field: the VNC Security, the SSH method or key, the .rdp domain, an Address filled from an item. */
  onHost: (patch: Partial<HostDraft>) => void;
  signIn: SignInDraft;
  onSignIn: (next: SignInDraft) => void;
  data: SignInData;
  ctx: PlanContext;
  hosts: HostProfile[];
  /** The last Save's error, in words. */
  error: string | null;
  running?: boolean;
}): ReactNode {
  const t = useT();
  const d = signIn;
  const protocol = host.protocol;
  const sshAuth: SshAuthKind | null = protocol === "ssh" ? (host.ssh?.auth ?? "agent") : null;
  const method: LoginMethod = sshAuth ?? "password";
  const provider = data.provider;
  const desc = data.description;
  const sectionRef = useRef<HTMLDivElement>(null);

  // A key file and an agent are DeskVNC's alone, and so is a Boundary password.
  const vaultAllowed = protocol !== "boundary" && method === "password";
  const keptIn: KeptIn = vaultAllowed ? d.keptIn : "deskvnc";

  const setSsh = (patch: Partial<SshSettings>): void => {
    if (host.ssh) onHost({ ssh: { ...host.ssh, ...patch } });
  };
  const setRdp = (patch: Partial<RdpSettings>): void => {
    if (host.rdp) onHost({ rdp: { ...host.rdp, ...patch } });
  };

  const changeMethod = (kind: SshAuthKind): void => {
    setSsh({ auth: kind });
    let next = d;
    // Only a password can be kept in Bitwarden, and a shared login has one kind.
    if (kind !== "password" && next.keptIn === "bitwarden") next = withKeptIn(next, "deskvnc");
    if (typeof next.login === "object") {
      const want = kind === "key-file" ? "ssh-key" : "password";
      if (kind === "agent" || (next.login.kind !== undefined && next.login.kind !== want)) {
        next = withLogin(next, "host", data.credentials);
      }
    } else if (next.login === "new-shared" && kind === "agent") {
      next = withLogin(next, "host", data.credentials);
    }
    if (next !== d) onSignIn(next);
  };

  const fill = (to: { address: string; port: number | null }): void => {
    onHost(to.port !== null ? { address: to.address, port: to.port, portTouched: true } : { address: to.address });
  };

  const focusPicker = (): void => {
    sectionRef.current?.querySelector<HTMLInputElement>('[data-testid="vault-item-picker"] input')?.focus();
  };

  const defaultItemName = host.friendlyName.trim() || address || host.address.trim();

  const stateAction = (a: ItemStateAction): void => {
    switch (a) {
      case "check-again":
        data.checkAgain();
        return;
      case "pick-another":
        focusPicker();
        return;
      case "create-new":
        onSignIn(withCreating(d, d.item?.itemName ?? defaultItemName));
        return;
      case "keep-in-deskvnc":
        onSignIn(withKeepInDeskvnc(d));
        return;
    }
  };

  const actionLabel = (a: ItemStateAction): string => {
    switch (a) {
      case "check-again":
        return t("Check again");
      case "pick-another":
        return t("Pick another");
      case "create-new":
        return t("Create new");
      case "keep-in-deskvnc":
        return t("Keep in DeskVNC instead");
    }
  };

  // ---- rows -------------------------------------------------------------

  const methodRow =
    protocol === "vnc" ? (
      <Field label={t("Security type")} hint={t("Auto negotiates the strongest supported")}>
        <Select
          value={host.securityPref ?? "auto"}
          onChange={(e) => onHost({ securityPref: e.target.value === "auto" ? null : e.target.value })}
        >
          <option value="auto">{t("Auto")}</option>
          <option value="vencrypt-x509">{t("VeNCrypt (TLS + X.509)")}</option>
          <option value="ra2">{t("RSA-AES (RA2)")}</option>
          <option value="apple-srp-rsa">{t("Apple Screen Sharing (encrypted)")}</option>
          <option value="apple-srp">{t("Apple Screen Sharing (SRP)")}</option>
          <option value="apple-dh">{t("Apple Screen Sharing (Diffie-Hellman)")}</option>
          <option value="vncauth">{t("VNC password only")}</option>
          <option value="none">{t("None")}</option>
        </Select>
      </Field>
    ) : sshAuth ? (
      <Field
        label={t("Sign in with")}
        hint={
          sshAuth === "key-file"
            ? t("A private key on this computer. It is read when you connect and never leaves this machine.")
            : sshAuth === "agent"
              ? t("Uses your running ssh-agent, Pageant, or the Windows OpenSSH pipe. Stores nothing.")
              : undefined
        }
      >
        <Segmented
          label={t("SSH authentication")}
          value={sshAuth}
          options={SSH_AUTH_CHOICES.map((kind) => ({
            value: kind,
            label: kind === "password" ? t("Password") : kind === "key-file" ? t("Key file") : t("SSH agent"),
          }))}
          onChange={changeMethod}
        />
      </Field>
    ) : null;

  // Kept in: offered for a password, and only when there is a password
  // manager to offer (or the host already uses one, so it can be left).
  const note = keptInNote(d, ctx);
  const keptInRow =
    protocol === "boundary" || method === "agent" ? null : method === "key-file" ? (
      <Field label={t("Keep login in")}>
        <p className="text-sm text-secondary">{t("DeskVNC. Key files stay on this computer.")}</p>
      </Field>
    ) : data.hasProviders || d.keptIn === "bitwarden" ? (
      <Field label={t("Keep login in")} hint={note ?? undefined}>
        <Segmented
          label={t("Keep login in")}
          value={keptIn}
          options={[
            // The product's name, the same in every language.
            { value: "deskvnc" as const, label: "DeskVNC" },
            { value: "bitwarden" as const, label: provider?.name ?? providerName("bitwarden") },
          ]}
          onChange={(k) => onSignIn(withKeptIn(d, k))}
        />
      </Field>
    ) : null;

  return (
    <section className="space-y-3 rounded-md border border-subtle p-3" aria-label={t("Sign in")} ref={sectionRef} data-testid="sign-in">
      <p className="text-sm font-medium text-primary">{t("Sign in")}</p>
      {methodRow}
      {keptInRow}
      {protocol === "boundary" || method === "agent" ? null : keptIn === "deskvnc" ? (
        <DeskvncLogin
          d={d}
          onSignIn={onSignIn}
          protocol={protocol}
          method={method}
          data={data}
          hosts={hosts}
          defaultName={defaultItemName}
          provider={provider}
          running={running}
        />
      ) : (
        <VaultLogin
          d={d}
          onSignIn={onSignIn}
          protocol={protocol}
          address={address}
          addressTyped={host.address.trim() !== ""}
          port={host.port}
          data={data}
          onFill={fill}
          onAction={stateAction}
          actionLabel={actionLabel}
          defaultName={defaultItemName}
        />
      )}

      {keptIn === "bitwarden" && !d.item && !d.creating ? null : (
        <LoginFields
          protocol={protocol}
          draft={method === "key-file" && d.login === "host" ? { ...d, keyPath: host.ssh?.keyPath ?? "" } : d}
          onChange={(next) => {
            // A host's own key is a host setting; a shared login keeps its own.
            if (method === "key-file" && d.login === "host" && next.keyPath !== (host.ssh?.keyPath ?? "")) {
              setSsh({ keyPath: next.keyPath || null });
              return;
            }
            onSignIn(method === "key-file" && d.login === "host" ? { ...next, keyPath: d.keyPath } : next);
          }}
          method={method}
          userName={protocol === "vnc" ? vncTakesUsername(host.securityPref, host.osHint) : protocol !== "boundary"}
          readOnly={
            keptIn === "bitwarden"
              ? { userName: userNameReadOnly(d, desc) || d.pendingCreate !== null, password: passwordReadOnly(d, desc) }
              : false
          }
          passwordPlaceholder={passwordPlaceholder(d, ctx, data.hostHasPassword)}
          rdpDomain={protocol === "rdp" ? (host.rdp?.domain?.trim() || null) : null}
          fromVault={keptIn === "bitwarden" && d.item !== null && !d.userNameTouched}
          belowUserName={
            protocol === "rdp" ? (
              <RdpDomainLine userBox={d.userName} rdp={host.rdp} onClear={() => setRdp({ domain: null })} />
            ) : null
          }
        />
      )}

      {keptIn === "deskvnc" && protocol !== "boundary" && method !== "agent" ? (
        <ShareRow d={d} onSignIn={onSignIn} data={data} hosts={hosts} hostId={host.id ?? null} defaultName={defaultItemName} />
      ) : null}

      <OlderLogin d={d} onSignIn={onSignIn} />

      {protocol === "rdp" && gatewayNote(host.rdp) ? (
        <p className="text-xs text-tertiary">{gatewayNote(host.rdp)}</p>
      ) : null}

      {error ? (
        <p className="rounded-md bg-danger-subtle p-2.5 text-xs text-primary" role="alert" data-testid="sign-in-error">
          {error}
        </p>
      ) : null}
    </section>
  );
}

// ---------------------------------------------------------------------------
// DeskVNC: Login select, Change storage..., the move panel
// ---------------------------------------------------------------------------

function DeskvncLogin({
  d,
  onSignIn,
  protocol,
  method,
  data,
  hosts,
  defaultName,
  provider,
  running,
}: {
  d: SignInDraft;
  onSignIn: (next: SignInDraft) => void;
  protocol: ProtocolKind;
  method: LoginMethod;
  data: SignInData;
  hosts: HostProfile[];
  defaultName: string;
  provider: ProviderInfo | null;
  running: boolean;
}): ReactNode {
  const t = useT();
  const kind = method === "key-file" ? "ssh-key" : "password";
  // DeskVNC's own logins of the kind this method signs in with. A login kept
  // in Bitwarden is picked under Bitwarden, as its item.
  const offered = credentialsFor(data.credentials, protocol).filter((c) => !c.vault && c.kind === kind);
  const chosen = typeof d.login === "object" ? (offered.find((c) => c.id === (d.login as { credentialId: string }).credentialId) ?? null) : null;
  const value = d.login === "host" ? "host" : d.login === "new-shared" ? "new-shared" : (chosen?.id ?? "host");
  const caps = providerCaps(provider);

  // [Change storage...]: a shared password login, or this host's own saved
  // password, into Bitwarden. Only when Bitwarden can make an item.
  const canMove =
    method === "password" &&
    caps.create &&
    !d.move &&
    ((chosen !== null && chosen.hasSecret) || (d.login === "host" && data.hostHasPassword && d.initial.credentialId === null));

  return (
    <div className="space-y-3">
      <Field label={t("Login")}>
        <div className="flex gap-2">
          <Select
            aria-label={t("Login")}
            value={value}
            onChange={(e) => {
              const v = e.target.value;
              if (v === "host" || v === "new-shared") onSignIn(withLogin(d, v, data.credentials));
              else onSignIn(withLogin(d, { credentialId: v, kind }, data.credentials));
            }}
          >
            <option value="host">{t("This host only")}</option>
            {offered.map((c) => (
              <option key={c.id} value={c.id}>
                {loginOptionLabel(c, hostsUsing(c.id, hosts).length)}
              </option>
            ))}
            <option value="new-shared">{t("New shared login...")}</option>
          </Select>
          {canMove ? (
            <button
              type="button"
              className="btn-secondary shrink-0"
              onClick={() =>
                onSignIn(
                  chosen
                    ? withMove(d, "shared", "create", chosen.name)
                    : withMove(d, "host", "create", defaultName),
                )
              }
            >
              {t("Change storage...")}
            </button>
          ) : null}
        </div>
      </Field>

      {d.login === "new-shared" ? (
        <Field
          label={t("Login name")}
          hint={d.shareOwn ? t("Shares this login. Other hosts can then pick it.") : undefined}
        >
          <input
            className="field"
            value={d.sharedName}
            autoComplete="off"
            onChange={(e) => onSignIn({ ...d, sharedName: e.target.value })}
          />
        </Field>
      ) : null}

      {d.move ? <MovePanel d={d} onSignIn={onSignIn} data={data} chosen={chosen} running={running} /> : null}
    </div>
  );
}

/**
 * "Change storage...": move a shared login, or this host's own, into
 * Bitwarden. A shared login keeps its id, so every host that uses it
 * follows. Nothing moves until Save, whose label says so.
 */
function MovePanel({
  d,
  onSignIn,
  data,
  chosen,
  running,
}: {
  d: SignInDraft;
  onSignIn: (next: SignInDraft) => void;
  data: SignInData;
  chosen: SavedCredential | null;
  running: boolean;
}): ReactNode {
  const t = useT();
  const move = d.move!;
  const provider = data.provider;
  const target = move.target;

  return (
    <div className="space-y-3 rounded-md border border-subtle p-3" data-testid="move-panel">
      <p className="text-sm font-medium text-primary">{t("Move this login to Bitwarden")}</p>
      {move.scope === "shared" ? (
        <Segmented
          label={t("Move this login to Bitwarden")}
          value={target === "create" ? "create" : "existing"}
          options={[
            { value: "create" as const, label: t("Create a new item") },
            { value: "existing" as const, label: t("Use an item already there") },
          ]}
          onChange={(v) =>
            onSignIn(
              v === "create"
                ? withMove(d, "shared", "create", chosen?.name ?? "")
                : { ...d, move: { ...move, target: { itemId: "", itemName: null }, needsChoice: null }, creating: null },
            )
          }
        />
      ) : null}

      {target === "create" ? (
        <CreateRows d={d} onSignIn={onSignIn} destinations={data.destinations} />
      ) : provider?.state === "ready" ? (
        <div className="space-y-1.5">
          {target.itemId ? <p className="text-sm text-primary">{target.itemName ?? target.itemId}</p> : null}
          <VaultItemPicker
            provider={provider.id}
            onPick={(_ref, item) =>
              onSignIn({ ...d, move: { ...move, target: { itemId: item.id, itemName: item.name }, needsChoice: null } })
            }
          />
        </div>
      ) : provider ? (
        <InlineUnlock provider={provider} />
      ) : null}

      <MoveChoices
        needsChoice={move.needsChoice}
        passwordChoice={move.passwordChoice}
        userNameChoice={move.userNameChoice}
        onPassword={(c) => onSignIn(withMoveChoice(d, "password", c))}
        onUserName={(c) => onSignIn(withMoveChoice(d, "userName", c))}
      />

      <button
        type="button"
        className="text-xs text-accent hover:underline disabled:opacity-40"
        disabled={running}
        onClick={() => onSignIn({ ...d, move: null, creating: null })}
      >
        {t("Cancel")}
      </button>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Bitwarden: state row, picked item, picker, address match, create rows
// ---------------------------------------------------------------------------

function VaultLogin({
  d,
  onSignIn,
  protocol,
  address,
  addressTyped,
  port,
  data,
  onFill,
  onAction,
  actionLabel,
  defaultName,
}: {
  d: SignInDraft;
  onSignIn: (next: SignInDraft) => void;
  protocol: ProtocolKind;
  address: string;
  /**
   * The Address box holds text, parsed or not. `address` is "" for text that
   * does not parse, and that text is still the person's own.
   */
  addressTyped: boolean;
  port: number;
  data: SignInData;
  onFill: (to: { address: string; port: number | null }) => void;
  onAction: (a: ItemStateAction) => void;
  actionLabel: (a: ItemStateAction) => string;
  defaultName: string;
}): ReactNode {
  const t = useT();
  const provider = data.provider;
  const caps = providerCaps(provider);
  const desc = data.description;
  const locked = provider?.state === "locked";
  const ready = provider?.state === "ready";
  const state = itemStateLine(provider, desc);
  const validPort = Number.isInteger(port) && port >= 1 && port <= 65535 ? port : null;
  const near = address ? nearFor(address, validPort, protocol) : null;

  // The item as last seen until a describe has confirmed it.
  const item = d.item;
  const confirmed = item !== null && (item.fresh || desc !== null);
  const shown = item
    ? {
        name: desc?.name ?? item.itemName ?? item.itemId,
        username: desc ? desc.username : item.username,
        address: itemAddressLabel({ targets: desc?.targets ?? item.targets, uriCount: desc?.uriCount }),
      }
    : null;

  return (
    <div className="space-y-2">
      {!provider ? (
        <p className="text-xs text-tertiary" data-testid="vault-item-state">
          {t("{name} is not available on this computer.", { name: providerName("bitwarden") })}
        </p>
      ) : locked ? (
        <InlineUnlock provider={provider} />
      ) : state ? (
        <div className="space-y-1" data-testid="item-state">
          <p className="text-xs text-secondary">{state.text}</p>
          {state.actions.length > 0 ? (
            <div className="flex flex-wrap gap-2">
              {state.actions
                .filter((a) => a !== "create-new" || caps.create)
                .map((a) => (
                  <button key={a} type="button" className="btn-secondary" onClick={() => onAction(a)}>
                    {actionLabel(a)}
                  </button>
                ))}
            </div>
          ) : null}
        </div>
      ) : null}

      {shown ? (
        <div
          className={classNames("rounded-md border border-subtle px-2.5 py-1.5 text-sm", confirmed && !locked ? "" : "opacity-60")}
          data-testid="vault-item-picked"
        >
          <p className="truncate font-medium text-primary">
            {shown.name}
            {!confirmed || locked ? <span className="ml-1.5 text-xs font-normal text-tertiary">{t("(as last seen)")}</span> : null}
          </p>
          {shown.username || shown.address ? (
            <p className="truncate text-xs text-tertiary">
              {[shown.username, shown.address].filter(Boolean).join("  ")}
            </p>
          ) : null}
        </div>
      ) : null}

      {ready && provider ? (
        <VaultItemPicker
          provider={provider.id}
          near={near}
          disabled={d.pendingCreate !== null}
          onPick={(_ref, picked) => {
            const pick = pickFromItem(provider.id, picked);
            onSignIn(withItem(d, pick));
            // Item first: a host with no address takes the item's when it
            // has exactly one; several wait for "Use which address?". An
            // Address that does not parse is still typed text, so it is
            // never replaced here (the match rows speak for it instead).
            if (!addressTyped) {
              const m = addressMatch(picked, "", validPort ?? 0, protocol);
              if (m.kind === "fill") onFill(m.fill);
            }
          }}
          onCreate={caps.create ? () => onSignIn(withCreating(d, defaultName)) : undefined}
        />
      ) : null}

      {item && !d.creating ? (
        <AddressMatchRows d={d} onSignIn={onSignIn} protocol={protocol} address={address} port={validPort} desc={desc} onFill={onFill} />
      ) : null}

      {organizationLine(desc) ? <p className="text-xs text-warning">{organizationLine(desc)}</p> : null}

      {d.creating && !d.move ? <CreateRows d={d} onSignIn={onSignIn} destinations={data.destinations} /> : null}
    </div>
  );
}

function AddressMatchRows({
  d,
  onSignIn,
  protocol,
  address,
  port,
  desc,
  onFill,
}: {
  d: SignInDraft;
  onSignIn: (next: SignInDraft) => void;
  protocol: ProtocolKind;
  address: string;
  port: number | null;
  desc: ItemDescription | null;
  onFill: (to: { address: string; port: number | null }) => void;
}): ReactNode {
  const t = useT();
  const item = d.item!;
  const targets = desc?.targets ?? item.targets;
  const found = addressMatch({ targets }, address, port ?? 0, protocol);
  // An empty Address that was not filled on the pick (a similar name never
  // fills it, decision 2) is the chooser with one choice: a click fills it.
  const m: AddressMatch =
    found.kind === "fill" ? { kind: "choose", choices: addressChoices({ targets }, protocol) } : found;
  const line = addressMatchLine(m);
  const addable = canAddUri(desc) && address !== "" && port !== null;

  const useButton = (c: AddressChoice): ReactNode => (
    <button key={c.uri} type="button" className="btn-secondary" onClick={() => onFill(c.fill)}>
      {t("Use {uri}", { uri: c.uri })}
      {c.note ? <span className="ml-1.5 text-xs text-tertiary">{c.note}</span> : null}
    </button>
  );

  if (d.addUri && d.addUriFor) {
    return (
      <div className="flex items-baseline justify-between gap-3 text-xs" data-testid="address-match">
        <p className="text-secondary">{addUriLine(d.addUriFor.address)}</p>
        <button type="button" className="shrink-0 text-accent hover:underline" onClick={() => onSignIn({ ...d, addUri: false, addUriFor: null })}>
          {t("Undo")}
        </button>
      </div>
    );
  }
  if (!line) return null;

  const addButton = addable ? (
    <button type="button" className="btn-secondary" onClick={() => onSignIn(withAddUri(d, address, port!))}>
      {t("Add {addr} to the item", { addr: address })}
    </button>
  ) : null;

  return (
    <div className="space-y-1.5" data-testid="address-match">
      <p className={classNames("text-xs", m.kind === "matches" ? "text-secondary" : "text-warning")}>{line}</p>
      {m.kind === "choose" ? (
        <div className="flex flex-wrap gap-2">{m.choices.map(useButton)}</div>
      ) : m.kind === "mismatch" ? (
        <div className="flex flex-wrap gap-2">
          {m.choices.slice(0, 3).map(useButton)}
          {addButton}
        </div>
      ) : m.kind === "similar" ? (
        <div className="flex flex-wrap gap-2">
          {m.use ? useButton(m.use) : null}
          {addButton}
        </div>
      ) : null}
    </div>
  );
}

/** Item name, Save to, Collection and Folder for a new item (spec 1.4, Create). */
function CreateRows({
  d,
  onSignIn,
  destinations,
}: {
  d: SignInDraft;
  onSignIn: (next: SignInDraft) => void;
  destinations: Destinations | null;
}): ReactNode {
  const t = useT();
  const creating = d.creating ?? { itemName: "", destination: myVault() };
  const pending = d.pendingCreate !== null;
  const dest = creating.destination;
  const org = destinations?.organizations.find((o) => o.id === dest.organizationId) ?? null;
  const set = (patch: Partial<{ itemName: string; destination: Destination }>): void =>
    onSignIn({ ...d, creating: { ...creating, ...patch } });

  return (
    <div className="space-y-3" data-testid="create-rows">
      <Field label={t("Item name")}>
        <input
          className="field"
          value={creating.itemName}
          readOnly={pending}
          autoComplete="off"
          onChange={(e) => set({ itemName: e.target.value })}
        />
      </Field>
      <div className="grid grid-cols-2 gap-3">
        <Field label={t("Save to")}>
          <Select
            value={dest.organizationId ?? ""}
            disabled={pending}
            onChange={(e) =>
              set({ destination: { organizationId: e.target.value || null, collectionIds: [], folderId: dest.folderId } })
            }
          >
            <option value="">{t("My vault")}</option>
            {(destinations?.organizations ?? []).map((o) => (
              <option key={o.id} value={o.id}>
                {o.name}
              </option>
            ))}
          </Select>
        </Field>
        {org ? (
          <Field label={t("Collection")}>
            <Select
              value={dest.collectionIds[0] ?? ""}
              disabled={pending}
              onChange={(e) => set({ destination: { ...dest, collectionIds: e.target.value ? [e.target.value] : [] } })}
            >
              <option value="">{t("Choose a collection...")}</option>
              {org.collections.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name ?? c.id}
                </option>
              ))}
            </Select>
          </Field>
        ) : (
          <Field label={t("Folder")}>
            <Select
              value={dest.folderId ?? ""}
              disabled={pending}
              onChange={(e) => set({ destination: { ...dest, folderId: e.target.value || null } })}
            >
              <option value="">{t("No folder")}</option>
              {(destinations?.folders ?? []).map((f) => (
                <option key={f.id} value={f.id}>
                  {f.name ?? f.id}
                </option>
              ))}
            </Select>
          </Field>
        )}
      </div>
      {pending ? (
        <button type="button" className="text-xs text-accent hover:underline" onClick={() => onSignIn(withoutPendingCreate(d))}>
          {t("Remove")}
        </button>
      ) : null}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Lines under the boxes
// ---------------------------------------------------------------------------

/** "{domain} comes from the imported .rdp file. [Clear]" */
function RdpDomainLine({
  userBox,
  rdp,
  onClear,
}: {
  userBox: string;
  rdp: RdpSettings | null;
  onClear: () => void;
}): ReactNode {
  const t = useT();
  const line = rdpDomainLine(userBox, rdp);
  if (!line) return null;
  return (
    <p className="mt-1 flex items-baseline gap-2 text-xs text-tertiary" data-testid="rdp-domain-line">
      <span>{line}</span>
      <button type="button" className="text-accent hover:underline" onClick={onClear}>
        {t("Clear")}
      </button>
    </p>
  );
}

/** Share this host's login, or who else uses the shared one. */
function ShareRow({
  d,
  onSignIn,
  data,
  hosts,
  hostId,
  defaultName,
}: {
  d: SignInDraft;
  onSignIn: (next: SignInDraft) => void;
  data: SignInData;
  hosts: HostProfile[];
  hostId: string | null;
  defaultName: string;
}): ReactNode {
  const t = useT();
  const [show, setShow] = useState(false);
  if (d.move) return null;
  if (d.login === "host") {
    return (
      <button type="button" className="text-xs text-accent hover:underline" onClick={() => onSignIn(withShareOwn(d, defaultName))}>
        {t("Share this login with other hosts...")}
      </button>
    );
  }
  if (typeof d.login !== "object") return null;
  const id = d.login.credentialId;
  if (!data.credentials.some((c) => c.id === id)) return null;
  const others = hostsUsing(id, hosts).filter((h) => h.id !== hostId);
  const typed = (d.userNameTouched && d.userName !== "") || (d.passwordTouched && d.password !== "") || (d.passphraseTouched && d.passphrase !== "");
  return (
    <div className="text-xs text-tertiary" data-testid="used-by">
      <p className="flex items-baseline gap-2">
        <span>
          {others.length === 0
            ? t("Used by this host only.")
            : typed
              ? tn(others.length, "Changes reach 1 other host.", "Changes reach {count} other hosts.")
              : tn(others.length, "Used by this host and 1 other.", "Used by this host and {count} others.")}
        </span>
        {others.length > 0 ? (
          <button type="button" className="text-accent hover:underline" onClick={() => setShow((s) => !s)}>
            {t("Show")}
          </button>
        ) : null}
      </p>
      {show ? (
        <ul className="mt-1 list-disc pl-5">
          {others.map((h) => (
            <li key={h.id}>{h.friendlyName || h.address}</li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

/** "This host also has an older login ({user}). [Use it] [Delete it]" (spec 1.6). */
function OlderLogin({ d, onSignIn }: { d: SignInDraft; onSignIn: (next: SignInDraft) => void }): ReactNode {
  const t = useT();
  const line = olderLoginLine(d);
  if (!line) return null;
  return (
    <div className="flex flex-wrap items-baseline gap-2 text-xs text-tertiary" data-testid="older-login">
      <span>{line}</span>
      <button type="button" className="text-accent hover:underline" onClick={() => onSignIn(withOlderLogin(d))}>
        {t("Use it")}
      </button>
      {d.deleteOwnLogin ? null : (
        <button type="button" className="text-accent hover:underline" onClick={() => onSignIn(withDeleteOlderLogin(d))}>
          {t("Delete it")}
        </button>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Small controls
// ---------------------------------------------------------------------------

/** A row of buttons that acts as one radio group, the editor's segmented control. */
function Segmented<V extends string>({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: V;
  options: { value: V; label: string }[];
  onChange: (v: V) => void;
}): ReactNode {
  return (
    <div className="flex gap-1 rounded-md border border-subtle p-0.5" role="radiogroup" aria-label={label}>
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          role="radio"
          aria-checked={value === o.value}
          className={classNames(
            "flex-1 rounded-sm px-3 py-1.5 text-sm",
            value === o.value ? "bg-accent/12 font-medium text-accent" : "text-secondary hover:text-primary",
          )}
          onClick={() => onChange(o.value)}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}


