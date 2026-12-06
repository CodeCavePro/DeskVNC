/**
 * "Sign in with..." from the Library's context menu: point one host, or a
 * whole selection, at one login in a single write.
 *
 * The choices are each host's own login, the shared logins every selected
 * host can use, and a Bitwarden item picked here. Nothing is typed and no
 * password moves: `assign_sign_in` only changes which login the hosts name,
 * so their own saved logins stay where they are and show in the editor as
 * an older login. Hosts the login does not fit (a key login for an RDP
 * host) are skipped by the shell, and the toast says which and why.
 */
import { useMemo, useState, type ReactNode } from "react";
import { useHosts } from "../state/HostsContext";
import { useToasts } from "../state/ToastContext";
import { assignSignIn, type AssignVaultItem } from "../lib/tauri";
import { hostProtocol, type AssignResult, type HostProfile, type SkipReason } from "../lib/types";
import { credentialFits, hostsUsing, loginOptionLabel } from "../lib/savedCredentials";
import { nearFor } from "../lib/secretProviders";
import { pickFromItem, type VaultItemPick } from "../lib/signIn";
import { Dialog } from "./primitives";
import { InlineUnlock, VaultItemPicker, useProviders } from "./PasswordSource";
import { tn, useT } from "../i18n";

/** What the dialog will point the hosts at. */
type Choice = { kind: "own" } | { kind: "credential"; id: string } | { kind: "vault"; pick: VaultItemPick | null };

/** "Reception: signs in with a key, not a password; Lab: ..." for the skipped toast. Rust sends a
 *  code rather than a sentence, so the reason is said in the person's language. */
function skippedReasons(
  skipped: AssignResult["skipped"],
  hosts: HostProfile[],
  t: ReturnType<typeof useT>,
): string {
  const why = (reason: SkipReason): string => {
    switch (reason) {
      case "missing":
        return t("the host is no longer there");
      case "key-only":
        return t("signs in with a key, not a password");
      case "does-not-fit":
        return t("cannot use a saved login");
    }
  };
  return skipped
    .map((s) => `${hosts.find((h) => h.id === s.hostId)?.friendlyName ?? s.hostId}: ${why(s.reason)}`)
    .join("; ");
}

export function SignInWithDialog({
  hostIds,
  onClose,
}: {
  hostIds: string[];
  onClose: () => void;
}): ReactNode {
  const t = useT();
  const { hosts, savedCredentials } = useHosts();
  const { push } = useToasts();
  const providers = useProviders();
  const provider = providers.find((p) => p.id === "bitwarden") ?? providers[0] ?? null;
  const [choice, setChoice] = useState<Choice>({ kind: "own" });
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const selected = useMemo(
    () => hostIds.map((id) => hosts.find((h) => h.id === id)).filter((h): h is HostProfile => h !== undefined),
    [hostIds, hosts],
  );
  // Only the logins every selected host can use: offering one that half of
  // them would skip makes the toast the first place the person learns it.
  const fitting = useMemo(() => {
    const protocols = [...new Set(selected.map(hostProtocol))];
    return (savedCredentials ?? [])
      .filter((c) => protocols.every((p) => credentialFits(c, p)))
      .sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: "base" }));
  }, [selected, savedCredentials]);

  // With one host the picker lists the items naming it first, as the editor does.
  const only = selected.length === 1 ? selected[0] : null;
  const near = only ? nearFor(only.address, only.port, hostProtocol(only)) : null;

  const ready = choice.kind !== "vault" || choice.pick !== null;

  const apply = async (): Promise<void> => {
    if (!ready || running) return;
    setRunning(true);
    setError(null);
    try {
      let name: string | null = null;
      let login: Parameters<typeof assignSignIn>[1];
      if (choice.kind === "own") {
        login = { credentialId: null };
      } else if (choice.kind === "credential") {
        login = { credentialId: choice.id };
        name = fitting.find((c) => c.id === choice.id)?.name ?? null;
      } else {
        const pick = choice.pick as VaultItemPick;
        const vaultItem: AssignVaultItem = {
          provider: pick.provider,
          itemId: pick.itemId,
          itemName: pick.itemName,
          username: pick.username,
          targets: pick.targets,
        };
        login = { vaultItem };
        name = pick.itemName ?? pick.itemId;
      }
      const result = await assignSignIn(hostIds, login);
      const n = result.assigned.length;
      if (n > 0) {
        push(
          "success",
          name === null
            ? tn(n, "1 host now signs in with its own login.", "{count} hosts now sign in with their own login.")
            : tn(n, "1 host now signs in with {name}.", "{count} hosts now sign in with {name}.", { name }),
        );
      }
      if (result.skipped.length > 0) {
        push(
          "warning",
          tn(result.skipped.length, "1 host was skipped: {reasons}", "{count} hosts were skipped: {reasons}", {
            reasons: skippedReasons(result.skipped, hosts, t),
          }),
        );
      }
      onClose();
    } catch (err) {
      setError(err && typeof err === "object" && "message" in err ? String(err.message) : String(err));
    } finally {
      setRunning(false);
    }
  };

  const radio = (key: string, checked: boolean, label: string, onSelect: () => void): ReactNode => (
    <label key={key} className="flex items-center gap-2 text-sm text-primary">
      <input type="radio" name="sign-in-with" checked={checked} onChange={onSelect} disabled={running} />
      <span className="min-w-0 truncate">{label}</span>
    </label>
  );

  return (
    <Dialog
      title={tn(hostIds.length, "Sign in with", "Sign in with ({count} hosts)")}
      onClose={running ? () => {} : onClose}
      width={480}
    >
      <form
        className="space-y-3"
        onSubmit={(e) => {
          e.preventDefault();
          void apply();
        }}
      >
        <div className="space-y-1.5" role="radiogroup" aria-label={t("Login")}>
          {radio(
            "own",
            choice.kind === "own",
            tn(hostIds.length, "This host's own login", "Each host's own login"),
            () => setChoice({ kind: "own" }),
          )}
          {fitting.map((c) =>
            radio(
              c.id,
              choice.kind === "credential" && choice.id === c.id,
              loginOptionLabel(c, hostsUsing(c.id, hosts).length),
              () => setChoice({ kind: "credential", id: c.id }),
            ),
          )}
          {provider
            ? radio("vault", choice.kind === "vault", t("Bitwarden item..."), () =>
                setChoice({ kind: "vault", pick: choice.kind === "vault" ? choice.pick : null }),
              )
            : null}
        </div>

        {choice.kind === "vault" && provider ? (
          <div className="space-y-1.5 pl-6" data-testid="sign-in-with-item">
            {choice.pick ? <p className="text-sm text-primary">{choice.pick.itemName ?? choice.pick.itemId}</p> : null}
            {provider.state === "ready" ? (
              <VaultItemPicker
                provider={provider.id}
                near={near}
                disabled={running}
                onPick={(_ref, item) => setChoice({ kind: "vault", pick: pickFromItem(provider.id, item) })}
              />
            ) : (
              <InlineUnlock provider={provider} />
            )}
          </div>
        ) : null}

        {error ? (
          <p className="text-xs text-danger" role="alert">
            {error}
          </p>
        ) : null}

        <div className="flex justify-end gap-2">
          <button type="button" className="btn-secondary" onClick={onClose} disabled={running}>
            {t("Cancel")}
          </button>
          <button type="submit" className="btn-primary" disabled={!ready || running}>
            {t("Save")}
          </button>
        </div>
      </form>
    </Dialog>
  );
}
