/**
 * What a Save is about to do, listed above the buttons that do it.
 *
 * The host editor and the Logins screen both write to places the person
 * cannot see from where they are: a Bitwarden item other people may use, a
 * shared login other hosts sign in with, a login of this host's that goes
 * away. Each such write is one line here before it happens, so nothing
 * reaches a vault or another host without having been said first. The lines
 * themselves come from `lib/signIn.ts`, which also builds the plan they
 * describe, so the two cannot disagree.
 *
 * A plain list on purpose: it shows strings and offers an [Undo] beside the
 * ones that can be taken back. What an undo does is the caller's business.
 */
import type { ReactNode } from "react";
import { useT } from "../i18n";
import { pendingChangesTitle } from "../lib/signIn";

export function PendingChanges({
  lines,
  onUndo,
  undoable,
}: {
  lines: string[];
  /** [Undo] beside a line: called with the line's index. */
  onUndo?: (index: number) => void;
  /**
   * Which lines offer [Undo]. Without it every line does when `onUndo` is
   * given, which suits a caller whose every line can be taken back.
   */
  undoable?: boolean[];
}): ReactNode {
  const t = useT();
  if (lines.length === 0) return null;
  return (
    <div
      className="rounded-md border border-subtle bg-inset px-3 py-2 text-xs text-secondary"
      data-testid="pending-changes"
      aria-live="polite"
    >
      <p className="font-medium text-primary">{pendingChangesTitle()}</p>
      <ul className="mt-1 space-y-1">
        {lines.map((line, i) => (
          <li key={`${i} ${line}`} className="flex items-baseline justify-between gap-3">
            <span className="min-w-0">{line}</span>
            {onUndo && (undoable ? undoable[i] : true) ? (
              <button type="button" className="shrink-0 text-accent hover:underline" onClick={() => onUndo(i)}>
                {t("Undo")}
              </button>
            ) : null}
          </li>
        ))}
      </ul>
    </div>
  );
}
