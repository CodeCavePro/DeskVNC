import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { act, createElement } from "react";
import { createRoot, type Root } from "react-dom/client";
import { PendingChanges } from "./PendingChanges";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

let root: Root;
let host: HTMLDivElement;

beforeEach(() => {
  host = document.createElement("div");
  document.body.appendChild(host);
  root = createRoot(host);
});

afterEach(() => {
  act(() => root.unmount());
  host.remove();
});

function render(props: Parameters<typeof PendingChanges>[0]): void {
  act(() => root.render(createElement(PendingChanges, props)));
}

function undoButtons(): HTMLButtonElement[] {
  return [...host.querySelectorAll("button")].filter((b) => b.textContent === "Undo");
}

describe("PendingChanges", () => {
  it("shows nothing when a Save changes nothing beyond the host", () => {
    render({ lines: [] });
    expect(host.innerHTML).toBe("");
  });

  it("lists what a Save does, under its title", () => {
    render({ lines: ["Bitwarden item Front desk: password changed.", "10.0.0.5 is added to the item."] });
    const box = host.querySelector('[data-testid="pending-changes"]')!;
    expect(box.textContent).toContain("When you save:");
    expect([...box.querySelectorAll("li")].map((li) => li.textContent)).toEqual([
      "Bitwarden item Front desk: password changed.",
      "10.0.0.5 is added to the item.",
    ]);
    expect(undoButtons()).toHaveLength(0);
  });

  it("offers [Undo] on the lines that can be taken back, and says which", () => {
    const undone: number[] = [];
    render({
      lines: ["A new Bitwarden item is made.", "10.0.0.5 is added to the item."],
      undoable: [false, true],
      onUndo: (i) => undone.push(i),
    });
    expect(undoButtons()).toHaveLength(1);
    act(() => undoButtons()[0].click());
    expect(undone).toEqual([1]);
  });
});
