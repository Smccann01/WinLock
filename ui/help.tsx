import { controller, storeEdition } from "./edition";
import { useState } from "react";
import type { View } from "./main";
import { Download, BookOpen } from "lucide-react";
export type Counts = Record<
  | "Processes"
  | "Connections"
  | "Findings"
  | "Issues"
  | "ActivityGaps"
  | "Dropped",
  number | null
>;
export function Guide({
  sample,
  close,
}: {
  sample?: View["Latest"];
  close: () => void;
}) {
  const [snapshot] = useState(sample);
  const [message, set] = useState(""),
    [busy, wait] = useState(false);
  const counts: Counts = {
    Processes: snapshot?.Processes?.length ?? null,
    Connections: snapshot?.Network?.length ?? null,
    Findings: snapshot?.Findings?.length ?? null,
    Issues: snapshot?.Issues?.length ?? null,
    ActivityGaps: snapshot?.Activity?.Gaps ?? null,
    Dropped: snapshot?.Activity?.Dropped ?? null,
  };
  const desktop = window.go?.main.Desktop;
  async function save() {
    if (!desktop?.SaveSummary || busy) return;
    wait(true);
    set("");
    try {
      set(
        (await desktop.SaveSummary(counts))
          ? "Redacted summary saved."
          : "Save canceled.",
      );
    } catch {
      set("Could not save. Choose a new local JSON filename and try again.");
    } finally {
      wait(false);
    }
  }
  return (
    <>
      <div className="guideHead">
        <BookOpen />
        <h2>WinLock help</h2>
        <button onClick={close}>Close help</button>
      </div>
      <h3>Choose a response</h3>
      <dl>
        <dt>Protect</dt>
        <dd>
          Rehearse a decision with simulated results. No live filter is
          installed.
        </dd>
        <dt>Shadow Defense</dt>
        <dd>
          Evaluate live observations without blocking. Review abstentions and
          label outcomes against independent evidence.
        </dd>
        <dt>Live Defense</dt>
        <dd>
          Review a temporary restriction. Scalpel covers every instance at one
          program path. Shield covers all applications. Both affect new outbound
          TCP connections to the selected IP across all ports.
        </dd>
        <dt>Arm once</dt>
        <dd>
          Authorize one automatic Scalpel response in a separately enabled
          pilot. It can trigger immediately and stays authorized for up to ten
          minutes even after the dashboard closes.
        </dd>
      </dl>
      <h3>Stop and recover</h3>
      <p>
        Cancel a waiting authorization in Arm once and check for Canceled. After
        dispatch use Pause live or Release live. Check the matching receipt and
        verify connectivity independently. If the dashboard is unavailable, use
        {storeEdition ? "an elevated terminal with the Store alias enabled." : "the independent administrator console in the installed WinLock folder."}
      </p>
      <pre>{controller} live pause{"\n"}{controller} live status</pre>
      <p>
        Once the restriction ends, use <code>{controller} verify-rollback</code>{" "}
        if a receipt exists. Keep live defense paused if verification fails.
      </p>
      <h3>Keyboard controls</h3>
      <p>
        F1 opens this guide. In the control center, F6 moves between sections
        and content. Use arrow keys, Home or End to focus a section and Enter to
        open it. Escape closes the top dialog when idle.
      </p>
      <h3>Redacted summary</h3>
      <p>
        Only these counts from the latest local sample at help opening are
        included. Missing data is marked unavailable. The separate Export report
        button saves sensitive evidence and analyst notes.
      </p>
      <div className="countGrid">
        {Object.entries(counts).map(([name, n]) => (
          <div key={name}>
            {name === "ActivityGaps" ? "Activity gaps" : name}
            <strong>{n ?? "Unavailable"}</strong>
          </div>
        ))}
      </div>
      <button
        className="primary"
        disabled={busy || !snapshot || !desktop?.SaveSummary}
        onClick={save}
      >
        <Download />
        Save redacted summary
      </button>
      <p role="status">{message}</p>
    </>
  );
}
