import { storeEdition } from "./edition";
import { useEffect, useState } from "react";
import type { View } from "./main";
import type { Management } from "./manage";
export type Policy = {
  Version: number;
  Revision: number;
  Owner: string;
  Enabled: boolean;
  FileThreshold: number;
  FailureThreshold: number;
  Window: number;
  Cooldown: number;
  Exclude: string[] | null;
};
type Row = {
  At: string;
  Rule: string;
  Target: string;
  Outcome: string;
  Reason: string;
};
export type DecisionLog = {
  Policy: Policy;
  Warning: string;
  Recent: Row[] | null;
};
type Result = {
  Samples: number;
  Reviews: number;
  Excluded: number;
  Suppressed: number;
  Gaps: number;
  Rows: Row[] | null;
};
export type DecisionAPI = {
  DecisionSettings(): Promise<{ Policy: Policy; Revision: string }>;
  ReplayDecisions(p: Policy): Promise<Result>;
};
function Rows({ rows }: { rows?: Row[] | null }) {
  return (
    <div className="decisionRows">
      {rows?.length ? (
        rows.map((r, i) => (
          <article key={i}>
            <small>
              {new Date(r.At).toISOString().slice(0, 19).replace("T", " ")} UTC
              · {r.Rule}
            </small>
            <p>
              <b data-outcome={r.Outcome}>{r.Outcome}</b> · {r.Target}
            </p>
            <span>{r.Reason}</span>
          </article>
        ))
      ) : (
        <p>No decisions recorded.</p>
      )}
    </div>
  );
}
export function Decisions({
  api,
  sample,
  blocked,
  setBusy,
}: {
  api: DecisionAPI & Management;
  sample?: View["Latest"];
  blocked: boolean;
  setBusy: (s: string) => void;
}) {
  const [policy, set] = useState<Policy>(),
    [revision, rev] = useState(""),
    [paths, pathsSet] = useState(""),
    [reason, note] = useState(""),
    [err, error] = useState(""),
    [message, info] = useState(""),
    [report, show] = useState<Result>(),
    [ticket, preview] = useState<Awaited<ReturnType<Management["Prepare"]>>>();
  const live = sample?.Decisions;
  async function reload() {
    set(undefined);
    preview(undefined);
    show(undefined);
    note("");
    error("");
    try {
      const c = await api.DecisionSettings();
      set(c.Policy);
      rev(c.Revision);
      pathsSet((c.Policy.Exclude || []).join("\n"));
    } catch (e) {
      error(String(e));
    }
  }
  useEffect(() => {
    void reload();
  }, []);
  function reset() {
    preview(undefined);
    show(undefined);
    error("");
    info("");
  }
  async function run(mode: string) {
    if (!policy) return;
    setBusy(mode);
    error("");
    info("");
    const p = {
      ...policy,
      Revision: policy.Revision + 1,
      Exclude: paths
        .split("\n")
        .map((x) => x.trim())
        .filter(Boolean),
    };
    try {
      if (mode === "Replay") {
        preview(undefined);
        show(await api.ReplayDecisions(p));
      }
      if (mode === "Preview") {
        preview(
          await api.Prepare({
            Group: "Decisions",
            Target: "Review",
            Action: "Save decisions",
            Reason: reason,
            Revision: revision,
            Decisions: p,
          }),
        );
      }
      if (mode === "Save" && ticket) {
        preview(undefined);
        info(await api.Confirm(ticket.ID));
        await reload();
      }
    } catch (e) {
      error(String(e));
    } finally {
      setBusy("");
    }
  }
  return (
    <section className="manage decisions">
      <div className="adminLine">
        <h3>Automated decisions</h3>
        <button
          onClick={() => {
            info("");
            void reload();
          }}
        >
          Reload settings
        </button>
      </div>
      <p>
        Review only · WinLock never blocks a connection or changes a file from
        these rules.
      </p>
      <div className="actionCard">
        <strong>Collector health</strong>
        <p>
          Security log · {sample?.SecurityRead || "Unknown"}　 Live Security ·{" "}
          {sample?.Activity?.Security || "Unknown"}　 Directory ·{" "}
          {sample?.Activity?.Directory || "Unknown"}
        </p>
        <small>
          Stream gaps {sample?.Activity?.Gaps ?? "—"} · Dropped events{" "}
          {sample?.Activity?.Dropped ?? "—"} · A successful read does not verify
          audit policy.
        </small>
        <details open={sample?.SecurityRead === "Access denied"}>
          <summary>Review Security log permissions</summary>
          <p>
          {storeEdition ? (
            <>The Store observer uses LocalService. Security events depend on Windows audit policy and event log permissions. Ask your Windows administrator to review coverage. The Academy audit script targets a separate installation.</>
          ) : (
            <>
            From the matching release folder in elevated PowerShell, inspect{" "}
            <code>.\Set-WinLockAudit.ps1 -Action Status</code>. Use{" "}
            <code>-Action AccessOnly</code> to grant WinLock read access without
            changing audit categories. This exposes Security records to the
            service and restarts it. Use <code>-Action Restore</code> to undo
            before uninstalling.
            </>
          )}
          </p>
        </details>
      </div>
      {err && <p role="alert">{err}</p>}
      {message && <p role="status">{message}</p>}
      {live?.Warning && <p role="alert">Evaluation paused · {live.Warning}</p>}
      <div className="manageBody">
        {policy && (
          <div className="actionCard">
            <h3>Review policy · v{policy.Version}</h3>
            <small>
              Saved revision {policy.Revision} ·{" "}
              {policy.Owner || "Factory defaults"}
            </small>
            <label className="check">
              <input
                type="checkbox"
                checked={policy.Enabled}
                onChange={(e) => {
                  reset();
                  set({ ...policy, Enabled: e.target.checked });
                }}
              />
              Record review decisions
            </label>
            <div className="decisionFields">
              {(
                [
                  ["FileThreshold", "Changes per file", 30],
                  ["FailureThreshold", "Failed sign-ins per device", 100],
                  ["Window", "Window (minutes)", 60],
                  ["Cooldown", "Cooldown (minutes)", 1440],
                ] as const
              ).map(([k, label, max]) => (
                <label key={k}>
                  {label}
                  <input
                    type="number"
                    min={1}
                    max={max}
                    value={policy[k] || ""}
                    onChange={(e) => {
                      reset();
                      set({ ...policy, [k]: Number(e.target.value) });
                    }}
                  />
                </label>
              ))}
            </div>
            <label>
              Excluded file paths · one per line
              <textarea
                value={paths}
                onChange={(e) => {
                  reset();
                  pathsSet(e.target.value);
                }}
              />
            </label>
            <small>
              Exact paths only. Exclusions affect recommendations. Incident
              capture continues.
            </small>
            <button onClick={() => run("Replay")}>Replay recent history</button>
            <label>
              Reason for policy change
              <input
                value={reason}
                onChange={(e) => {
                  preview(undefined);
                  note(e.target.value);
                }}
              />
            </label>
            <button
              disabled={blocked || reason.trim().length < 5}
              onClick={() => run("Preview")}
            >
              Preview policy
            </button>
            {ticket && (
              <div>
                <p className="opDetail">{ticket.Target}</p>
                <p>
                  {ticket.Impact} {ticket.Recovery}
                </p>
                <button onClick={() => preview(undefined)}>Cancel</button>
                <button disabled={blocked} onClick={() => run("Save")}>
                  Confirm in Windows
                </button>
              </div>
            )}
          </div>
        )}
        <div className="actionCard">
          {report ? (
            <>
              <h3>Replay · {report.Samples} samples</h3>
              <p>
                Assumes recording on and empty counters. No settings changed.
              </p>
              <p>
                Reviews {report.Reviews} · Excluded {report.Excluded} ·
                Cooldowns {report.Suppressed} · Gaps {report.Gaps}
              </p>
              <button onClick={() => show(undefined)}>
                Back to service results
              </button>
              <Rows rows={report.Rows} />
            </>
          ) : (
            <>
              <h3>Service results</h3>
              <p>
                {live?.Policy?.Enabled
                  ? "Recording · revision " + live.Policy.Revision
                  : "Recording off or awaiting first sample"}
              </p>
              <Rows rows={live?.Recent} />
            </>
          )}
        </div>
      </div>
    </section>
  );
}
