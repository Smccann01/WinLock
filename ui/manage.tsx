import { useEffect, useState } from "react";
import { Search, RefreshCw, ShieldCheck, ChevronRight } from "lucide-react";
import type { View } from "./main";

type Row = {
  Name: string;
  Label: string;
  State: string;
  Detail: string;
  Refusal: string;
  Identity: string;
  Actions: string[] | null;
};
type Policy = {
  Enabled: boolean;
  Rules: string[];
  Version: number;
  Cooldown: number;
};
type Config = { Policy: Policy; Rules: string[]; Revision: string };
type Ticket = {
  ID: string;
  Group: string;
  Target: string;
  Action: string;
  Impact: string;
  Recovery: string;
  Expires: string;
  Reason: string;
};
export type AlertLog = {
  Enabled: boolean;
  Policy: Policy;
  Suppressed: number;
  Recent:
    | {
        Rule: string;
        At: string;
        Title: string;
        Evidence: string;
        Severity: string;
        Partial: boolean;
      }[]
    | null;
};
type Replay = {
  Count: number;
  Partial: number;
  Gaps: number;
  Suppressed: number;
  Emitted: number;
  First: string;
  Last: string;
  PerRule: Record<string, number>;
};
export type Management = {
  Simulate(policy: Policy): Promise<Replay>;
  PickFile(reason: string): Promise<Ticket>;
  Inventory(group: string): Promise<{ Rows: Row[] | null; Warning: string }>;
  AlertSettings(): Promise<Config>;
  Prepare(q: {
    Group: string;
    Target: string;
    Action: string;
    Reason: string;
    Revision?: string;
    Policy?: Policy;
    Decisions?: import("./decisions").Policy;
  }): Promise<Ticket>;
  Confirm(id: string): Promise<string>;
};
export const groups = [
  "WinLock",
  "Services",
  "Processes",
  "Listeners",
  "Startup",
  "Tasks",
  "Accounts",
  "Sessions",
  "Sign-ins",
  "Files",
  "Alerts",
  "Tools",
  "History",
];
const tools: Record<string, string> = {
  Services: "Windows Services",
  Processes: "Task Manager",
  Startup: "Task Manager",
  Sessions: "Task Manager",
  Accounts: "Local Users and Groups",
  Tasks: "Task Scheduler",
  "Sign-ins": "Event Viewer",
  Listeners: "Windows Firewall",
};
const labels: Record<string, string> = {
  "BL-01": "New image",
  "NET-01": "Remote service",
  "FIM-01": "File changed",
  "DRV-01": "Driver changed",
  "DRV-02": "Driver removed",
  "ID-01": "Failed sign-ins",
  "ID-02": "Identity change",
  "HM-01": "Peer match",
  "COR-01": "Correlated activity",
};
export function ManagementView({
  api,
  group,
  history,
  sample,
  setBusy,
  refresh,
  blocked,
}: {
  api: Management;
  group: string;
  history: string;
  sample?: View["Latest"];
  setBusy: (s: string) => void;
  refresh: () => void;
  blocked: boolean;
}) {
  const [simulation, simulate] = useState<Replay>();
  const [rows, show] = useState<Row[]>([]),
    [query, search] = useState(""),
    [state, filter] = useState("");
  const [note, reason] = useState(""),
    [warning, warn] = useState(""),
    [error, fail] = useState(""),
    [result, report] = useState("");
  const [current, select] = useState<Row>(),
    [ticket, preview] = useState<Ticket>(),
    [config, edit] = useState<Config>();
  const [loading, wait] = useState(true),
    [revision, reload] = useState(0),
    [limit, more] = useState(80);
  useEffect(() => {
    let live = true;
    wait(true);
    reason("");
    select(undefined);
    preview(undefined);
    warn("");
    show([]);
    filter("");
    more(80);
    edit(undefined);
    simulate(undefined);
    if (group === "History") {
      show(
        history
          .split("\n")
          .reverse()
          .flatMap((line) => {
            try {
              const x = JSON.parse(line);
              return [
                {
                  Name: x.action || "Action",
                  Label: x.at,
                  State: x.state,
                  Detail: [x.group, x.target, x.note, x.operator, x.id]
                    .filter(Boolean)
                    .join(" · "),
                  Refusal: "",
                  Identity: "",
                  Actions: null,
                },
              ];
            } catch {
              return [];
            }
          })
          .slice(0, 24),
      );
      wait(false);
      return;
    }
    const request =
      group === "Alerts"
        ? api.AlertSettings().then((v) => {
            if (live) edit(v);
          })
        : api.Inventory(group).then((v) => {
            if (live) {
              show(v.Rows || []);
              warn(v.Warning);
            }
          });
    request
      .catch((e) => {
        if (live) fail(String(e));
      })
      .finally(() => {
        if (live) wait(false);
      });
    return () => {
      live = false;
    };
  }, [revision, group, history, api]);
  useEffect(() => {
    if (!ticket) return;
    const timer = setTimeout(
      () => {
        preview(undefined);
        fail("Approval expired. Review again.");
      },
      Math.max(0, Date.parse(ticket.Expires) - Date.now()),
    );
    return () => clearTimeout(timer);
  }, [ticket]);
  const matches = rows.filter(
    (r) =>
      (!state || r.State === state) &&
      [r.Name, r.Label, r.Detail, r.State]
        .join(" ")
        .toLowerCase()
        .includes(query.trim().toLowerCase()),
  );
  const selected = current && matches.includes(current) ? current : matches[0];
  const tool = tools[group],
    settings = config?.Policy;
  const alerts = sample?.Alerts;
  const ready = !blocked && note.trim().length >= 5;
  async function prepare(action: string, target: string, kind = group) {
    setBusy("preview");
    fail("");
    report("");
    try {
      preview(
        action === "Watch file"
          ? await api.PickFile(note)
          : await api.Prepare({
              Group: kind,
              Target: target,
              Reason: note,
              Action: action,
              Revision: config?.Revision,
              Policy: settings,
            }),
      );
    } catch (e) {
      fail(String(e));
    } finally {
      setBusy("");
    }
  }
  async function confirm() {
    if (!ticket) return;
    setBusy("confirm");
    preview(undefined);
    fail("");
    report("");
    try {
      report(await api.Confirm(ticket.ID));
      reason("");
    } catch (e) {
      fail(String(e));
    } finally {
      setBusy("");
      refresh();
      reload((n) => n + 1);
    }
  }
  const change = (fields: Partial<Policy>) => {
    simulate(undefined);
    if (config) edit({ ...config, Policy: { ...config.Policy, ...fields } });
  };
  const reasonField = (
    <label>
      Reason for change or tool launch
      <input
        maxLength={256}
        value={note}
        onChange={(e) => reason(e.target.value)}
        placeholder="5 or more characters · recorded locally"
      />
    </label>
  );
  return (
    <section className="manage">
      <div className="adminLine">
        <h3>
          {group === "History"
            ? "Recent administrator actions"
            : group === "Alerts"
              ? "Automatic alerts"
              : group}
        </h3>
        <button
          disabled={loading || !!ticket}
          onClick={() => {
            fail("");
            report("");
            reload((n) => n + 1);
            refresh();
          }}
        >
          <RefreshCw />
          Reload
        </button>
      </div>
      {error && <div role="alert">{error}</div>}
      {warning && <div role="alert">{warning}</div>}
      {result && <p role="status">{result}</p>}
      {loading ? (
        <p role="status">Reading local state…</p>
      ) : ticket ? (
        <article className="actionCard">
          <strong>
            {ticket.Action} · {ticket.Target}
          </strong>
          <p>{ticket.Impact}</p>
          <p>{ticket.Recovery}</p>
          <p>Reason · {ticket.Reason}</p>
          <p>Expires {new Date(ticket.Expires).toLocaleTimeString()}</p>
          <div className="adminLine">
            <button onClick={() => preview(undefined)}>Cancel</button>
            <button className="primary" disabled={blocked} onClick={confirm}>
              <ShieldCheck />
              Continue to Windows approval
            </button>
          </div>
        </article>
      ) : group === "Alerts" ? (
        settings &&
        config && (
          <>
            <p>
              Keep selected findings in a local inbox while the service runs,
              even with this window closed. No blocking, file changes or
              automatic sharing.
            </p>
            <div className="adminLine">
              <label className="check">
                <input
                  type="checkbox"
                  checked={settings.Enabled}
                  onChange={(e) => change({ Enabled: e.target.checked })}
                />
                Record alerts
              </label>
              <label>
                Cooldown per rule (per file for FIM-01){" "}
                <select
                  value={settings.Cooldown}
                  onChange={(e) => change({ Cooldown: Number(e.target.value) })}
                >
                  {[1, 5, 15, 60].map((n) => (
                    <option key={n} value={n}>
                      {n} min
                    </option>
                  ))}
                </select>
              </label>
            </div>
            <div className="ruleGrid">
              {config.Rules.map((id) => (
                <label className="check" key={id}>
                  <input
                    type="checkbox"
                    checked={settings.Rules.includes(id)}
                    onChange={(e) =>
                      change({
                        Rules: e.target.checked
                          ? [...settings.Rules, id]
                          : settings.Rules.filter((v) => v !== id),
                      })
                    }
                  />
                  {labels[id]} <small>{id}</small>
                </label>
              ))}
            </div>
            <p>
              {!sample
                ? "No current sample"
                : (sample.Findings || []).filter((f) =>
                    settings.Rules.includes(f.Rule),
                  ).length +
                  " matching findings in current sample before cooldown"}{" "}
              · Service at last sample{" "}
              {sample ? (alerts?.Enabled ? "recording" : "paused") : "unknown"}
            </p>
            <button
              disabled={!settings.Rules.length}
              onClick={async () => {
                setBusy("replay");
                fail("");
                simulate(undefined);
                try {
                  simulate(await api.Simulate(settings));
                } catch (e) {
                  fail(String(e));
                } finally {
                  setBusy("");
                }
              }}
            >
              Simulate on recent history
            </button>
            {simulation && (
              <article className="actionCard" role="status">
                <strong>
                  Simulation · {simulation.Emitted} alerts from{" "}
                  {simulation.Count} samples
                </strong>
                <p>
                  {simulation.First} to {simulation.Last}
                </p>
                <p>
                  {Object.entries(simulation.PerRule)
                    .map(([id, n]) => id + " × " + n)
                    .join(" · ") || "No matches"}{" "}
                  · {simulation.Suppressed} suppressed
                </p>
                <p>
                  {simulation.Partial} partial samples · {simulation.Gaps} time
                  gaps. Assumes the rules are enabled with no prior cooldown. No
                  changes saved.
                </p>
              </article>
            )}
            {reasonField}
            <div className="adminLine">
              <button
                disabled={!ready || !settings.Rules.length}
                onClick={() => prepare("Save rules", "")}
              >
                Review settings
              </button>
            </div>
            <h3>Latest local alerts</h3>
            <p>
              Up to 64 entries · {alerts?.Suppressed ?? 0} repeats suppressed in
              this sample.
            </p>
            {alerts?.Recent?.map((a, i) => (
              <article className="actionCard" key={i}>
                <strong>
                  {a.Rule} · {a.Title}
                </strong>
                <p>
                  {a.At} · {a.Severity}
                  {a.Partial ? " · Partial coverage" : ""}
                </p>
                <p>{a.Evidence}</p>
              </article>
            ))}
          </>
        )
      ) : (
        <>
          <div className="adminLine">
            <Search />
            <input
              aria-label="Search inventory"
              placeholder={"Search " + group.toLowerCase()}
              value={query}
              onChange={(e) => {
                search(e.target.value);
                more(80);
              }}
            />
            <select
              aria-label="Filter state"
              value={state}
              onChange={(e) => {
                filter(e.target.value);
                more(80);
              }}
            >
              <option value="">All states</option>
              {Array.from(new Set(rows.map((r) => r.State)))
                .filter(Boolean)
                .sort()
                .map((s) => (
                  <option key={s}>{s}</option>
                ))}
            </select>
            <small>
              {matches.length} of {rows.length}
            </small>
          </div>
          {group === "Files" && (
            <>
              <p>
                Monitor up to 16 additional local files of 8 MiB or less. Use
                files readable by LocalService. Paths and digests may appear in
                reports.
              </p>
              {reasonField}
              <div className="adminLine">
                <button
                  disabled={!ready}
                  onClick={() => prepare("Watch file", "")}
                >
                  Choose file
                </button>
              </div>
            </>
          )}
          <div className="manageBody">
            <div className="inventory">
              {matches.slice(0, limit).map((r, i) => (
                <button
                  key={i}
                  aria-pressed={r === selected}
                  onClick={() => select(r)}
                >
                  <span>
                    {r.Name}
                    <small>{r.Label || r.State}</small>
                  </span>
                  <ChevronRight />
                </button>
              ))}
              {matches.length > limit && (
                <button onClick={() => more(limit + 80)}>Show more</button>
              )}
              {!matches.length && <p>No matching records.</p>}
            </div>
            <article className="actionCard">
              {selected && (
                <>
                  <strong>{selected.Name}</strong>
                  <p>{selected.State}</p>
                  <div className="opDetail">{selected.Detail}</div>
                  {selected.Refusal && <p>{selected.Refusal}</p>}
                </>
              )}
              {tool || selected?.Actions?.length ? (
                <>
                  {group !== "Files" && reasonField}
                  <div className="adminLine">
                    {selected?.Actions?.map((action) => (
                      <button
                        key={action}
                        disabled={!ready}
                        onClick={() => prepare(action, selected.Name)}
                      >
                        Review {action.toLowerCase()}
                      </button>
                    ))}
                    {tool && (
                      <button
                        disabled={!ready}
                        onClick={() => prepare("Open", tool, "Tools")}
                      >
                        Open {tool}
                      </button>
                    )}
                  </div>
                  {(tool || group === "Tools") && (
                    <small>
                      Windows opens separately. Select and verify the target
                      there. WinLock records the launch only.
                    </small>
                  )}
                </>
              ) : null}
            </article>
          </div>
        </>
      )}
    </section>
  );
}
