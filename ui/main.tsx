import { storeEdition } from "./edition";
import { identity, IdentityDetails } from "./evidence";
import { DefenseOverview, RecoveryBar, useDefense } from "./center";
import { Investigate, type DeskAPI } from "./watch";
import { AdminPanel, type AdminAPI } from "./admin";
import { useState, useEffect, useRef } from "react";
import { createRoot } from "react-dom/client";
import {
  ShieldCheck,
  Monitor,
  Download,
  RefreshCw,
  Upload,
  Search,
  ChevronRight,
  ChevronDown,
  Play,
  Pause,
  Radio,
  Activity,
  Layers,
  Network,
  ScanEye,
  FileCheck2,
  TriangleAlert,
  CheckCircle2,
  Server,
} from "lucide-react";
import "./style.css";
import type { LiveMatch } from "./mesh";
import { Exchange, type Membership } from "./exchange";
import type { Device } from "./fleet";
import { Overview, correlate, sanitize, type Signal } from "./mesh";
import { Hexagon } from "lucide-react";

type Finding = {
  Rule: string;
  Severity: string;
  Title: string;
  Evidence: string;
  Action: string;
};
type Entry = { Time: string; Source: string; Level: string; Detail: string };
type Stream = {
  Events: Entry[] | null;
  Security: string;
  Directory: string;
  Dropped: number;
  Gaps: number;
};
function ActivityPanel({
  saved,
  pending,
}: {
  saved: Stream;
  pending?: Stream;
}) {
  const source = pending?.Security ? pending : saved;
  const rows = [...(saved.Events ?? []), ...(pending?.Events ?? [])].reverse();
  return (
    <details className="membership stream">
      <summary>
        <Activity />
        Activity · {rows.length} events ·{" "}
        {saved.Dropped + (pending?.Dropped ?? 0)} dropped ·{" "}
        {saved.Gaps + (pending?.Gaps ?? 0)} gaps
      </summary>
      <p>
        Security log · {source.Security} &nbsp; / &nbsp; Installation directory
        · {source.Directory}
      </p>
      <p>
        Current and previous collection intervals. Process and TCP events depend
        on Windows audit settings.
      </p>
      {source.Security !== "Subscribed" && (
        <p>
          {storeEdition ? (
            <>The Store observer uses LocalService. Security events depend on Windows audit policy and event log permissions. Ask your Windows administrator to review coverage. The Academy audit script targets a separate installation.</>
          ) : (
            <>
          For optional process and connection monitoring, run
          Set-WinLockAudit.ps1 from the Windows ZIP in elevated PowerShell.
          Review the changes before enabling them. Run the guide again to
          restore your settings.
            </>
          )}
        </p>
      )}
      <ol>
        {rows.map((e, i) => (
          <li key={i}>
            <small>
              {e.Time} · {e.Source}
            </small>{" "}
            {e.Detail}
          </li>
        ))}
      </ol>
    </details>
  );
}
export type View = {
  Launch?: string;
  InboxWarning?: string;
  ActiveIncidents?: number;
  Pending?: Stream;
  Forwarding?: string;
  Latest: {
    Reviews?: { Rule: string; Target: string }[];
    SecurityRead?: string;
    Decisions?: import("./decisions").DecisionLog;
    Alerts?: import("./manage").AlertLog;
    Activity?: Stream;
    Host: string;
    At: string;
    OS: string;
    Issues: string[] | null;
    Processes: { PID: number; Parent: number; Name: string }[] | null;
    Started?: Record<number, string>;
    Images?: Record<number, { Path: string; Digest: string }>;
    MatchedOwners?: {
      PID: number;
      Peer: string;
      Started: string;
      Shared: boolean;
      Until: string;
      Image: { Path: string; Digest: string };
    }[];
    Network:
      | { PID: number; Remote: string; Local: string; State: string }[]
      | null;
    Files: Record<string, string> | null;
    Drivers: Record<string, string> | null;
    Baseline: { Samples: number; Images: string[]; Peers: string[] };
    FeedSize: number;
    FeedSource?: string;
    ReviewedBans?: string[];
    ReviewedUntil?: Record<string, string>;
    Findings: Finding[] | null;
  };
  Timeline: Entry[] | null;
};
declare global {
  interface Window {
    replay?: View[][];
    signals?: Signal[];
    go: {
      main: {
        Desktop?: {
          SaveSummary?(counts: import("./help").Counts): Promise<boolean>;
          SaveReport(body: string): Promise<boolean>;
        };
        Desk?: DeskAPI;
        Admin?: AdminAPI;
        Membership?: Membership;
        Console: { Snapshot(): Promise<View> };
      };
    };
  }
}
const bridge = document.documentElement.dataset.bridge === "true";
const lab = !!window.replay;
const tabs = ["Findings", "Activity", "Processes", "Network", "Integrity"];
const clock = (x: string) => new Date(x).toISOString().slice(11, 19);
function download(data: unknown) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(
    new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }),
  );
  a.download = "WinLock-report.json";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
function valid(v: View) {
  const s = v?.Latest;
  const strings = (...values: unknown[]) =>
    values.every((x) => typeof x === "string");
  const items = (rows: any, check: (x: any) => boolean) =>
    rows == null || (Array.isArray(rows) && rows.every((x) => x && check(x)));
  return (
    s &&
    strings(s.Host, s.At, s.OS) &&
    Number.isFinite(Date.parse(s.At)) &&
    items(s.Findings, (f) =>
      strings(f.Title, f.Action, f.Rule, f.Severity, f.Evidence),
    ) &&
    items(s.Issues, (i) => strings(i)) &&
    items(
      s.Processes,
      (p) =>
        strings(p.Name) &&
        Number.isInteger(p.PID) &&
        Number.isInteger(p.Parent),
    ) &&
    items(
      s.Network,
      (c) => strings(c.Remote, c.Local, c.State) && Number.isInteger(c.PID),
    ) &&
    items(
      v.Timeline,
      (e) =>
        strings(e.Time, e.Source, e.Level, e.Detail) &&
        Number.isFinite(Date.parse(e.Time)),
    ) &&
    [s.Files, s.Drivers].every(
      (m) => !m || Object.values(m).every((x) => typeof x === "string"),
    ) &&
    Number.isInteger(s.Baseline?.Samples) &&
    Number.isInteger(s.FeedSize)
  );
}
function Chart({ events, end }: { events: Entry[]; end: string }) {
  const bins = Array.from({ length: 24 }, () => [0, 0, 0]);
  for (const e of events) {
    const delta = Date.parse(end) - Date.parse(e.Time);
    if (delta < 0 || delta >= 720000) continue;
    bins[23 - Math.floor(delta / 30000)][
      e.Level === "Error" ? 2 : e.Level === "Warning" ? 1 : 0
    ]++;
  }
  const max = Math.max(1, ...bins.map(([a, b, c]) => a + b + c));
  return (
    <div className="chart">
      <div className="line">
        <strong>
          <Activity />
          Event volume
        </strong>
        <span className="legend">
          <i />
          Info
          <i />
          Warning
          <i />
          Error
        </span>
      </div>
      <div className="bars">
        {bins.map((values, i) => (
          <div key={i} title={values.join(" / ") + " info / warning / error"}>
            {values.map((n, k) => (
              <i key={k} style={{ height: (n / max) * 100 + "%" }} />
            ))}
          </div>
        ))}
      </div>
      <div className="axis">
        <span>12 min ago</span>
        <span>6 min ago</span>
        <span>Latest</span>
      </div>
    </div>
  );
}
function App() {
  const admin = !lab && !bridge ? window.go?.main.Admin : undefined;
  const defense = useDefense(admin);
  const [route, navigate] = useState<{ name: string }>();
  const go = (name: string) => navigate({ name });
  const [compact, collapse] = useState(false);
  const [fleet, setFleet] = useState<View[][]>(window.replay ?? []);
  const [cases, setCases] = useState(false);
  const [liveMatches, setLiveMatches] = useState<LiveMatch[]>([]);
  const [devices, setDevices] = useState<Device[]>([]);
  const [overview, showOverview] = useState(lab || bridge);
  const [signals, setSignals] = useState<Signal[]>(window.signals ?? []);
  const [host, setHost] = useState(0);
  const [index, setIndex] = useState(11);
  const [playing, play] = useState(false);
  const [tab, select] = useState(0);
  const [query, search] = useState("");
  const [severity, filter] = useState("");
  const [error, fail] = useState("");
  const [open, expand] = useState(-1);
  const [busy, setBusy] = useState(false);
  const refreshing = useRef(false);
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState("");
  async function exportReport(data: unknown) {
    const desktop = !lab && !bridge ? window.go?.main.Desktop : undefined;
    if (!desktop) {
      download(data);
      return;
    }
    setSaving(true);
    setSaved("");
    try {
      const ok = await desktop.SaveReport(JSON.stringify(data));
      setSaved(ok ? "Report saved. Keep this file private." : "Save canceled.");
    } catch (e) {
      setSaved("Could not save this report. " + String(e));
    } finally {
      setSaving(false);
    }
  }
  const [notes, note] = useState<Record<string, string>>({});
  const frames = fleet[host] ?? fleet[0] ?? [];
  const v = frames[Math.min(index, frames.length - 1)];
  const s = v?.Latest;
  const findings = s?.Findings ?? [];
  const processes = s?.Processes ?? [];
  const peers = s?.Network ?? [];
  const events = v?.Timeline ?? [];
  const key = host + "@" + s?.Host + "@" + (lab || bridge ? s?.At : "live");
  function change(n: number) {
    select(n);
    search("");
    filter("");
    expand(-1);
  }
  async function refresh() {
    if (refreshing.current) return;
    refreshing.current = true;
    setBusy(true);
    try {
      if (bridge) {
        const res = await fetch("data", { cache: "no-store" });
        if (!res.ok) throw Error("Console unavailable");
        const data = await res.json();
        const views: View[] = data.Reports ?? [];
        if (!views.every(valid)) throw Error("Invalid report format");
        setCases(!!data.Cases);
        setLiveMatches(data.Live ?? []);
        setDevices(data.Devices ?? []);
        setSignals(sanitize(data.Events ?? []));
        setFleet(views.map((v) => [v]));
        setHost((i) => (i < views.length ? i : 0));
        fail((data.Issues ?? []).join(" · "));
        return;
      }
      const next = await window.go.main.Console.Snapshot();
      setFleet([[next]]);
      fail("");
    } catch (e) {
      if (bridge) {
        setDevices([]);
        setLiveMatches([]);
      }
      fail(String(e));
    } finally {
      refreshing.current = false;
      setBusy(false);
    }
  }
  useEffect(() => {
    if (lab) return;
    refresh();
    const t = setInterval(refresh, 15000);
    return () => clearInterval(t);
  }, []);
  useEffect(() => {
    if (!playing) return;
    if (index >= frames.length - 1) {
      play(false);
      return;
    }
    const t = setTimeout(() => setIndex((i) => i + 1), 1600);
    return () => clearTimeout(t);
  }, [playing, index, frames.length]);
  async function load(files: File[]) {
    try {
      if (!files.length) return;
      if (
        files.length > 30 ||
        files.reduce((n, f) => n + f.size, 0) > 32 * 1024 * 1024
      )
        throw Error("Select up to 30 snapshots under 32 MiB combined");
      const imported: Record<string, string> = {};
      const linux: Signal[] = [];
      const reports = await Promise.all(
        files.map(async (f) => {
          const report = JSON.parse(await f.text());
          if (Array.isArray(report)) {
            linux.push(...sanitize(report));
            return [];
          }
          if (report.Synthetic) throw Error("Choose live control exports only");
          const v = report.Snapshot ?? report;
          if (!valid(v)) throw Error("Invalid WinLock snapshot");
          if (typeof report.AnalystNote === "string")
            imported[v.Latest.Host + "@" + v.Latest.At] = report.AnalystNote;
          return [v];
        }),
      );
      if (linux.length > 500) throw Error("Select up to 500 Linux events");
      setSignals(linux);
      showOverview(linux.length > 0 || !reports.some((r) => r.length));
      setFleet(reports.filter((r) => r.length));
      setHost(0);
      setIndex(0);
      change(0);
      play(false);
      fail("");
      note(
        Object.fromEntries(
          reports
            .filter((r) => r.length)
            .map(([v], i) => {
              const k = v.Latest.Host + "@" + v.Latest.At;
              return [i + "@" + k, imported[k] ?? ""];
            }),
        ),
      );
    } catch (err) {
      fail(String(err));
    }
  }
  const synthetic = lab && fleet === window.replay;
  const views = fleet.map((group) => group[Math.min(index, group.length - 1)]);
  const linux = synthetic
    ? signals.filter((e) => Date.parse(e.timestamp) <= Date.parse(s.At))
    : signals;
  const links = correlate(views, linux);
  const age = s ? defense.now - Date.parse(s.At) : Infinity;
  const stale = !lab && s && !(age >= -5000 && age <= 120000);
  const fresh = error || stale ? undefined : s;
  const matches = (...args: unknown[]) =>
    args.join(" ").toLowerCase().includes(query.trim().toLowerCase());
  const stats = [
    {
      name: "Findings",
      count: findings.length,
      Icon: ScanEye,
      desc:
        findings.filter((f) => f.Severity === "High").length + " high priority",
    },
    {
      name: "Activity",
      count: events.length,
      Icon: Activity,
      desc: "Recent events",
    },
    {
      name: "Processes",
      count: s?.Processes?.length ?? "—",
      Icon: Layers,
      desc: "Running images",
    },
    {
      name: "Network",
      count: s?.Network?.length ?? "—",
      Icon: Network,
      desc: "TCP endpoints",
    },
  ];
  const owners = new Map<number, string>();
  for (const p of processes) owners.set(p.PID, owners.has(p.PID) ? "" : p.Name);
  const rows =
    tab === 1
      ? events
          .filter((e) => !severity || e.Level === severity)
          .map((e) => [clock(e.Time), e.Level, e.Source, e.Detail])
      : tab === 2
        ? processes.map((p) => [
            p.Name,
            p.PID,
            p.Parent,
            processes.find((x) => x.PID === p.Parent)?.Name ?? "—",
          ])
        : tab === 3
          ? peers.map((c) => {
              const name = owners.get(c.PID);
              return [
                c.Local,
                c.Remote,
                c.State,
                c.PID,
                name || "—",
                identity(s, c, name),
              ];
            })
          : tab === 4
            ? [
                ...Object.entries(s?.Files ?? {}).map(([n, d]) => [
                  "File",
                  n,
                  d,
                ]),
                ...Object.entries(s?.Drivers ?? {}).map(([n, d]) => [
                  "Driver",
                  n,
                  d,
                ]),
              ]
            : [];
  const header = [
    [],
    ["UTC", "Level", "Source", "Event"],
    ["Image", "PID", "Parent PID", "Parent image"],
    ["Local", "Remote", "State", "PID", "Image", "Identity evidence"],
    ["Type", "Name", "SHA-256 or registration"],
  ][tab];
  const shown = rows.filter((r) => matches(...r));
  const filtered = findings.filter(
    (f) =>
      (!severity || f.Severity === severity) &&
      matches(f.Rule, f.Title, f.Evidence),
  );
  const resultCount = tab ? shown.length : filtered.length;
  return (
    <>
      <header>
        <strong className="brand">
          <ShieldCheck />
          {storeEdition ? "WinLock Control Center" : "WinLock"}
        </strong>
        <span className="mode">
          {synthetic
            ? "REPLAY LAB"
            : lab
              ? "OFFLINE REVIEW"
              : bridge
                ? "LOCAL BRIDGE"
                : "LOCAL PC"}
        </span>
        <div className="right">
          {!lab && !bridge && window.go?.main.Desk && (
            <Investigate api={window.go.main.Desk} />
          )}
          {!lab && !bridge && window.go?.main.Admin && (
            <AdminPanel
              api={window.go.main.Admin}
              model={defense}
              route={route}
              sample={fresh}
              refresh={refresh}
            />
          )}
          {lab ? (
            <>
              <label className="button">
                <Upload />
                Import reports
                <input
                  type="file"
                  multiple
                  accept=".json"
                  onChange={(e) => {
                    load(Array.from(e.target.files ?? []));
                    e.target.value = "";
                  }}
                />
              </label>
              {!synthetic && (
                <button
                  onClick={() => {
                    setFleet(window.replay!);
                    showOverview(true);
                    setSignals(window.signals ?? []);
                    note({});
                    fail("");
                    setHost(0);
                    setIndex(11);
                    change(0);
                  }}
                >
                  Back to lab
                </button>
              )}
            </>
          ) : (
            <button
              disabled={busy}
              onClick={() => {
                void refresh();
                void defense.refresh();
              }}
            >
              <RefreshCw />
              Refresh
            </button>
          )}
          <button
            className="primary"
            disabled={saving || (!v && !linux.length && !liveMatches.length)}
            onClick={() =>
              exportReport(
                overview
                  ? {
                      Synthetic: synthetic,
                      Matches: links,
                      ReceiverMatches: liveMatches,
                      Events: linux,
                      Windows: views.map((v) => ({
                        Host: v.Latest.Host,
                        At: v.Latest.At,
                      })),
                    }
                  : {
                      Synthetic: synthetic,
                      Snapshot: v,
                      AnalystNote: notes[key] ?? "",
                    },
              )
            }
          >
            <Download />
            Export report
          </button>
        </div>
      </header>
      {saved && (
        <div role="status" className="saveNotice">
          {saved}
          <button onClick={() => setSaved("")}>Dismiss</button>
        </div>
      )}
      {admin && (
        <RecoveryBar api={admin} model={defense} open={() => go("WinLock")} />
      )}
      {error && <aside role="alert">{error}</aside>}
      {s || bridge || overview ? (
        <div className={admin && compact ? "layout compactRail" : "layout"}>
          <section className="rail">
            {admin && (
              <div className="centerLinks">
                <button
                  aria-expanded={!compact}
                  onClick={() => collapse(!compact)}
                >
                  <Layers />
                  {compact ? "Menu" : "Workspace"}
                </button>
                {!compact && (
                  <>
                    <button
                      onClick={() => {
                        change(0);
                        window.scrollTo(0, 0);
                      }}
                    >
                      <Monitor />
                      Overview
                    </button>
                    {admin.Incidents && (
                      <button onClick={() => go("Incidents")}>
                        <ScanEye />
                        File incidents
                      </button>
                    )}
                    {admin.Live && (
                      <button onClick={() => go("Live Defense")}>
                        <ShieldCheck />
                        Defense
                      </button>
                    )}
                    {admin.ShadowReport && (
                      <button onClick={() => go("Shadow Defense")}>
                        <ScanEye />
                        Shadow
                      </button>
                    )}
                    {admin.PreviewArm && (
                      <button onClick={() => go("Arm once")}>
                        <ShieldCheck />
                        Arm once
                      </button>
                    )}
                    {admin.PolicySettings && (
                      <button onClick={() => go("Policy editor")}>
                        <FileCheck2 />
                        Edit policy
                      </button>
                    )}
                    {admin.Inventory && (
                      <button onClick={() => go("Services")}>
                        <Server />
                        System
                      </button>
                    )}
                    <button onClick={() => go("WinLock")}>
                      <RefreshCw />
                      Recovery &amp; history
                    </button>
                    {admin.DecisionSettings && (
                      <button onClick={() => go("Decisions")}>
                        <FileCheck2 />
                        Decision settings
                      </button>
                    )}
                  </>
                )}
              </div>
            )}
            {(lab || bridge) && (
              <div className="hosts">
                <button
                  className="overviewBtn"
                  aria-pressed={overview}
                  onClick={() => showOverview(true)}
                >
                  <Hexagon />
                  HoneyMesh<em>{links.length + liveMatches.length}</em>
                </button>
              </div>
            )}
            <h3>
              <Server />
              {bridge ? "Imported reports" : "Endpoints"}{" "}
              <em>{fleet.length}</em>
            </h3>
            <div className="hosts">
              {fleet.map((group, i) => {
                const sample = group[Math.min(index, group.length - 1)].Latest;
                const cnt = sample.Findings?.length ?? 0;
                return (
                  <button
                    key={i}
                    aria-pressed={!overview && frames === group}
                    onClick={() => {
                      showOverview(false);
                      setHost(i);
                      change(0);
                    }}
                  >
                    <Monitor />
                    {sample.Host}
                    <em className={cnt ? "Warning" : ""}>{cnt}</em>
                  </button>
                );
              })}
            </div>
            {synthetic && (
              <div className="player">
                <h3>
                  <Radio />
                  Scenario replay
                </h3>
                <p>Synthetic endpoint events</p>
                <div className="line">
                  <button
                    aria-label={playing ? "Pause" : "Play"}
                    onClick={() => {
                      if (index === frames.length - 1) setIndex(0);
                      play(!playing);
                      expand(-1);
                    }}
                  >
                    {playing ? <Pause /> : <Play />}
                  </button>
                  <b>{clock(s.At)} UTC</b>
                </div>
                <input
                  aria-label="Replay position"
                  type="range"
                  min={0}
                  max={frames.length - 1}
                  value={index}
                  onChange={(e) => {
                    play(false);
                    expand(-1);
                    setIndex(+e.target.value);
                  }}
                />
                <div className="axis">
                  <span>Baseline</span>
                  <span>Incident</span>
                </div>
              </div>
            )}
            {s && !overview && (
              <div className="facts">
                {!lab && !bridge && v.Forwarding && (
                  <p>Delivery · {v.Forwarding}</p>
                )}
                <h3>
                  <FileCheck2 />
                  Collection
                </h3>
                <p>
                  Baseline samples <b>{s.Baseline?.Samples ?? 0}</b>
                </p>
                <p>
                  Feed indicators <b>{s.FeedSize}</b>
                </p>
                <p>
                  Feed source{" "}
                  <b>
                    {typeof s.FeedSource === "string"
                      ? s.FeedSource
                      : synthetic
                        ? "Replay"
                        : "Unknown"}
                  </b>
                </p>
                <p>
                  Driver entries{" "}
                  <b>{s.Drivers ? Object.keys(s.Drivers).length : "—"}</b>
                </p>
                <p>
                  Watched files <b>{Object.keys(s.Files ?? {}).length}</b>
                </p>
              </div>
            )}
          </section>
          {overview || !s ? (
            <Overview
              cases={cases}
              liveMatches={liveMatches}
              devices={devices}
              events={linux}
              views={views}
              links={links}
              live={bridge}
              inspect={(i, ip) => {
                setHost(i);
                showOverview(false);
                change(3);
                search(ip);
              }}
            />
          ) : (
            <main>
              <div className="line title">
                <div>
                  <h1>{s.Host}</h1>
                  <p>{s.OS}</p>
                </div>
                <div className="timestamp">
                  <b>
                    {synthetic
                      ? "Synthetic sample"
                      : lab
                        ? "Imported sample"
                        : bridge
                          ? "Report snapshot"
                          : error
                            ? "Disconnected"
                            : stale
                              ? "Stale sample"
                              : s.Issues?.length
                                ? "Partial data"
                                : "Connected"}
                  </b>
                  <p>
                    {new Date(s.At)
                      .toISOString()
                      .slice(0, 19)
                      .replace("T", " ")}{" "}
                    UTC
                  </p>
                </div>
              </div>
              {admin?.DefenseStatus && (
                <DefenseOverview sample={fresh} model={defense} open={go} />
              )}
              {!bridge && !lab && (
                <Exchange
                  api={window.go?.main.Membership}
                  active={
                    !error && !stale && s.FeedSource === "Hosted Exchange"
                  }
                  bans={s.ReviewedBans ?? []}
                  expires={s.ReviewedUntil}
                />
              )}
              {!bridge && s.Activity?.Security && (
                <ActivityPanel saved={s.Activity} pending={v.Pending} />
              )}
              {!bridge && !lab && v.Launch && (
                <small className="launchTiming">{v.Launch}</small>
              )}
              {!bridge && !lab && v.InboxWarning && (
                <aside role="alert">{v.InboxWarning}</aside>
              )}
              {!bridge && !lab && !!s.Reviews?.length && (
                <aside>
                  {s.Reviews.length} new review{" "}
                  {s.Reviews.length === 1 ? "proposal" : "proposals"} at last
                  sample · Admin → Protect
                </aside>
              )}
              {!bridge && !lab && !!v.ActiveIncidents && (
                <aside>
                  {v.ActiveIncidents} unresolved file{" "}
                  {v.ActiveIncidents === 1 ? "incident" : "incidents"} at last
                  sample · Admin → Incidents
                </aside>
              )}
              {!bridge && !lab && s.Alerts?.Recent?.length ? (
                <details className="membership stream">
                  <summary>
                    <TriangleAlert />
                    Local alerts · {s.Alerts.Recent.length} retained ·{" "}
                    {s.Alerts.Enabled ? "Recording" : "Paused"}
                  </summary>
                  <p>Configure rules in Admin → Alerts. Times shown in UTC.</p>
                  <ol>
                    {s.Alerts.Recent.slice(0, 8).map((a, i) => (
                      <li key={i}>
                        {a.At} · {a.Rule} · {a.Title}
                        {a.Partial ? " · Partial coverage" : ""}
                      </li>
                    ))}
                  </ol>
                </details>
              ) : null}
              {s.Issues?.map((x, i) => (
                <aside key={i}>{x}</aside>
              ))}
              <div className="stats">
                {stats.map(({ name, Icon, count, desc }, i) => (
                  <button key={name} onClick={() => change(i)}>
                    <span>
                      <Icon />
                      {name}
                    </span>
                    <strong>{count}</strong>
                    <small>{desc}</small>
                  </button>
                ))}
              </div>
              <Chart events={events} end={s.At} />
              <nav>
                {tabs.map((name, i) => (
                  <button
                    key={name}
                    aria-pressed={i === tab}
                    onClick={() => change(i)}
                  >
                    {name}
                  </button>
                ))}
              </nav>
              <div className="tools">
                <label>
                  <Search />
                  <input
                    aria-label={"Search " + tabs[tab].toLowerCase()}
                    placeholder={"Search " + tabs[tab].toLowerCase()}
                    value={query}
                    onChange={(e) => {
                      search(e.target.value);
                      expand(-1);
                    }}
                  />
                </label>
                {tab < 2 && (
                  <select
                    aria-label="Priority"
                    value={severity}
                    onChange={(e) => {
                      filter(e.target.value);
                      expand(-1);
                    }}
                  >
                    <option value="">All levels</option>
                    {(tab
                      ? ["Info", "Warning", "Error"]
                      : ["High", "Medium", "Review"]
                    ).map((l) => (
                      <option key={l}>{l}</option>
                    ))}
                  </select>
                )}
                <small>
                  {resultCount} {resultCount === 1 ? "result" : "results"}
                </small>
              </div>
              {!tab ? (
                filtered.map((f, i) => (
                  <div className="finding" key={key + i}>
                    <button
                      aria-expanded={open === i}
                      onClick={() => expand(open === i ? -1 : i)}
                    >
                      <span className={"badge " + f.Severity}>
                        {f.Severity}
                      </span>
                      <b>{f.Title}</b>
                      <code>{f.Rule}</code>
                      {open === i ? <ChevronDown /> : <ChevronRight />}
                    </button>
                    {open === i && (
                      <div className="detail">
                        <b>Evidence</b>
                        <p>{f.Evidence}</p>
                        <b>Recommended review</b>
                        <p>{f.Action}</p>
                      </div>
                    )}
                  </div>
                ))
              ) : (
                <div className="table">
                  <table>
                    <thead>
                      <tr>
                        {header.map((h) => (
                          <th key={h}>{h}</th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {shown.map((r, i) => (
                        <tr
                          key={
                            tab === 2 || tab === 3 ? JSON.stringify(r) + i : i
                          }
                        >
                          {r.map((x, j) => (
                            <td
                              className={tab === 1 && j === 1 ? String(x) : ""}
                              key={j}
                            >
                              {admin &&
                              s &&
                              ((tab === 3 && j === 5) ||
                                (tab === 2 && j === 0)) ? (
                                <IdentityDetails
                                  sample={s}
                                  label={x}
                                  pid={Number(r[tab === 3 ? 3 : 1])}
                                  key={
                                    s.Started?.[Number(r[tab === 3 ? 3 : 1])]
                                  }
                                />
                              ) : (
                                x
                              )}
                            </td>
                          ))}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              {!(tab ? shown.length : filtered.length) && (
                <div className="empty">
                  {s.Issues?.length ? <TriangleAlert /> : <CheckCircle2 />}No
                  matching records in this view
                </div>
              )}
              <details>
                <summary>
                  {lab || bridge
                    ? "Analyst note for this snapshot"
                    : "Session note · included in each export until cleared"}
                </summary>
                <textarea
                  value={notes[key] ?? ""}
                  placeholder="Included in the exported report. Notes stay in memory until this window closes."
                  onChange={(e) => note({ ...notes, [key]: e.target.value })}
                />
              </details>
              <footer>
                {synthetic
                  ? "Simulation only · No endpoint changes"
                  : lab || bridge
                    ? "Local evidence review · Source identity unverified"
                    : "Local observations · Review controller status separately"}{" "}
                · Latest 200 events
              </footer>
            </main>
          )}
        </div>
      ) : (
        <main className="waiting">
          <h2>
            {error
              ? "Waiting for a service connection"
              : "Waiting for the WinLock service…"}
          </h2>
          {error && (
            <p>
              After installation, allow up to 75 seconds for the first sample.
              Open Admin to check the service and start it if stopped. This
              screen retries automatically every 15 seconds.
            </p>
          )}
        </main>
      )}
    </>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
