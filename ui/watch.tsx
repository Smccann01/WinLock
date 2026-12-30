import { useEffect, useRef, useState } from "react";
import { ScanSearch, X } from "lucide-react";
type Policy = {
  Interval: number;
  Failures: number;
  Identity: boolean;
  Startup: boolean;
};
type Entry = { At: string; Action: string; Operator: string; Note: string };
type Incident = {
  ID: number;
  Title: string;
  Status: string;
  Hash: string;
  History: Entry[];
};
type Board = {
  Config: {
    Policy: Policy;
    Revision: number;
    Approved: Record<string, Record<string, string>>;
    At: string;
    Note: string;
  };
  Cases: Incident[];
  Log: Entry[];
};
type Group = {
  Name: string;
  Rows: { Name: string; State: string; Value: string }[] | null;
  Warning: string;
};
type Capture = {
  Mission: string;
  Revision: number;
  At: string;
  Groups: Group[];
  Changes:
    | { Source: string; Name: string; Before: string; After: string }[]
    | null;
  Alerts: string[] | null;
};
type Review = { Capture: Capture; Token: string };
type Report = { Capture: Capture; Incident: Incident };
export type DeskAPI = {
  Board(): Promise<Board>;
  Scan(name: string): Promise<Review>;
  Update(request: object): Promise<Board>;
  Evidence(id: number): Promise<Report>;
};
const missions = {
  "Full review":
    "Check all enabled sources. Examine any missing coverage and changes before recording a known-good baseline.",
  Exposure:
    "Compare listening addresses and monitored files. Match unexpected ports to PIDs on Network and verify the owning application.",
  Persistence:
    "Compare service startup modes, task definitions and startup values. Confirm changes against maintenance records.",
  Access:
    "Review failures and lockouts, then check remote interactive sign-ins against authorized access. Logon type 10 indicates remote interactive access.",
};
const playbooks = {
  "Monitoring offline": [
    "Open Admin and check the service state and installation integrity.",
    "If integrity passes, record your reason and select Start or Restart. If policy validation failed, review the backup and repair procedure first.",
    "Refresh the dashboard and confirm a new sample and the expected audit coverage.",
  ],
  "Unexpected startup": [
    "Run Persistence and preserve the changes as a case.",
    "Compare hashes with an independent trusted copy and check maintenance history. Escalate unknown changes before remediation.",
    "After approved recovery, rescan and document remaining differences before replacing any baseline.",
  ],
  "Unexpected sign-in": [
    "Run Access and preserve relevant records in a case.",
    "Confirm account ownership and approved access through an independent channel. Escalate suspicious sessions to your identity administrator.",
    "Review follow-up activity and record remediation and any limits in evidence coverage.",
  ],
  "Network recovery": [
    "Keep an independent console available. For an active dashboard restriction use Release early in Admin.",
    "Use Verify rollback on the last receipt and check the recovery endpoint independently.",
    "Run Exposure and document connectivity. If verification fails, stop further changes and follow the Response guide.",
  ],
};
function Journal({ entries }: { entries: Entry[] }) {
  return (
    <div className="journal">
      {entries.map((e, i) => (
        <div key={i}>
          <b>{e.Action}</b> · {new Date(e.At).toLocaleString()} · {e.Operator}
          <p>{e.Note}</p>
        </div>
      ))}
    </div>
  );
}
function Inventory({
  data,
  config,
}: {
  data: Capture;
  config?: Board["Config"];
}) {
  const [query, search] = useState("");
  const [source, set] = useState("");
  const [remote, filter] = useState(false);
  const group = data.Groups.find((g) => g.Name === source) ?? data.Groups[0];
  if (!group) return null;
  const auth = group.Name === "Sign-ins";
  const rows = (group.Rows ?? []).filter(
    (r) =>
      (!auth || !remote || /LogonType=10( |$)|^(4778|4779) /.test(r.Value)) &&
      [r.Name, r.Value, r.State]
        .join(" ")
        .toLowerCase()
        .includes(query.toLowerCase()),
  );
  return (
    <>
      <div className="adminLine">
        <b>{data.Mission}</b> · {new Date(data.At).toLocaleString()} ·{" "}
        {data.Changes?.length ?? 0}{" "}
        {data.Changes?.length === 1 ? "change" : "changes"} against approved
        sources
      </div>
      {data.Alerts?.map((a) => (
        <p role="alert" key={a}>
          {a}
        </p>
      ))}
      {!!data.Changes?.length && (
        <details open>
          <summary>Baseline changes</summary>
          <pre>
            {data.Changes.map((d) =>
              [
                d.Source,
                d.Name,
                d.Before || "Absent",
                "→",
                d.After || "Absent",
              ].join(" · "),
            ).join("\n")}
          </pre>
        </details>
      )}
      <div className="adminLine">
        {data.Groups.map((g) => (
          <button
            key={g.Name}
            aria-pressed={group === g}
            onClick={() => {
              set(g.Name);
              search("");
              filter(false);
            }}
          >
            {g.Name} · {g.Rows?.length ?? 0}
          </button>
        ))}
      </div>
      <p>
        {group.Warning
          ? "Partial coverage · excluded from comparison"
          : auth
            ? "Latest 150 matching records within 24 hours. Auditing and log access limit coverage."
            : config
              ? config.Approved[group.Name]
                ? "Compared with the approved inventory."
                : "No baseline for this source."
              : "Saved evidence"}
      </p>
      <div className="adminLine">
        <input
          placeholder="Search records"
          aria-label="Search records"
          value={query}
          onChange={(e) => search(e.target.value)}
        />
        {auth && (
          <button aria-pressed={remote} onClick={() => filter(!remote)}>
            Remote interactive & sessions
          </button>
        )}
        <span>{rows.length} matching</span>
      </div>
      <div className="watchRows" tabIndex={0}>
        {rows.slice(0, 500).map((r, i) => (
          <div key={i}>
            <strong>{r.Name}</strong>
            <span>{r.State}</span>
            <code>{r.Value}</code>
          </div>
        ))}
        {rows.length > 500 && <p>Showing the first 500. Narrow your search.</p>}
      </div>
    </>
  );
}
export function Investigate({ api }: { api: DeskAPI }) {
  const modal = useRef<HTMLDialogElement>(null);
  const [board, setBoard] = useState<Board>();
  const [policy, edit] = useState<Policy>();
  const [review, show] = useState<Review>();
  const [tab, select] = useState("Review");
  const [note, write] = useState("");
  const [title, name] = useState("");
  const [selected, choose] = useState(0);
  const [report, display] = useState<Report>();
  const [mission, plan] = useState<keyof typeof missions>("Full review");
  const [book, guide] = useState<keyof typeof playbooks>("Monitoring offline");
  const [steps, mark] = useState<number[]>([]);
  const [busy, wait] = useState(false);
  const [error, fail] = useState("");
  const [notice, say] = useState("");
  const active = useRef(false);
  const cfg = board?.Config;
  const current = board?.Cases.find((c) => c.ID === selected);
  const capture = review?.Capture;
  const warnings =
    (capture?.Changes?.length ?? 0) + (capture?.Alerts?.length ?? 0);
  async function task(fn: () => Promise<void>) {
    if (active.current) return;
    active.current = true;
    wait(true);
    fail("");
    say("");
    try {
      await fn();
    } catch (e) {
      fail(String(e));
    } finally {
      active.current = false;
      wait(false);
    }
  }
  async function load() {
    const b = await api.Board();
    setBoard(b);
    edit(b.Config.Policy);
    show((old) =>
      old?.Capture.Revision === b.Config.Revision ? old : undefined,
    );
  }
  useEffect(() => {
    void task(load);
  }, []);
  useEffect(() => {
    if (!cfg?.Policy.Interval) return;
    const id = setInterval(() => {
      if (!modal.current?.open)
        void task(async () => {
          const latest = await api.Board();
          setBoard(latest);
          edit(latest.Config.Policy);
          if (latest.Config.Revision !== cfg.Revision) {
            show(undefined);
            return;
          }
          show(await api.Scan("Full review"));
        });
    }, cfg.Policy.Interval * 60000);
    return () => clearInterval(id);
  }, [cfg?.Policy.Interval, cfg?.Revision]);
  function scan() {
    void task(async () => {
      show(undefined);
      show(await api.Scan(mission));
    });
  }
  function save(Action: string) {
    if (!cfg) return;
    void task(async () => {
      const b = await api.Update({
        Action,
        Title: title.trim(),
        Note: note.trim(),
        Revision: cfg.Revision,
        ID: selected,
        Token: review?.Token ?? "",
        Policy: policy,
      });
      setBoard(b);
      write("");
      display(undefined);
      if (Action === "create") {
        name("");
        choose(b.Cases[0].ID);
        select("Cases");
      }
      if (Action === "approve" || Action === "policy") {
        show(undefined);
        edit(b.Config.Policy);
        plan("Full review");
        say("Saved locally. Run a new review to use the updated settings.");
      } else say("Case updated locally.");
    });
  }
  const noteInput = (
    <label>
      Operator note
      <input
        placeholder="Reason or observation · omit secrets"
        value={note}
        maxLength={500}
        onChange={(e) => write(e.target.value)}
      />
    </label>
  );
  const disabled = busy || note.trim().length < 3;
  return (
    <>
      <button
        onClick={() => {
          modal.current?.showModal();
          if (!busy) void task(load);
        }}
      >
        <ScanSearch />
        Investigate{error ? " !" : warnings ? " · " + warnings : ""}
      </button>
      <dialog
        ref={modal}
        aria-label="Investigations"
        className="adminPanel watch"
        onCancel={(e) => {
          if (busy) e.preventDefault();
        }}
        onClose={() => {
          write("");
          name("");
          display(undefined);
          mark([]);
        }}
      >
        <div className="adminLine">
          <h2>Investigations</h2>
          <button disabled={busy} onClick={() => task(load)}>
            Reload
          </button>
          <button
            disabled={busy}
            aria-label="Close investigations"
            onClick={() => modal.current?.close()}
          >
            <X />
          </button>
        </div>
        <div className="adminLine">
          {["Review", "Cases", "Recovery", "Monitoring"].map((t) => (
            <button
              key={t}
              aria-pressed={tab === t}
              disabled={busy}
              onClick={() => {
                select(t);
                write("");
                say("");
                display(undefined);
              }}
            >
              {t}
            </button>
          ))}
        </div>
        {busy && <p role="status">Working locally…</p>}
        {error && <p role="alert">{error}</p>}
        {notice && <p role="status">{notice}</p>}
        {board && cfg && policy && (
          <fieldset disabled={busy}>
            {tab === "Review" && (
              <>
                <div className="adminLine">
                  <select
                    aria-label="Mission"
                    value={mission}
                    onChange={(e) =>
                      plan(e.target.value as keyof typeof missions)
                    }
                  >
                    {Object.keys(missions)
                      .filter(
                        (m) =>
                          !(
                            (m === "Access" && !cfg.Policy.Identity) ||
                            (m === "Persistence" && !cfg.Policy.Startup)
                          ),
                      )
                      .map((m) => (
                        <option key={m}>{m}</option>
                      ))}
                  </select>
                  <button className="primary" onClick={scan}>
                    Run review
                  </button>
                </div>
                <p>{missions[mission]}</p>
                {capture && (
                  <>
                    <Inventory data={capture} config={cfg} />
                    <h3>Preserve this review</h3>
                    {noteInput}
                    <div className="adminLine">
                      <input
                        placeholder="Case title"
                        maxLength={100}
                        value={title}
                        onChange={(e) => name(e.target.value)}
                      />
                      <button
                        disabled={disabled || title.trim().length < 3}
                        onClick={() => save("create")}
                      >
                        Create case
                      </button>
                    </div>
                    {capture.Mission === "Full review" && (
                      <>
                        <p>
                          Approve complete sources only ·{" "}
                          {capture.Groups.filter(
                            (g) => !g.Warning && g.Name !== "Sign-ins",
                          )
                            .map((g) => g.Name)
                            .join(", ")}
                        </p>
                        <button
                          disabled={disabled}
                          onClick={() => save("approve")}
                        >
                          Approve baseline
                        </button>
                      </>
                    )}
                  </>
                )}
              </>
            )}
            {tab === "Cases" && (
              <>
                <div className="adminLine">
                  <select
                    aria-label="Select case"
                    value={selected}
                    onChange={(e) => {
                      choose(Number(e.target.value));
                      display(undefined);
                      write("");
                    }}
                  >
                    <option value="0">
                      Select a case · {board.Cases.length}
                    </option>
                    {board.Cases.map((c) => (
                      <option value={c.ID} key={c.ID}>
                        #{c.ID} · {c.Status} · {c.Title}
                      </option>
                    ))}
                  </select>
                </div>
                {!current && (
                  <p>Run a review and create a case to preserve evidence.</p>
                )}
                {current && (
                  <>
                    <Journal entries={current.History} />
                    {noteInput}
                    <div className="adminLine">
                      {current.Status === "Open" ? (
                        <>
                          <button
                            disabled={disabled}
                            onClick={() => save("note")}
                          >
                            Add note
                          </button>
                          <button
                            disabled={disabled}
                            onClick={() => save("close")}
                          >
                            Close case
                          </button>
                        </>
                      ) : (
                        <button
                          disabled={disabled}
                          onClick={() => save("reopen")}
                        >
                          Reopen case
                        </button>
                      )}
                      <button
                        onClick={() =>
                          task(async () => {
                            display(undefined);
                            display(await api.Evidence(selected));
                          })
                        }
                      >
                        Verify evidence
                      </button>
                    </div>
                    {report && (
                      <>
                        <pre>Verified SHA-256 · {report.Incident.Hash}</pre>
                        <Inventory data={report.Capture} />
                      </>
                    )}
                  </>
                )}
              </>
            )}
            {tab === "Recovery" && (
              <>
                <select
                  aria-label="Recovery guide"
                  value={book}
                  onChange={(e) => {
                    guide(e.target.value as keyof typeof playbooks);
                    mark([]);
                  }}
                >
                  {Object.keys(playbooks).map((b) => (
                    <option key={b}>{b}</option>
                  ))}
                </select>
                <p>
                  Operator checklist · {steps.length} of 3 reviewed. Checking a
                  step records progress in this window only.
                </p>
                {playbooks[book].map((s, i) => (
                  <label className="step" key={i}>
                    <input
                      type="checkbox"
                      checked={steps.includes(i)}
                      onChange={() =>
                        mark(
                          steps.includes(i)
                            ? steps.filter((x) => x !== i)
                            : [...steps, i],
                        )
                      }
                    />
                    {s}
                  </label>
                ))}
                <button
                  onClick={() => {
                    plan(
                      book === "Unexpected sign-in" && cfg.Policy.Identity
                        ? "Access"
                        : book === "Unexpected startup" && cfg.Policy.Startup
                          ? "Persistence"
                          : "Full review",
                    );
                    select("Review");
                  }}
                >
                  Prepare follow-up review
                </button>
              </>
            )}
            {tab === "Monitoring" && (
              <>
                <p>
                  Full reviews run while the elevated dashboard is open and this
                  panel is closed. Manual by default. These settings leave the
                  Windows service and audit policy unchanged.
                </p>
                <div className="adminLine">
                  <label>
                    Review interval{" "}
                    <select
                      value={policy.Interval}
                      onChange={(e) =>
                        edit({ ...policy, Interval: Number(e.target.value) })
                      }
                    >
                      {[0, 5, 15, 60].map((n) => (
                        <option key={n} value={n}>
                          {n ? n + " minutes" : "Manual"}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label>
                    Failure alert{" "}
                    <input
                      type="number"
                      min={1}
                      max={100}
                      value={policy.Failures}
                      onChange={(e) =>
                        edit({ ...policy, Failures: Number(e.target.value) })
                      }
                    />
                  </label>
                </div>
                <label className="step">
                  <input
                    type="checkbox"
                    checked={policy.Identity}
                    onChange={() =>
                      edit({ ...policy, Identity: !policy.Identity })
                    }
                  />
                  Include sign-in history
                </label>
                <label className="step">
                  <input
                    type="checkbox"
                    checked={policy.Startup}
                    onChange={() =>
                      edit({ ...policy, Startup: !policy.Startup })
                    }
                  />
                  Include tasks and startup registry entries
                </label>
                {noteInput}
                <button
                  disabled={
                    disabled || policy.Failures < 1 || policy.Failures > 100
                  }
                  onClick={() => save("policy")}
                >
                  Save monitoring settings
                </button>
                <h3>Recent changes</h3>
                <Journal entries={board.Log} />
              </>
            )}
          </fieldset>
        )}
      </dialog>
    </>
  );
}
