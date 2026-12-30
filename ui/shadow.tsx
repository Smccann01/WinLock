import { useEffect, useState, useRef } from "react";
import { ScanEye } from "lucide-react";
import type { Defense } from "./center";

type Run = {
  ID: string;
  Owner: string;
  State: string;
  Scope: string;
  Application: string;
  Destination: string;
  Detail: string;
  Start: number;
  Deadline: number;
  Heartbeat: number;
};
type Outcome = {
  ID: number;
  At: number;
  Eligible: boolean;
  Reason: string;
  Label: string;
  Reviewer: string;
};
type Report = {
  Runs: Run[] | null;
  Selected: string;
  Events: Outcome[] | null;
  Total: number;
  Abstained: number;
  Benign: number;
  Threat: number;
  FalsePositives: number;
  Misses: number;
};
export type ShadowAPI = {
  ShadowReport(id: string, offset: number): Promise<Report>;
  StartShadow(minutes: number): Promise<string>;
  StopShadow(id: string): Promise<void>;
  LabelShadow(
    id: string,
    event: number,
    prior: string,
    next: string,
  ): Promise<void>;
};
const stamp = (n: number) => new Date(n).toLocaleString();
const ratio = (n: number, d: number) =>
  d
    ? n + " / " + d + " · " + Math.round((n / d) * 100) + "%"
    : "Insufficient evidence";
export function Shadow({
  api,
  model,
  blocked,
  setBusy,
}: {
  api: ShadowAPI;
  model: Defense;
  blocked: boolean;
  setBusy: (s: string) => void;
}) {
  const [data, show] = useState<Report>(),
    [error, fail] = useState(""),
    [offline, lost] = useState(false),
    [mins, duration] = useState(15),
    [id, select] = useState(""),
    [offset, page] = useState(0),
    [revision, refresh] = useState(0);
  const changing = useRef(false);
  useEffect(() => {
    let live = true,
      timer: number;
    async function read() {
      try {
        const d = await api.ShadowReport(id, offset);
        if (live && !changing.current) {
          show(d);
          lost(false);
        }
      } catch {
        if (live) lost(true);
      }
      if (live) timer = window.setTimeout(read, 5000);
    }
    void read();
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [api, id, offset, revision]);
  const run = data?.Runs?.find((r) => r.ID === data.Selected);
  const c = model.current;
  const active = data?.Runs?.find(
    (r) =>
      ["Running", "Stopping", "Unconfirmed"].includes(r.State) &&
      r.Deadline > model.now,
  );
  const ready =
    data &&
    !offline &&
    !blocked &&
    !active &&
    !model.uncertain &&
    model.snapshot?.Service === "Running" &&
    c &&
    !c.Sessions?.length &&
    !c.Paused &&
    !c.CheckRequired &&
    ["Scalpel", "Shield"].includes(c.Policy);
  function choose(next: string, n = 0) {
    show(undefined);
    select(next);
    page(n);
    refresh((x) => x + 1);
  }
  async function act(task: () => Promise<string | void>) {
    if (changing.current) return;
    changing.current = true;
    setBusy("shadow");
    fail("");
    try {
      const created = await task();
      if (created) choose(created);
    } catch (e) {
      fail(String(e));
    } finally {
      changing.current = false;
      setBusy("");
      refresh((x) => x + 1);
      model.invalidate();
    }
  }
  return (
    <section className="shadowPanel">
      <header>
        <ScanEye />
        <div>
          <h3>Shadow Defense</h3>
          <p>Live observations · evaluation only</p>
        </div>
      </header>
      <p>
        Test the saved policy against current network evidence. This observer
        never installs filters. It continues after the dashboard closes until
        stopped or expired.
      </p>
      <div className="adminLine">
        {active ? (
          <strong>
            Deadline in {Math.ceil((active.Deadline - model.now) / 60000)} min
          </strong>
        ) : (
          <>
            <select
              aria-label="Observation duration"
              value={mins}
              onChange={(e) => duration(Number(e.target.value))}
            >
              {[15, 60, 120].map((n) => (
                <option key={n} value={n}>
                  {n} minutes
                </option>
              ))}
            </select>
            <button
              disabled={!ready}
              onClick={() => act(() => api.StartShadow(mins))}
            >
              Start shadow
            </button>
          </>
        )}
        {active && (
          <button
            disabled={active.State === "Stopping"}
            onClick={() => act(() => api.StopShadow(active.ID))}
          >
            {active.State === "Stopping"
              ? "Stop requested"
              : "Stop current observer"}
          </button>
        )}
        <button
          onClick={() => {
            fail("");
            choose("");
          }}
        >
          Latest session
        </button>
      </div>
      {offline && (
        <p role="alert">
          Session status unavailable. Results may be stale. Check the controller
          before retrying.
        </p>
      )}
      {error && <p role="alert">{error}</p>}
      {!active && !ready && data && (
        <p>
          Check monitoring, saved policy, recovery, pause state and other
          controller sessions before starting.
        </p>
      )}
      {active && active.ID !== run?.ID && (
        <p>
          Another session is current. Stop applies to the observer started{" "}
          {stamp(active.Start)}.
        </p>
      )}
      {!data && !offline && <p>Reading local observations…</p>}
      {data && !run && (
        <p>Insufficient evidence. Start a session to collect decisions.</p>
      )}
      {data && run && (
        <>
          <select
            aria-label="Shadow session"
            value={run.ID}
            onChange={(e) => choose(e.target.value)}
          >
            {data.Runs?.map((r) => (
              <option value={r.ID} key={r.ID}>
                {stamp(r.Start)} · {r.Scope} · {r.State}
              </option>
            ))}
          </select>
          <div className="shadowSession">
            <strong>{run.State}</strong> · {run.Scope} · {run.Destination}
            <p>{run.Application}</p>
            <small>
              Operator {run.Owner} · Last update {stamp(run.Heartbeat)} ·
              Deadline {stamp(run.Deadline)}
            </small>
            {run.Detail && <p>{run.Detail}</p>}
            {run.State === "Unconfirmed" && (
              <p role="alert">
                No timely acknowledgement. Verify the controller independently.
              </p>
            )}
          </div>
          <div className="shadowStats">
            {[
              ["False positives", ratio(data.FalsePositives, data.Benign)],
              ["Misses", ratio(data.Misses, data.Threat)],
              ["Abstentions", ratio(data.Abstained, data.Total)],
              ["Reviewed", ratio(data.Threat + data.Benign, data.Total)],
            ].map(([name, value]) => (
              <div key={name}>
                {name}
                <strong>{value}</strong>
              </div>
            ))}
          </div>
          <p>
            Label each changed outcome using independent evidence. False
            positives count eligible decisions among benign cases. Misses count
            abstentions among threats. Repeated identical checks count once.
          </p>
          {!data.Total && <p>Insufficient evidence. No outcomes recorded.</p>}
          {data.Events?.map((o) => (
            <article key={o.ID}>
              <div>
                <strong className={o.Eligible ? "eligible" : ""}>
                  {o.Eligible ? "Would restrict" : "Abstained"}
                </strong>{" "}
                · {stamp(o.At)}
                <p>{o.Reason}</p>
                {o.Reviewer && <small>Reviewed by {o.Reviewer}</small>}
              </div>
              <select
                disabled={offline}
                aria-label={"Outcome " + o.ID}
                value={o.Label}
                onChange={(e) => {
                  const label = e.target.value;
                  void act(() => api.LabelShadow(run.ID, o.ID, o.Label, label));
                }}
              >
                <option value="">Unreviewed</option>
                <option>Benign</option>
                <option>Threat</option>
              </select>
            </article>
          ))}
          {data.Total > 20 && (
            <div className="adminLine">
              <button
                disabled={!offset}
                onClick={() => choose(run.ID, offset - 20)}
              >
                Newer
              </button>
              <button
                disabled={offset + 20 >= data.Total}
                onClick={() => choose(run.ID, offset + 20)}
              >
                Older
              </button>
            </div>
          )}
        </>
      )}
    </section>
  );
}
