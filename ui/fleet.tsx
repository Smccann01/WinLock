import { useState } from "react";
import { ChevronRight, Radio } from "lucide-react";
type Summary = {
  EventID: string;
  Observed: string;
  Sequence: number;
  Partial: boolean;
  Truncated: boolean;
  Alerts: { Rule: string; Severity: string }[] | null;
  Peers:
    | { Started?: string; Image: string; PID: number; Remote: string }[]
    | null;
};
export type Device = {
  ID: string;
  Label: string;
  Fixture: boolean;
  Revoked: boolean;
  Heartbeat: string;
  Received: string;
  Pending: number;
  Pressure: boolean;
  LostFrom: number;
  LostThrough: number;
  Latest: Summary | null;
};
const stamp = (t: string) =>
  t.startsWith("0001-")
    ? "Awaiting data"
    : new Date(t).toISOString().slice(0, 19).replace("T", " ");
export function Fleet({ devices }: { devices: Device[] }) {
  const [selected, select] = useState("");
  const now = Date.now();
  return (
    <section className="fleet">
      <div className="line">
        <h2>
          <Radio /> Receiver activity
        </h2>
        <small>UTC · {devices.length} enrolled</small>
      </div>
      {devices.map((d) => {
        const open = selected === d.ID;
        const r = d.Latest;
        const state = d.Revoked
          ? "Revoked"
          : d.Heartbeat.startsWith("0001-")
            ? "Waiting"
            : now - Date.parse(d.Heartbeat) >= 90000
              ? "Offline"
              : "Connected";
        return (
          <div key={d.ID}>
            <button
              aria-expanded={open}
              onClick={() => select(open ? "" : d.ID)}
            >
              <span>
                <b>{d.Label}</b>
                <small>
                  {d.Fixture ? "Synthetic fixture" : "Enrolled endpoint"} ·{" "}
                  {d.ID.slice(0, 8)}
                </small>
              </span>
              <span>
                {r ? "Sample #" + r.Sequence : "No sample"}
                <small>{r ? stamp(r.Observed) : "—"}</small>
              </span>
              <span>
                {d.Pending} queued
                <small>
                  {d.LostFrom
                    ? "Gap " + d.LostFrom + "–" + d.LostThrough
                    : d.Pressure
                      ? "Queue above 80%"
                      : r && now - Date.parse(r.Observed) > 120000
                        ? "Stale sample"
                        : r?.Partial
                          ? "Partial coverage"
                          : "Last reported"}
                </small>
              </span>
              <b className={state === "Connected" ? "online" : "Warning"}>
                {state}
              </b>
              <ChevronRight />
            </button>
            {open && (
              <div className="detail">
                <p>Device ID · {d.ID}</p>
                <p>Last heartbeat · {stamp(d.Heartbeat)} UTC</p>
                <p>Last sample received · {stamp(d.Received)} UTC</p>
                {r && (
                  <>
                    <p>
                      Observed · {stamp(r.Observed)} UTC{" "}
                      {Date.parse(d.Received) - Date.parse(r.Observed) > 30000
                        ? "· Delayed"
                        : ""}
                    </p>
                    {r.Partial && <p>Collector reported partial coverage</p>}
                    {r.Truncated && <p>Summary truncated</p>}
                    <p>
                      Findings ·{" "}
                      {r.Alerts?.map(
                        (a) => a.Rule + " (" + a.Severity + ")",
                      ).join(", ") || "None reported"}
                    </p>
                    {r.Peers?.map((p, i) => (
                      <p key={i}>
                        {p.Remote} · {p.Image || "Unknown image"} · PID {p.PID}
                      </p>
                    ))}
                  </>
                )}
              </div>
            )}
          </div>
        );
      })}
    </section>
  );
}
