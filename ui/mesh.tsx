import { Cases } from "./cases";
import { useState } from "react";
import {
  Hexagon,
  Monitor,
  ArrowRight,
  Network,
  Clock3,
  Server,
  Search,
} from "lucide-react";
import { Fleet, type Device } from "./fleet";
import { Exchange } from "./exchange";
import type { View } from "./main";

export type Signal = {
  timestamp: string;
  attacker: string;
  node: string;
  service: string;
  type: string;
};
function address(raw: string) {
  if (!/^[a-f\d.:]+$/i.test(raw)) return "";
  try {
    const host = new URL(
      "http://" + (raw.includes(":") ? "[" + raw + "]" : raw),
    ).hostname;
    if (!raw.includes(":")) return raw === host ? host : "";
    return host.slice(1, -1);
  } catch {
    return "";
  }
}
export function sanitize(rows: Signal[]) {
  if (rows.length > 500) throw Error("Select up to 500 Linux events");
  return rows.map(({ timestamp, attacker, node, service, type }) => {
    if (
      ![timestamp, attacker, node, service, type].every(
        (v) => typeof v === "string",
      ) ||
      !Number.isFinite(Date.parse(timestamp)) ||
      !address(attacker)
    )
      throw Error("Invalid HoneyMesh event");
    return { timestamp, attacker: address(attacker), node, service, type };
  });
}
export function correlate(views: View[], events: Signal[]) {
  const byIP = new Map<string, Signal[]>();
  for (const event of events) {
    const group = byIP.get(event.attacker) ?? [];
    group.push(event);
    byIP.set(event.attacker, group);
  }
  return views.flatMap(({ Latest: s }, index) => {
    const processes = new Map((s.Processes ?? []).map((p) => [p.PID, p.Name]));
    const seen = new Set<string>();
    return (s.Network ?? []).flatMap((c) => {
      const ip = address(
        c.Remote.slice(0, c.Remote.lastIndexOf(":")).replace(/^\[|\]$/g, ""),
      );
      const key = ip + "/" + c.PID;
      if (!ip || !byIP.has(ip) || seen.has(key) || c.Remote.endsWith(":0"))
        return [];
      seen.add(key);
      const dt = (e: Signal) =>
        Math.abs(Date.parse(e.timestamp) - Date.parse(s.At));
      const event = byIP
        .get(ip)!
        .filter((e) => dt(e) <= 300000)
        .sort((a, b) => dt(a) - dt(b))[0];
      return event
        ? [
            {
              index,
              ip,
              event,
              host: s.Host,
              at: s.At,
              pid: c.PID,
              image: processes.get(c.PID) ?? "Unknown image",
            },
          ]
        : [];
    });
  });
}
type Link = ReturnType<typeof correlate>[number];
const utc = (ts: string) =>
  new Date(ts).toISOString().slice(0, 19).replace("T", " ");
export type LiveMatch = {
  ID: string;
  Device: string;
  Label: string;
  EventID: string;
  Observed: string;
  Received: string;
  Peer: { Started?: string; Image: string; Remote: string; PID: number };
  Event: Signal;
  Partial: boolean;
  Truncated: boolean;
};
function LiveInvestigation({ matches }: { matches: LiveMatch[] }) {
  const [opened, select] = useState("");
  return (
    <section className="cross livecases">
      <h2>Authenticated matches · {matches.length}</h2>
      <p>
        Linux events paired with enrolled devices by observation time. A shared
        IP is a lead for review.
      </p>
      {matches.map((m) => {
        const key = [
          m.EventID,
          m.Peer.PID,
          m.Peer.Remote,
          m.Event.timestamp,
        ].join("/");
        const delay = Date.parse(m.Received) - Date.parse(m.Observed);
        return (
          <div key={key}>
            <button
              aria-expanded={opened === key}
              onClick={() => select(opened === key ? "" : key)}
            >
              <span>
                <b>
                  <Hexagon />
                  {m.Event.node}
                </b>
                <small>
                  {m.Event.type} · {m.Event.service}
                </small>
                <small>{utc(m.Event.timestamp)} UTC</small>
              </span>
              <span className="peer">
                <code>{m.Event.attacker}</code>
                <small>
                  {Math.round(
                    Math.abs(
                      Date.parse(m.Observed) - Date.parse(m.Event.timestamp),
                    ) / 1000,
                  )}
                  s apart
                </small>
              </span>
              <span>
                <b>
                  <Monitor />
                  {m.Label}
                </b>
                <small>
                  {m.Peer.Image || "Unknown image"} · PID {m.Peer.PID}
                </small>
                <small>{utc(m.Observed)} UTC</small>
              </span>
              <ArrowRight />
            </button>
            {opened === key && (
              <div className="detail">
                <b>Enrolled device · {m.Device}</b>
                <p>Process start · {m.Peer.Started || "Unknown"}</p>
                <p>
                  Windows record · {m.EventID} · Remote {m.Peer.Remote}
                </p>
                <p>
                  Received {utc(m.Received)} UTC{" "}
                  {delay > 30000
                    ? "· Delayed delivery"
                    : delay < -5000
                      ? "· Check clock skew"
                      : ""}
                </p>
                <p>
                  Linux event · {m.Event.node} · {m.Event.type} ·{" "}
                  {m.Event.service} · {m.Event.timestamp}
                </p>
                {(m.Partial || m.Truncated) && (
                  <p>Some evidence is incomplete.</p>
                )}
              </div>
            )}
          </div>
        );
      })}
      {!matches.length && (
        <p>
          No enrolled peer matched in the current window. Peer metadata must be
          enabled at enrollment.
        </p>
      )}
    </section>
  );
}
export function Overview({
  cases,
  liveMatches,
  devices,
  events,
  views,
  links,
  inspect,
  live,
}: {
  cases: boolean;
  liveMatches: LiveMatch[];
  devices: Device[];
  events: Signal[];
  views: View[];
  links: Link[];
  inspect: (i: number, ip: string) => void;
  live: boolean;
}) {
  const [query, search] = useState("");
  const filtered = events.filter((e) =>
    Object.values(e)
      .join(" ")
      .toLowerCase()
      .includes(query.trim().toLowerCase()),
  );
  return (
    <main className="overview">
      <div className="line title">
        <div>
          <h1>Defense overview</h1>
          <p>HoneyMesh for Linux &nbsp; / &nbsp; WinLock for Windows</p>
        </div>
        <span className="window">
          <Clock3 />5 min match window
        </span>
      </div>
      {live && cases && <Cases devices={devices} matches={liveMatches} />}
      {live && devices.length > 0 && <Fleet devices={devices} />}
      <div className="stats">
        {[
          [Hexagon, "Linux nodes", new Set(events.map((e) => e.node)).size],
          [Server, "Linux events", events.length],
          [
            Monitor,
            live ? "Imported reports" : "Windows reports",
            views.length,
          ],
          [
            Network,
            "Shared peers",
            new Set([
              ...links.map((l) => l.ip),
              ...liveMatches.map((m) => m.Event.attacker),
            ]).size,
          ],
        ].map(([Icon, label, value]: any) => (
          <article key={label}>
            <span>
              <Icon />
              {label}
            </span>
            <strong>{value}</strong>
          </article>
        ))}
      </div>
      {live && devices.length > 0 && (
        <LiveInvestigation matches={liveMatches} />
      )}
      <div className="cross">
        <h2>{live ? "Imported report matches" : "Cross-platform matches"}</h2>
        <p>
          Same IP within five minutes. Check the process and event before
          drawing conclusions.
        </p>
        {links.slice(0, 50).map((l) => (
          <button
            key={l.index + l.ip + "/" + l.pid}
            onClick={() => inspect(l.index, l.ip)}
          >
            <span>
              <b>
                <Hexagon />
                {l.event.node}
              </b>
              <small>
                {l.event.type} · {l.event.service}
              </small>
              <small>{utc(l.event.timestamp)} UTC</small>
            </span>
            <span className="peer">
              <code>{l.ip}</code>
              <small>
                {Math.round(
                  Math.abs(Date.parse(l.at) - Date.parse(l.event.timestamp)) /
                    1000,
                )}
                s apart
              </small>
            </span>
            <span>
              <b>
                <Monitor />
                {l.host}
              </b>
              <small>
                {l.image} · PID {l.pid}
              </small>
              <small>{utc(l.at)} UTC</small>
            </span>
            <ArrowRight />
          </button>
        ))}
        {!links.length && (
          <div className="empty">
            {!views.length
              ? "Waiting for Windows reports"
              : !events.length
                ? "No Linux observations available"
                : "No matching peers in this window"}
          </div>
        )}
        {links.length > 50 && <p>Showing 50 of {links.length} matches</p>}
      </div>
      <div className="line meshhead">
        <h2>HoneyMesh activity</h2>
        <div className="tools">
          <label>
            <Search />
            <input
              placeholder="Search Linux events"
              value={query}
              onChange={(e) => search(e.target.value)}
            />
          </label>
        </div>
      </div>
      <div className="table">
        <table>
          <thead>
            <tr>
              {["UTC", "Linux node", "Source IP", "Service", "Event"].map(
                (x) => (
                  <th key={x}>{x}</th>
                ),
              )}
            </tr>
          </thead>
          <tbody>
            {filtered.map((e, i) => (
              <tr key={i}>
                <td>{utc(e.timestamp)}</td>
                <td>{e.node}</td>
                <td>{e.attacker}</td>
                <td>{e.service}</td>
                <td>{e.type}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <Exchange active={false} bans={[]} />
      <footer>
        {live
          ? "Local bridge · Report files and HoneyMesh events refresh every 15 seconds"
          : "Local review · No data sent"}{" "}
        · Review only
      </footer>
    </main>
  );
}
