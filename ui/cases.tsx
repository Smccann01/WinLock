import { useEffect, useState } from "react";
import type { Device } from "./fleet";
import type { LiveMatch } from "./mesh";
import { FolderOpen } from "lucide-react";

type Change = {
  At: string;
  Analyst: string;
  Owner: string;
  Note: string;
  Status: string;
};
type Incident = {
  ID: string;
  Label: string;
  EventID: string;
  Fixture: boolean;
  Match?: LiveMatch;
  Summary?: Device["Latest"];
  History: Change[];
};
type Book = { Analyst: string; Items: Incident[] | null };
async function checksum(data: unknown) {
  const hash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(JSON.stringify(data)),
  );
  return Array.from(new Uint8Array(hash), (x) =>
    x.toString(16).padStart(2, "0"),
  ).join("");
}
async function exportCase(c: Incident) {
  const Evidence = {
    Reference: c.ID,
    Synthetic: c.Fixture,
    Observed: c.Summary?.Observed ?? c.Match?.Observed,
    LinuxTime: c.Match?.Event.timestamp,
    Partial: c.Summary?.Partial ?? c.Match?.Partial,
    Truncated: c.Summary?.Truncated ?? c.Match?.Truncated,
    Changes: c.History.map(({ At, Status }) => ({ At, Status })),
  };
  const report = { Evidence, SHA256: await checksum(Evidence) };
  const a = document.createElement("a");
  a.href = URL.createObjectURL(
    new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }),
  );
  a.download = "case-" + c.ID.slice(0, 12) + ".json";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
export function Cases({
  devices,
  matches,
}: {
  devices: Device[];
  matches: LiveMatch[];
}) {
  const [book, set] = useState<Book>(),
    [selected, pick] = useState(""),
    [notice, tell] = useState(""),
    [busy, wait] = useState(false);
  async function load() {
    const r = await fetch("cases", { cache: "no-store" });
    if (!r.ok) throw Error("Cannot read cases");
    set(await r.json());
  }
  useEffect(() => {
    load().catch((e) => tell(String(e)));
  }, []);
  const rows = book?.Items ?? [];
  const current = rows.find((x) => x.ID === selected) ?? rows[0];
  const last = current?.History.at(-1);
  async function save(data: object) {
    wait(true);
    tell("");
    try {
      const res = await fetch("cases", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(data),
      });
      if (!res.ok)
        throw Error(
          res.status === 409
            ? "Duplicate or changed evidence. Refresh cases and review before retrying."
            : res.status === 507
              ? "Case limit reached."
              : "Could not save case. Check field lengths and write access.",
        );
      const saved = await res.json();
      await load();
      pick(saved.ID);
      tell("Case saved");
    } catch (e) {
      tell(String(e));
    } finally {
      wait(false);
    }
  }
  return (
    <details className="membership casebook">
      <summary>
        <FolderOpen />
        Investigations · {rows.length} {rows.length === 1 ? "case" : "cases"}
      </summary>
      <p>
        {book?.Analyst ? "Editing as " + book.Analyst : "Read only"} · Local
        case history
      </p>
      <div className="actions">
        <button
          disabled={busy}
          onClick={() =>
            load()
              .then(() => tell("Cases refreshed"))
              .catch((e) => tell(String(e)))
          }
        >
          Refresh cases
        </button>
        {book?.Analyst && (
          <form
            className="actions"
            onSubmit={(e) => {
              e.preventDefault();
              const key = String(new FormData(e.currentTarget).get("source"));
              save(
                key.startsWith("m:")
                  ? { MatchID: key.slice(2), Status: "Open" }
                  : { EventID: key.slice(2), Status: "Open" },
              );
            }}
          >
            <select
              required
              aria-label="Case evidence"
              name="source"
              defaultValue=""
            >
              <option value="">Choose evidence</option>
              {matches.map((m) => (
                <option key={m.ID} value={"m:" + m.ID}>
                  {m.Label} · {m.Peer.Remote} · PID {m.Peer.PID} · {m.Observed}
                </option>
              ))}
              {devices
                .filter((d) => !d.Revoked && d.Latest)
                .map((d) => (
                  <option key={d.ID} value={"s:" + d.Latest!.EventID}>
                    {d.Fixture ? "Lab · " : ""}
                    {d.Label} · #{d.Latest!.Sequence} · {d.ID.slice(0, 8)}
                  </option>
                ))}
            </select>
            <button disabled={busy}>Open case</button>
          </form>
        )}
      </div>
      {notice && <p role="status">{notice}</p>}
      {current && last && (
        <>
          <p>
            <select
              aria-label="Select case"
              value={current.ID}
              onChange={(e) => pick(e.target.value)}
            >
              {rows.map((c) => (
                <option key={c.ID} value={c.ID}>
                  {c.ID.slice(0, 8)} · {c.Label} · {c.History.at(-1)?.Status} ·{" "}
                  {c.History.at(-1)?.Owner || "Unassigned"}
                </option>
              ))}
            </select>
          </p>
          <p>
            {current.Fixture ? "Synthetic · " : ""}Windows record ·{" "}
            {current.EventID}
          </p>
          {current.Match && (
            <p>
              {current.Match.Observed} · {current.Match.Peer.Image} · PID{" "}
              {current.Match.Peer.PID} · Started{" "}
              {current.Match.Peer.Started || "unknown"} ·{" "}
              {current.Match.Peer.Remote} ↔ {current.Match.Event.node} ·{" "}
              {current.Match.Event.type} · {current.Match.Event.timestamp}
            </p>
          )}
          {current.Summary && (
            <>
              <p>
                {current.Summary.Observed} ·{" "}
                {current.Summary.Alerts?.map((a) => a.Rule).join(", ") ||
                  "No findings"}
              </p>
              {current.Summary.Peers?.map((p, i) => (
                <p key={i}>
                  {p.Image} · PID {p.PID} · Started {p.Started || "unknown"} ·{" "}
                  {p.Remote}
                </p>
              ))}
            </>
          )}
          <ol>
            {current.History.map((x, i) => (
              <li key={i}>
                <small>
                  {x.At} · {x.Analyst}
                </small>
                <b>
                  {x.Status} · {x.Owner || "Unassigned"}
                </b>
                <span>{x.Note}</span>
              </li>
            ))}
          </ol>
          {book?.Analyst && (
            <form
              key={current.ID + current.History.length}
              onSubmit={(e) => {
                e.preventDefault();
                save({
                  ID: current.ID,
                  Revision: current.History.length,
                  ...Object.fromEntries(new FormData(e.currentTarget)),
                });
              }}
            >
              <div className="actions">
                <input
                  name="Owner"
                  defaultValue={last.Owner}
                  maxLength={64}
                  placeholder="Assign to"
                  aria-label="Assign to"
                />
                <select
                  name="Status"
                  aria-label="Disposition"
                  defaultValue={last.Status}
                >
                  {["Open", "Investigating", "Benign", "Confirmed"].map((x) => (
                    <option key={x}>{x}</option>
                  ))}
                </select>
              </div>
              <textarea
                name="Note"
                maxLength={1500}
                placeholder="Add investigation note"
                aria-label="Investigation note"
              />
              <button disabled={busy}>Save update</button>
            </form>
          )}
          <p>
            <button onClick={() => exportCase(current)}>
              Export redacted case
            </button>
          </p>
        </>
      )}
      <label>
        Verify redacted export{" "}
        <input
          type="file"
          accept=".json"
          onChange={async (e) => {
            try {
              const f = e.target.files?.[0];
              if (!f || f.size > 100000) throw Error();
              const data = JSON.parse(await f.text());
              if (
                !data.Evidence?.Reference ||
                (await checksum(data.Evidence)) !== data.SHA256
              )
                throw Error();
              tell("Evidence checksum matches");
            } catch {
              tell("Invalid case or checksum mismatch");
            }
          }}
        />
      </label>
    </details>
  );
}
