import { ManualResponse, type ResponseAPI } from "./response";
import type { Defense } from "./center";
import type { View } from "./main";
import { ProcessEvidence } from "./evidence";
import { useState, useEffect } from "react";
import { RefreshCw, FolderPlus, Check, CheckCheck } from "lucide-react";

type Occurrence = {
  Sequence: number;
  At: string;
  Before: string;
  After: string;
  Partial: boolean;
};
type Incident = {
  ID: string;
  Previous: string;
  Rule: string;
  Target: string;
  Status: string;
  Acknowledged?: { Owner: string; Note: string; At: string };
  Owner: string;
  Note: string;
  Updated: string;
  First: string;
  Last: string;
  Count: number;
  Revision: number;
  Partial: boolean;
  Timeline: Occurrence[];
};
type Board = {
  Queue: { Items: Incident[]; Gap: string; Cursor: number; Capacity: number };
  Cases: Record<string, number>;
};
export type InboxAPI = {
  Incidents(): Promise<Board>;
  Triage(
    id: string,
    revision: number,
    action: string,
    note: string,
  ): Promise<string>;
};
const utc = (s: string) =>
  new Date(s).toISOString().slice(0, 19).replace("T", " ") + " UTC";
const short = (p: string) => p.split(/[\\/]/).pop();
export function Inbox({
  model,
  sample,
  api,
  setBusy,
  blocked,
}: {
  api: InboxAPI & Partial<ResponseAPI>;
  model: Defense;
  sample?: View["Latest"];
  setBusy: (s: string) => void;
  blocked: boolean;
}) {
  const [board, show] = useState<Board>(),
    [reload, tick] = useState(0);
  const [filter, choose] = useState("All"),
    [query, search] = useState(""),
    [id, select] = useState("");
  const [error, fail] = useState(""),
    [message, success] = useState(""),
    [note, write] = useState(""),
    [resolve, ask] = useState(false);
  useEffect(() => {
    let live = true;
    api
      .Incidents()
      .then((b) => {
        if (live) show(b);
      })
      .catch((e) => {
        if (live) fail(String(e));
      });
    return () => {
      live = false;
    };
  }, [api, reload]);
  const items = board?.Queue.Items || [];
  const matches = items.filter(
    (r) =>
      (filter === "All" || filter === r.Status) &&
      [r.Target, r.Owner, r.ID]
        .join(" ")
        .toLowerCase()
        .includes(query.trim().toLowerCase()),
  );
  const r = matches.find((x) => x.ID === id) ?? matches[0];
  function clear() {
    ask(false);
    write("");
  }
  function refresh() {
    clear();
    show(undefined);
    tick((n) => n + 1);
  }
  async function act(action: string) {
    if (!r) return;
    setBusy("incident");
    fail("");
    success("");
    try {
      success(await api.Triage(r.ID, r.Revision, action, note.trim()));
      refresh();
    } catch (e) {
      fail(String(e));
      ask(false);
    } finally {
      setBusy("");
    }
  }
  const linked = r && board?.Cases[r.ID];
  const disabled =
    blocked ||
    note.trim().length < 3 ||
    new TextEncoder().encode(note.trim()).length > 500;
  return (
    <section className="manage inbox">
      <div className="adminLine">
        <h3>Incident inbox</h3>
        <button
          onClick={() => {
            fail("");
            success("");
            refresh();
          }}
        >
          <RefreshCw />
          Reload incidents
        </button>
      </div>
      {error && <div role="alert">{error}</div>}
      {message && <p role="status">{message}</p>}
      {!board && !error && <p>Reading incident history…</p>}
      {board && (
        <>
          <p>
            File changes through sample #{board.Queue.Cursor} · {items.length}{" "}
            of {board.Queue.Capacity} retained. Oldest resolved incidents rotate
            first.
          </p>
          {board.Queue.Gap && <div role="alert">{board.Queue.Gap}</div>}
          {items.length >= board.Queue.Capacity &&
            items.every((x) => x.Status !== "Resolved") && (
              <div role="alert">
                Inbox full. Preserve evidence and resolve reviewed incidents to
                resume capture.
              </div>
            )}
          <div className="adminLine">
            <input
              aria-label="Search incidents"
              placeholder="Search file, owner or ID"
              value={query}
              onChange={(e) => {
                clear();
                search(e.target.value);
              }}
            />
            <select
              aria-label="Incident status"
              value={filter}
              onChange={(e) => {
                clear();
                choose(e.target.value);
              }}
            >
              {["All", "Open", "Acknowledged", "Resolved"].map((s) => (
                <option key={s} value={s}>
                  {s} (
                  {items.filter((x) => s === "All" || x.Status === s).length})
                </option>
              ))}
            </select>
          </div>
          {!r ? (
            <p>
              {items.length
                ? "No incidents match these filters."
                : "No file changes recorded. Check Admin → Files for monitored paths."}
            </p>
          ) : (
            <div className="manageBody">
              <div className="inventory">
                {matches.map((x) => (
                  <button
                    key={x.ID}
                    aria-pressed={x.ID === r.ID}
                    onClick={() => {
                      clear();
                      select(x.ID);
                    }}
                  >
                    <span>
                      {short(x.Target)}
                      <small>
                        {x.Status} · {x.Count}{" "}
                        {x.Count === 1 ? "change" : "changes"}
                      </small>
                      <small>{utc(x.Last)}</small>
                    </span>
                  </button>
                ))}
              </div>
              <article className="actionCard">
                <strong>
                  {r.Rule} · {r.Status}
                </strong>
                <p>{r.Target}</p>
                <details key={r.ID}>
                  <summary>Investigate current evidence</summary>
                  <p>
                    A matching executable path does not identify who changed
                    this file. File history and the latest network sample may
                    cover different times.
                  </p>
                  {sample ? (
                    <FileContext sample={sample} target={r.Target} />
                  ) : (
                    <p>No fresh sample. Review the recorded timeline below.</p>
                  )}
                </details>
                <small>
                  First · {utc(r.First)}
                  <br />
                  Last · {utc(r.Last)}
                </small>
                <ManualResponse
                  key={r.ID + "-" + r.Revision}
                  incident={r}
                  api={api}
                  model={model}
                  blocked={blocked || !!board.Queue.Gap || !sample}
                  setBusy={setBusy}
                />
                {r.Partial && (
                  <div role="alert">Partial coverage during this incident</div>
                )}
                <details>
                  <summary>
                    Evidence timeline ({r.Timeline.length} of {r.Count})
                  </summary>
                  <p>Incident {r.ID}</p>
                  {r.Previous && <p>Previous incident {r.Previous}</p>}
                  {r.Count > r.Timeline.length && (
                    <p>First and latest 31 changes retained.</p>
                  )}
                  {r.Timeline.slice()
                    .reverse()
                    .map((o) => (
                      <div key={o.Sequence} className="incidentEvent">
                        <b>
                          #{o.Sequence} · {utc(o.At)}
                        </b>
                        {o.Partial && <p>Partial coverage</p>}
                        <p>
                          Before
                          <br />
                          <code>{o.Before}</code>
                        </p>
                        <p>
                          After
                          <br />
                          <code>{o.After}</code>
                        </p>
                      </div>
                    ))}
                </details>
                {r.Status === "Resolved" && r.Acknowledged && (
                  <p>
                    Acknowledged by {r.Acknowledged.Owner} ·{" "}
                    {utc(r.Acknowledged.At)}
                    <br />
                    {r.Acknowledged.Note}
                  </p>
                )}
                {r.Owner && (
                  <p>
                    {r.Owner} · {utc(r.Updated)}
                    <br />
                    {r.Note}
                  </p>
                )}
                {linked && (
                  <p>
                    Case #{linked} · original import preserved under Investigate
                    → Cases.
                  </p>
                )}
                {(r.Status !== "Resolved" || !linked) && (
                  <>
                    <label>
                      Operator note
                      <input
                        placeholder="Reason or outcome · omit secrets"
                        maxLength={500}
                        value={note}
                        onChange={(e) => write(e.target.value)}
                      />
                    </label>
                    <div className="adminLine">
                      {resolve ? (
                        <>
                          <p>
                            Resolve this incident? Future changes will open a
                            linked incident. The file and baseline will stay
                            unchanged.
                          </p>
                          <button onClick={() => ask(false)}>Cancel</button>
                          <button
                            className="primary"
                            disabled={disabled}
                            onClick={() => act("Resolve")}
                          >
                            Confirm resolution
                          </button>
                        </>
                      ) : (
                        <>
                          {!linked && (
                            <button
                              className="primary"
                              disabled={disabled}
                              onClick={() => act("Import")}
                            >
                              <FolderPlus />
                              Import to Cases
                            </button>
                          )}
                          {r.Status === "Open" && (
                            <button
                              disabled={disabled}
                              onClick={() => act("Acknowledge")}
                            >
                              <Check />
                              Acknowledge
                            </button>
                          )}
                          {r.Status !== "Resolved" && (
                            <button
                              disabled={disabled}
                              onClick={() => ask(true)}
                            >
                              <CheckCheck />
                              Resolve
                            </button>
                          )}
                        </>
                      )}
                    </div>
                    <small>
                      Imports save the current timeline once. Later changes
                      remain in the inbox.
                    </small>
                  </>
                )}
              </article>
            </div>
          )}
        </>
      )}
    </section>
  );
}

function FileContext({
  sample,
  target,
}: {
  sample: View["Latest"];
  target: string;
}) {
  const match = (value: string) =>
    value.replaceAll("/", "\\").toLowerCase() ===
    target.replaceAll("/", "\\").toLowerCase();
  const ids = Object.entries(sample.Images ?? {}).filter(([, image]) =>
    match(image.Path),
  );
  const decisions =
    sample.Decisions?.Recent?.filter((row) => match(row.Target)) ?? [];
  return (
    <>
      <p>Latest observation · {utc(sample.At)}</p>
      {ids.length ? (
        ids.map(([pid]) => (
          <ProcessEvidence key={pid} sample={sample} pid={Number(pid)} />
        ))
      ) : (
        <p>
          No matching executable path recorded. WinLock only hashes selected
          network owners.
        </p>
      )}
      {decisions.length ? (
        decisions.map((d, i) => (
          <p key={i}>
            {utc(d.At)} · {d.Rule} · {d.Outcome} · {d.Reason}
          </p>
        ))
      ) : (
        <p>No retained decision for this exact path.</p>
      )}
    </>
  );
}
