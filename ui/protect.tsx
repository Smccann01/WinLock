import { useEffect, useState } from "react";
import type { Management } from "./manage";
type Proposal = {
  Scopes?: { Name: string; Action: string; Impact: string; Locked: string }[];
  ID: string;
  Revision: string;
  Rule: string;
  Target: string;
  Reason: string;
  Evidence: string;
  Response: string;
  Impact: string;
  Recovery: string;
  Exception: string;
  Status: string;
  Explanation: string;
  Sequence: number;
  PolicyRevision: number;
  At: string;
  Expires: string;
  Resume?: string;
  Actions: string[] | null;
};
type Receipt = {
  Result: string;
  Sequence: number;
  ID: string;
  Rule: string;
  Target: string;
  Action: string;
  Operator: string;
  Reason: string;
  At: string;
};
type Board = {
  Latest: string;
  Recording: boolean;
  Items: Proposal[] | null;
  History: Receipt[] | null;
};
type SimulationState = {
  Paused: boolean;
  Active: string;
  Until: string;
  Generation: number;
  Events:
    | { Action: string; Operator: string; Proposal: string; At: string }[]
    | null;
};
export type ProtectAPI = {
  SimulationState(): Promise<SimulationState>;
  SimulationControl(
    action: string,
    generation: number,
  ): Promise<SimulationState>;
  Proposals(): Promise<Board>;
  CancelProposal(id: string): Promise<void>;
};
const utc = (at: string) =>
  new Date(at).toISOString().slice(0, 19).replace("T", " ") + " UTC";
export function Protect({
  api,
  blocked,
  setBusy,
}: {
  api: Management & ProtectAPI;
  blocked: boolean;
  setBusy: (s: string) => void;
}) {
  const [safety, update] = useState<SimulationState>(),
    [safetyError, warn] = useState(""),
    [board, set] = useState<Board>(),
    [error, fail] = useState(""),
    [message, info] = useState(""),
    [status, filter] = useState("Pending"),
    [id, select] = useState(""),
    [reason, note] = useState(""),
    [ticket, preview] = useState<Awaited<ReturnType<Management["Prepare"]>>>(),
    [now, tick] = useState(Date.now);
  function cancel() {
    if (ticket)
      void api.CancelProposal(ticket.ID).catch((e) => fail(String(e)));
    preview(undefined);
  }
  function clear() {
    cancel();
    note("");
    fail("");
    info("");
  }
  async function control(action: string) {
    if (!safety) return;
    setBusy(action);
    clear();
    try {
      update(await api.SimulationControl(action, safety.Generation));
      await load();
    } catch (e) {
      fail(String(e));
    } finally {
      setBusy("");
    }
  }
  async function load() {
    warn("");
    try {
      update(await api.SimulationState());
    } catch (e) {
      update(undefined);
      warn(String(e));
    }
    set(undefined);
    select("");
    clear();
    try {
      set(await api.Proposals());
      tick(Date.now());
    } catch (e) {
      fail(String(e));
    }
  }
  useEffect(() => {
    void load();
    const timer = setInterval(() => tick(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);
  useEffect(() => {
    if (!safety?.Active) return;
    const ms = Date.parse(safety.Until) - Date.now();
    const timer = setTimeout(() => void load(), Math.max(500, ms + 250));
    return () => clearTimeout(timer);
  }, [safety]);
  const items = board?.Items || [],
    rows = items.filter((p) => status === "All" || p.Status === status);
  const item = rows.find((p) => p.ID === id) || rows[0];
  const elapsed = item && now >= Date.parse(item.Expires);
  const locked = blocked || !!elapsed || reason.trim().length < 5;
  async function act(action: string) {
    if (!item || locked) return;
    setBusy(action);
    fail("");
    info("");
    try {
      if (ticket) {
        preview(undefined);
        const msg = await api.Confirm(ticket.ID);
        await load();
        info(msg);
      } else
        preview(
          await api.Prepare({
            Group: "Protect",
            Target: item.ID,
            Revision: item.Revision,
            Action: action,
            Reason: reason,
          }),
        );
    } catch (e) {
      preview(undefined);
      fail(String(e));
    } finally {
      setBusy("");
    }
  }
  return (
    <section className="manage protect">
      <div className="adminLine">
        <h3>Protect · Simulation only</h3>
        <button onClick={() => void load()}>Reload proposals</button>
      </div>
      <p>
        Approvals record a local simulation. Files, accounts and network access
        stay unchanged.
      </p>
      {safetyError && (
        <div role="alert">Recovery check unavailable · {safetyError}</div>
      )}
      {safety && (
        <div className="actionCard safety">
          <div className="adminLine">
            <strong>
              {safety.Paused ? "Simulations paused" : "Simulations available"}
            </strong>
            <button onClick={() => control(safety.Paused ? "Resume" : "Pause")}>
              {safety.Paused ? "Resume simulations" : "Pause simulations"}
            </button>
            {safety.Active && (
              <button onClick={() => control("Release")}>
                Release simulation
              </button>
            )}
          </div>
          <p>
            {safety.Active
              ? "One active simulation · expires " + utc(safety.Until)
              : "No active simulation"}
          </p>
          <small>
            Pause persists across restarts. Monitoring continues. Release ends
            the current simulation. Manual firewall controls are separate.
          </small>
          <details>
            <summary>
              Recovery history · latest {safety.Events?.length || 0}
            </summary>
            {safety.Events?.map((e, i) => (
              <p key={i}>
                {e.Action} · {utc(e.At)} · {e.Operator}{" "}
                {e.Proposal && " · " + e.Proposal}
              </p>
            ))}
          </details>
        </div>
      )}
      {error && <p role="alert">{error}</p>}
      {message && <p role="status">{message}</p>}
      {board && (
        <>
          <div className="adminLine">
            <select
              aria-label="Proposal status"
              value={status}
              onChange={(e) => {
                filter(e.target.value);
                select("");
                clear();
              }}
            >
              {[
                "Pending",
                "Deferred",
                "Simulated",
                "Declined",
                "Expired",
                "Superseded",
                "Stale",
                "All",
              ].map((v) => (
                <option key={v} value={v}>
                  {v} (
                  {v === "All"
                    ? items.length
                    : items.filter((p) => p.Status === v).length}
                  )
                </option>
              ))}
            </select>
            <small>
              Latest sample · {utc(board.Latest)} · Reload for new evidence and
              status
            </small>
          </div>
          {!board.Recording && (
            <p>Decision recording is off. Configure it under Decisions.</p>
          )}
          <div className="manageBody">
            <div className="inventory">
              {rows.map((p) => (
                <button
                  key={p.ID}
                  aria-pressed={p.ID === item?.ID}
                  onClick={() => {
                    select(p.ID);
                    clear();
                  }}
                >
                  <span>
                    {p.Target}
                    <small>
                      {p.Rule} · {p.Status} · #{p.Sequence}
                    </small>
                  </span>
                </button>
              ))}
              {!rows.length && (
                <p>
                  No proposals in this view. New service reviews and repeated,
                  attributed peer matches appear here. Replay cannot submit a
                  proposal.
                </p>
              )}
            </div>
            {item && (
              <div className="actionCard">
                <strong>{item.Response}</strong>
                <p>{item.Target}</p>
                <small>
                  {item.Status} · Policy revision {item.PolicyRevision} · Sample
                  #{item.Sequence}
                </small>
                <p>{item.Reason}</p>
                <code>{item.Evidence}</code>
                <p>
                  Observed {utc(item.At)}
                  <br />
                  Expires {utc(item.Expires)}
                </p>
                {item.Resume && item.Status === "Deferred" && (
                  <p>Reload after {utc(item.Resume)}</p>
                )}
                <p>{item.Impact}</p>
                <p>{item.Exception}</p>
                <p>{item.Recovery}</p>
                {item.Explanation && <p role="alert">{item.Explanation}</p>}
                {!!item.Actions?.length &&
                  (elapsed ? (
                    <p role="alert">Proposal expired. Reload to refresh.</p>
                  ) : ticket ? (
                    <>
                      <h4>{ticket.Action}</h4>
                      <p>
                        {
                          item.Scopes?.find((s) => s.Action === ticket.Action)
                            ?.Impact
                        }
                      </p>
                      <p>{ticket.Impact}</p>
                      <p>{ticket.Recovery}</p>
                      <p>{ticket.Reason}</p>
                      <p>Preview expires {utc(ticket.Expires)}</p>
                      <button onClick={cancel}>Cancel</button>
                      <button
                        disabled={locked || now >= Date.parse(ticket.Expires)}
                        onClick={() => act(ticket.Action)}
                      >
                        Confirm in Windows
                      </button>
                    </>
                  ) : (
                    <>
                      <label>
                        Review reason
                        <input
                          value={reason}
                          onChange={(e) => note(e.target.value)}
                          maxLength={256}
                        />
                      </label>
                      {item.Scopes && (
                        <div
                          className="scopeGrid"
                          aria-label="Response comparison"
                        >
                          {item.Scopes.map((scope) => (
                            <section key={scope.Name}>
                              <strong>{scope.Name}</strong>
                              <p>{scope.Impact}</p>
                              {scope.Locked && (
                                <small>Locked · {scope.Locked}</small>
                              )}
                              <button
                                disabled={
                                  locked ||
                                  !!scope.Locked ||
                                  !item.Actions?.includes(scope.Action) ||
                                  !safety ||
                                  safety.Paused ||
                                  !!safety.Active
                                }
                                onClick={() => act(scope.Action)}
                              >
                                {scope.Action}
                              </button>
                            </section>
                          ))}
                        </div>
                      )}
                      {item.Actions.filter(
                        (a) => !item.Scopes?.some((s) => s.Action === a),
                      ).map((a) => (
                        <button
                          key={a}
                          disabled={
                            locked ||
                            (a === "Approve simulation" &&
                              (!safety || safety.Paused || !!safety.Active))
                          }
                          onClick={() => act(a)}
                        >
                          {a}
                        </button>
                      ))}
                    </>
                  ))}
              </div>
            )}
          </div>
          <details>
            <summary>
              Local receipts · latest {board.History?.length || 0}
            </summary>
            {board.History?.map((r, i) => (
              <div className="actionCard" key={i}>
                <strong>{r.Action}</strong>
                <p>
                  {r.Target} · {r.Rule}
                </p>
                <p>
                  Sample #{r.Sequence} · {r.Result}
                </p>
                <p>{r.Reason}</p>
                <small>
                  {utc(r.At)} · {r.Operator} · {r.ID}
                </small>
              </div>
            ))}
          </details>
        </>
      )}
    </section>
  );
}
