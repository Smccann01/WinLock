import { useEffect, useState } from "react";
import { ShieldAlert } from "lucide-react";
import type { Defense } from "./center";

type Review = {
  Ticket: string;
  Machine: string;
  Scope: string;
  Application: string;
  Digest: string;
  Endpoint: string;
  Address: string;
  Recovery: string;
  Impact: string;
  Operator: string;
  Decision: string;
  PID: number;
  Sequence: number;
  Started: string;
  Observed: string;
  Expires: string;
  Limit: number;
};
export type ResponseAPI = {
  PreviewResponse(id: string, revision: number): Promise<Review>;
  DiscardResponse(ticket: string): Promise<void>;
  ConfirmResponse(ticket: string, reason: string): Promise<string>;
};
export type ResponseProps = {
  api: Partial<ResponseAPI>;
  model: Defense;
  blocked: boolean;
  setBusy: (value: string) => void;
};
type FileIncident = {
  ID: string;
  Revision: number;
  Target: string;
  Partial: boolean;
  Status: string;
  Timeline: { After: string }[];
};
export function ManualResponse({
  api,
  model,
  blocked,
  setBusy,
  incident,
}: ResponseProps & { incident?: FileIncident }) {
  const [preview, show] = useState<Review>(),
    [reason, write] = useState(""),
    [error, fail] = useState(""),
    [result, report] = useState(""),
    [active, track] = useState<Review>();
  const c = model.current;
  const receipt = c?.Receipt;
  const pending =
    active &&
    receipt?.Decision === active.Decision &&
    receipt.Scope === active.Scope &&
    receipt.Target === active.Address
      ? receipt
      : undefined;
  const unavailable =
    blocked ||
    model.uncertain ||
    !c ||
    c.CheckRequired ||
    c.Paused ||
    model.snapshot?.Service !== "Running" ||
    !["Scalpel", "Shield"].includes(c.Policy) ||
    c.Sessions?.some((s) => s.Mode === "arm-once");
  const remaining = preview
    ? Math.ceil((Date.parse(preview.Expires) - model.now) / 1000)
    : 0;
  const stale = preview && (!(remaining > 0) || preview.Scope !== c?.Policy);
  useEffect(() => {
    if (!preview) return;
    const key = preview.Ticket;
    return () => {
      void api.DiscardResponse?.(key).catch(() => {});
    };
  }, [api, preview]);
  useEffect(() => {
    if (!active || !preview) return;
    const t = setInterval(() => void model.refresh(), 2000);
    return () => clearInterval(t);
  }, [active, preview, model.refresh]);
  if (!api.PreviewResponse || !api.ConfirmResponse || !api.DiscardResponse)
    return null;
  if (
    incident &&
    (incident.Status === "Resolved" ||
      incident.Partial ||
      !incident.Target.toLowerCase().endsWith(".exe") ||
      !/^[a-f0-9]{64}$/i.test(
        incident.Timeline[incident.Timeline.length - 1]?.After || "",
      ))
  )
    return (
      <p>
        Live review requires an unresolved executable change with complete
        coverage and a recorded SHA-256.
      </p>
    );
  async function run(confirm: boolean) {
    setBusy(confirm ? "response" : "preview");
    fail("");
    report("");
    try {
      if (confirm && preview) {
        track(preview);
        report(await api.ConfirmResponse!(preview.Ticket, reason.trim()));
      } else {
        track(undefined);
        const v = await api.PreviewResponse!(
          incident?.ID || "",
          incident?.Revision || 0,
        );
        if (
          !v.Ticket ||
          !v.Decision ||
          v.Scope !== c?.Policy ||
          !Number.isFinite(Date.parse(v.Expires)) ||
          Date.parse(v.Expires) <= Date.now() ||
          (incident &&
            (v.Application !== incident.Target ||
              v.Digest !==
                incident.Timeline[incident.Timeline.length - 1]?.After))
        ) {
          if (v.Ticket) await api.DiscardResponse!(v.Ticket);
          throw Error("Evidence changed. Reload and review again.");
        }
        show(v);
      }
    } catch (e) {
      fail(String(e));
    } finally {
      if (confirm) {
        show(undefined);
        write("");
        model.invalidate();
      }
      setBusy("");
    }
  }
  return (
    <section className="responseReview">
      {incident && (
        <>
          <strong>
            <ShieldAlert /> Manual network response
          </strong>
          <p>
            A file change alone cannot authorize blocking. Check the saved
            policy against two recent network observations and this file’s path
            and digest.
          </p>
        </>
      )}
      {preview && !active ? (
        <div>
          <strong>Live restriction preview</strong>
          <h4>
            {preview.Scope} · {preview.Address}
          </h4>
          <p>
            {preview.Scope === "Shield"
              ? "All applications"
              : "All instances at this executable path"}{" "}
            · New outbound TCP on <b>all ports</b> for up to {preview.Limit}{" "}
            seconds. Existing sessions may continue.
          </p>
          <dl>
            <dt>Application</dt>
            <dd>
              {preview.Application} · PID {preview.PID}
            </dd>
            <dt>SHA-256</dt>
            <dd>{preview.Digest}</dd>
            <dt>Evidence</dt>
            <dd>
              {preview.Endpoint} · Samples #{preview.Sequence - 1} and #
              {preview.Sequence} ·{" "}
              {Math.max(
                0,
                Math.floor((model.now - Date.parse(preview.Observed)) / 1000),
              )}
              s old
            </dd>
            <dt>Observed owners</dt>
            <dd>{preview.Impact}</dd>
            <dt>Recovery</dt>
            <dd>{preview.Recovery}</dd>
            <dt>Operator</dt>
            <dd>
              {preview.Operator} · {preview.Machine}
            </dd>
          </dl>
          <p>
            Verify outbound direction and independent console access. Use
            Release live for early removal.
          </p>
          <label>
            Response reason
            <input
              value={reason}
              placeholder="Why is this restriction necessary?"
              onChange={(e) => write(e.target.value)}
              maxLength={256}
            />
          </label>
          <p>
            {stale
              ? "Review expired or policy changed. Discard and check again."
              : "Approval expires in " + remaining + "s"}
          </p>
          <div className="adminLine">
            <button
              onClick={() => {
                show(undefined);
                write("");
              }}
            >
              Discard live preview
            </button>
            <button
              className="approveResponse"
              disabled={
                !!unavailable ||
                !!stale ||
                reason.trim().length < 5 ||
                new TextEncoder().encode(reason.trim()).length > 256
              }
              onClick={() => run(true)}
            >
              Confirm live change in Windows
            </button>
          </div>
        </div>
      ) : active && preview ? (
        <p role="status">
          Waiting for Windows approval or controller cleanup. Use the recovery
          strip for early release.
        </p>
      ) : (
        <button disabled={!!unavailable} onClick={() => run(false)}>
          {incident ? "Check incident eligibility" : "Preview live restriction"}
        </button>
      )}
      {unavailable && !active && (
        <p>
          Check service health, monitoring, live policy, pause state, pending
          authorization and rollback before continuing.
        </p>
      )}
      {error && <p role="alert">{error}</p>}
      {result && <p role="status">{result}</p>}
      {pending && (
        <div className="receipt">
          <strong>
            {pending.Verified && !c?.CheckRequired
              ? "Cleanup verified"
              : "Recovery check required"}
          </strong>
          <p>
            {pending.Effect} · {pending.ID}
          </p>
          <p>
            Confirm traffic effects independently. A receipt records
            installation and cleanup.
          </p>
        </div>
      )}
      {result && !pending && (
        <p>
          Check the matching decision in recovery history before relying on this
          result.
        </p>
      )}
    </section>
  );
}
