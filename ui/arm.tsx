import { useEffect, useRef, useState } from "react";
import { Timer } from "lucide-react";
import type { Defense } from "./center";

type Review = {
  Ticket: string;
  Fingerprint: string;
  Machine: string;
  Operator: string;
  Application: string;
  Digest: string;
  Endpoint: string;
  Recovery: string;
  Limit: number;
  PolicyExpires: string;
  ReviewExpires: string;
};
export type ArmAPI = {
  PreviewArm(): Promise<Review>;
  DiscardArm(key: string): Promise<void>;
  ConfirmArm(key: string, reason: string): Promise<string>;
  CancelArm(id: string): Promise<void>;
};
function remaining(end: number, now: number) {
  const n = Math.max(0, Math.ceil((end - now) / 1000));
  return Math.floor(n / 60) + ":" + String(n % 60).padStart(2, "0");
}
export function ArmOnce({
  api,
  model,
  blocked,
  setBusy,
}: {
  api: ArmAPI;
  model: Defense;
  blocked: boolean;
  setBusy: (value: string) => void;
}) {
  const [review, show] = useState<Review>(),
    [reason, write] = useState(""),
    [ack, agree] = useState(false),
    [error, fail] = useState(""),
    [notice, report] = useState("");
  const running = useRef(false);
  const { current: c, now } = model;
  const arm = c?.Arm;
  const session = c?.Sessions?.find(
    (s) => s.Mode === "arm-once" && s.ID === arm?.ID,
  );
  const deadline = arm ? Date.parse(arm.At) + 600000 : 0;
  const waiting = arm?.State === "Waiting" || arm?.State === "Cancel requested";
  const cooldown = c?.CooldownUntil ? Date.parse(c.CooldownUntil) : 0;
  const ready =
    !!c &&
    !blocked &&
    !model.uncertain &&
    !c.CheckRequired &&
    !c.Paused &&
    !c.Sessions?.length &&
    c.Policy === "Scalpel" &&
    c.AllowOnce === true &&
    model.snapshot?.Service === "Running" &&
    cooldown <= now;
  const expires = review
    ? Math.min(
        Date.parse(review.ReviewExpires),
        Date.parse(review.PolicyExpires) - 600000,
      )
    : 0;
  const valid = ready && expires > now;
  useEffect(() => {
    if (!review) return;
    return () => {
      void api.DiscardArm(review.Ticket).catch(() => {});
    };
  }, [review, api]);
  function discard() {
    show(undefined);
    write("");
    agree(false);
  }
  async function run(action: "review" | "confirm" | "cancel") {
    if (running.current) return;
    running.current = true;
    fail("");
    report("");
    setBusy("arm");
    try {
      if (action === "review") {
        const v = await api.PreviewArm();
        show(v);
      } else if (action === "confirm" && review && valid && ack) {
        const id = await api.ConfirmArm(review.Ticket, reason.trim());
        report(
          "Reservation " +
            id +
            " recorded. Check the controller outcome below.",
        );
      } else if (action === "cancel" && arm) {
        await api.CancelArm(arm.ID);
        report("Cancellation sent. Check for Canceled before relying on it.");
      }
    } catch (e) {
      fail(String(e));
    } finally {
      if (action === "confirm") discard();
      running.current = false;
      setBusy("");
      model.invalidate();
    }
  }
  return (
    <section className="shadowPanel armPanel">
      <header>
        <Timer />
        <div>
          <h3>Arm once</h3>
          <p>Scalpel · authorized Windows pilot</p>
        </div>
      </header>
      <p>
        One automatic restriction can trigger immediately or during the next ten
        minutes. Closing the dashboard leaves the controller running. No
        automatic retry.
      </p>
      {!c && (
        <p role="alert">
          Controller unavailable. Verify status independently before continuing.
        </p>
      )}
      {arm && (
        <div className="shadowSession">
          <strong>
            {waiting && (!session || model.uncertain || deadline <= now)
              ? "Waiting status unconfirmed"
              : arm.State}
          </strong>{" "}
          · {arm.Owner}
          <p>
            Session {arm.ID} · Reserved {new Date(arm.At).toLocaleString()}
          </p>
          <details>
            <summary>Reserved fingerprint</summary>
            <code>{arm.Key}</code>
          </details>
          {waiting && (
            <>
              <p>
                Authorization deadline {new Date(deadline).toLocaleString()} ·{" "}
                {remaining(deadline, now)} remaining
              </p>
              {arm.State === "Waiting" && deadline > now && (
                <button onClick={() => run("cancel")}>
                  Cancel pending authorization
                </button>
              )}
              {arm.State === "Cancel requested" && (
                <p>Awaiting controller acknowledgement.</p>
              )}
            </>
          )}
          {arm.State === "Dispatched" && (
            <p>
              Check the recovery strip. Use Pause live or Release live to
              request rollback.
            </p>
          )}
          {arm.State === "Interrupted" && (
            <p role="alert">
              Check recovery and the last receipt. This reservation will not
              retry.
            </p>
          )}
          {arm.Decision && (
            <p>
              Decision {arm.Decision} ·{" "}
              {c?.Receipt.Decision === arm.Decision &&
              c.Receipt.ArmID === arm.ID &&
              c.Receipt.Operator === arm.Owner &&
              c.Receipt.Scope === "Scalpel" &&
              c.Receipt.Verified &&
              !c.CheckRequired
                ? "Cleanup verified"
                : "Verify the matching receipt in Recovery"}
            </p>
          )}
        </div>
      )}
      {cooldown > now && (
        <p>
          Rearm cooldown · {remaining(cooldown, now)} remaining. A different
          policy fingerprint is also required.
        </p>
      )}
      {error && <p role="alert">{error}</p>}
      {notice && <p role="status">{notice}</p>}
      {!review ? (
        <>
          <p>
            Requires a separately authorized Scalpel policy with AllowOnce
            enabled. Saving in the policy editor disables that permission.
            Finish shadow sessions and verify recovery first.
          </p>
          {c && !c.AllowOnce && (
            <p>
              Unavailable. Check pilot permission, Scalpel scope and at least
              ten minutes of policy lifetime.
            </p>
          )}
          <button disabled={!ready} onClick={() => run("review")}>
            Review one-shot policy
          </button>
        </>
      ) : (
        <div className="responseReview">
          <strong>May trigger immediately · every instance at this path</strong>
          <p>
            Restricts new outbound TCP on all ports to the observed IP for up to{" "}
            {review.Limit} seconds. Existing connections may continue.
          </p>
          <dl>
            {Object.entries({
              Machine: review.Machine,
              Operator: review.Operator,
              Application: review.Application,
              "SHA-256": review.Digest,
              "Observed endpoint": review.Endpoint,
              Recovery: review.Recovery,
              Fingerprint: review.Fingerprint,
              "Policy expires": new Date(review.PolicyExpires).toLocaleString(),
            }).map(([name, value]) => (
              <div key={name} style={{ display: "contents" }}>
                <dt>{name}</dt>
                <dd>{value}</dd>
              </div>
            ))}
          </dl>
          <p>
            {valid
              ? "Review expires in " + remaining(expires, now)
              : "Review unavailable or expired. Discard and recheck."}
          </p>
          <label>
            Authorization reason
            <input
              value={reason}
              onChange={(e) => write(e.target.value)}
              placeholder="Describe the authorized trial"
            />
          </label>
          <label>
            <input
              type="checkbox"
              checked={ack}
              onChange={(e) => agree(e.target.checked)}
            />{" "}
            I verified independent recovery and authorize one automatic
            response.
          </label>
          <p>Reservation starts a 21-minute cooldown even if canceled.</p>
          <div className="adminLine">
            <button onClick={discard}>Discard review</button>
            <button
              className="approveResponse"
              disabled={
                !valid ||
                !ack ||
                reason.trim().length < 5 ||
                new TextEncoder().encode(reason.trim()).length > 256
              }
              onClick={() => run("confirm")}
            >
              Authorize in Windows
            </button>
          </div>
        </div>
      )}
    </section>
  );
}
