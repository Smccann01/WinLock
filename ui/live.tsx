import { ManualResponse, type ResponseProps } from "./response";
import { useState } from "react";

export type LiveCall = (action: string, expected: string) => Promise<string>;
export function LiveDefense({
  call,
  model,
  api,
  blocked: locked,
  setBusy,
}: ResponseProps & {
  call: LiveCall;
}) {
  const { current: status, now, refresh } = model;
  const blocked =
    !status ||
    model.uncertain ||
    status.Paused ||
    status.CheckRequired ||
    !["Scalpel", "Shield"].includes(status.Policy) ||
    status.Sessions?.some((s) => s.Mode === "arm-once");
  const [pending, setPending] = useState(""),
    [result, setResult] = useState(""),
    [error, setError] = useState("");
  async function run(action: string) {
    const recovery = action === "release" || action === "pause";
    if (!recovery) setPending(action);

    setError("");
    setResult("");
    try {
      const value = await call(action, "");

      setResult(
        value ||
          (recovery
            ? "Request recorded. Check cleanup before continuing."
            : "Eligibility resumed. No response armed."),
      );
    } catch (e) {
      setError(String(e));
    } finally {
      if (!recovery) setPending("");
      model.invalidate();
    }
  }
  const r = status?.Receipt;
  const seconds = r?.Deadline
    ? Math.max(0, Math.ceil((Date.parse(r.Deadline) - now) / 1000))
    : 0;
  return (
    <section className="manage protect">
      <div className="adminLine">
        <h3>Live Defense · Windows filtering</h3>
        <button onClick={() => void refresh()}>Check live status</button>
      </div>
      <p>
        Changes real network access. Only a locally configured Shield or Scalpel
        policy is eligible. Protect rehearsals cannot authorize a restriction.
      </p>
      <div className="actionCard">
        <strong>
          {!status
            ? "Controller status unknown"
            : status.Paused
              ? "Live defense paused"
              : status.CheckRequired
                ? "Active or awaiting recovery verification"
                : blocked
                  ? "Review session and policy before proceeding"
                  : "Manual approval required"}
        </strong>
        <p>
          The rule covers all TCP ports at the target IP. Existing sessions may
          remain connected. Scalpel can affect multiple instances at one path.
          Pause stops new live responses and requests release. Existing manual
          controls under WinLock are separate.
        </p>
        <button onClick={() => run("pause")}>Pause live defense</button>
        <button onClick={() => run("release")}>Release live restriction</button>
        {status?.Paused && (
          <button
            disabled={!!pending || status.CheckRequired || model.uncertain}
            onClick={() => run("resume")}
          >
            Resume eligibility
          </button>
        )}
        {r?.ID && (
          <p>
            {r.Scope || "Manual"} · {r.Target} ·{" "}
            {r.Effect || "Effect unverified"} ·{" "}
            {r.Verified && !status?.CheckRequired
              ? "Cleanup verified"
              : seconds > 0
                ? seconds + " s to planned release"
                : "Verify rollback under WinLock"}
          </p>
        )}
      </div>
      {pending && <p role="status">Checking current evidence…</p>}
      {error && <p role="alert">{error}</p>}
      {result && <p role="status">{result}</p>}
      <ManualResponse
        api={api}
        model={model}
        setBusy={setBusy}
        blocked={locked || !!pending}
      />
      <p>
        Configure a manual policy and independent recovery under Policy editor.
        See the response guide. An installed filter alone does not prove traffic
        was denied.
      </p>
    </section>
  );
}
