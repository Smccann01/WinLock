import { useEffect, useState } from "react";
import { Hexagon } from "lucide-react";
export type Membership = {
  Open(action: string): Promise<void>;
  Share(ip: string, approve: boolean): Promise<string>;
};
export function Exchange({
  api,
  active,
  bans,
  expires,
}: {
  api?: Membership;
  active: boolean;
  bans: string[];
  expires?: Record<string, string>;
}) {
  const [clock, setClock] = useState(Date.now);
  useEffect(() => {
    if (!active || !bans.length) return;
    const timer = setInterval(() => setClock(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [active, bans.length]);
  const visible = bans.filter(
    (ip) => Date.parse(expires?.[ip] ?? "") > Math.max(clock, Date.now()),
  );
  const [status, message] = useState("");
  const [busy, setBusy] = useState(false);
  const [ip, setIP] = useState("");
  const [preview, confirm] = useState("");
  async function act(action: string) {
    if (!api || busy) return;
    setBusy(true);
    message("");
    try {
      if (action === "preview") confirm(await api.Share(ip, false));
      else if (action === "submit") {
        confirm("");
        message("Exchange response · " + (await api.Share(ip, true)));
      } else {
        await api.Open(action);
        if (action === "activate")
          message(
            "Membership verified. The agent will refresh on the next sample.",
          );
        if (action === "checkout")
          message("Finish payment in your browser, then select Activate.");
      }
    } catch (e) {
      message(String(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <details className="membership">
      <summary>
        <Hexagon /> HoneyMesh Exchange ·{" "}
        {active ? "Connected" : "$5 per node / month"}
      </summary>
      <p>
        WinLock is free. Optional hosted membership lets one Windows device
        receive reviewed bans and submit local bans for moderation. No Linux
        package required. Shared bans never trigger automatic blocking.
      </p>
      <div className="actions">
        {api ? (
          <>
            <button disabled={busy} onClick={() => act("details")}>
              Subscription details ↗
            </button>
            {!active && (
              <>
                <button disabled={busy} onClick={() => act("checkout")}>
                  Subscribe · $5/month
                </button>
                <button disabled={busy} onClick={() => act("activate")}>
                  Activate
                </button>
              </>
            )}
            <button disabled={busy} onClick={() => act("manage")}>
              Manage billing ↗
            </button>
          </>
        ) : (
          <a
            href="https://honeymesh.io/subscribe"
            target="_blank"
            rel="noreferrer"
          >
            View subscription details ↗
          </a>
        )}
      </div>
      {api && active && (
        <>
          <p>
            Reviewed community bans ·{" "}
            {visible.length ? visible.join(", ") : "No unexpired bans"}
          </p>
          <p>
            Share a public IP blocked by WinLock in the past five minutes. Only
            submit confirmed abuse.
          </p>
          <div className="actions">
            <input
              aria-label="Recently blocked public IP"
              placeholder="Recently blocked public IP"
              disabled={busy}
              value={ip}
              onChange={(e) => {
                setIP(e.target.value.trim());
                confirm("");
                message("");
              }}
            />
            <button disabled={busy || !ip} onClick={() => act("preview")}>
              Preview
            </button>
          </div>
          {preview && (
            <>
              <p>{preview}</p>
              <button disabled={busy} onClick={() => act("submit")}>
                Confirm and share ban
              </button>
            </>
          )}
        </>
      )}
      {status && <p role="status">{status}</p>}
    </details>
  );
}
