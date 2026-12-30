import { controller, storeEdition } from "./edition";
import { Guide } from "./help";
import { ArmOnce, type ArmAPI } from "./arm";
import { Shadow, type ShadowAPI } from "./shadow";
import { type ResponseAPI } from "./response";
import { PolicyEditor, type EditorAPI } from "./policy";
import { RecoveryBar, type Snapshot, type Defense } from "./center";
import { LiveDefense, type LiveCall } from "./live";
import { Protect, type ProtectAPI } from "./protect";
import { Decisions, type DecisionAPI } from "./decisions";
import { Inbox, type InboxAPI } from "./inbox";
import { ManagementView, groups, type Management } from "./manage";
import { useEffect, useRef, useState } from "react";
import {
  SlidersHorizontal,
  X,
  RefreshCw,
  ShieldCheck,
  Inbox as InboxIcon,
  Shield,
  Radio,
  ListChecks,
  Server,
  Layers,
  Network,
  Power,
  CalendarClock,
  Users,
  Monitor,
  KeyRound,
  Files,
  Bell,
  Wrench,
  History,
  type LucideIcon,
} from "lucide-react";
import type { View } from "./main";

const icons: Record<string, LucideIcon> = {
  WinLock: ShieldCheck,
  Incidents: InboxIcon,
  Protect: Shield,
  "Live Defense": Radio,
  "Shadow Defense": Radio,
  "Arm once": ShieldCheck,
  "Policy editor": SlidersHorizontal,
  Decisions: ListChecks,
  Services: Server,
  Processes: Layers,
  Listeners: Network,
  Startup: Power,
  Tasks: CalendarClock,
  Accounts: Users,
  Sessions: Monitor,
  "Sign-ins": KeyRound,
  Files,
  Alerts: Bell,
  Tools: Wrench,
  History,
};
type Status = {
  Version: string;
  IntegrityError: string;
  Service: string;
  LastFailure?: string;
  Policy: string;
  Recovery: string;
  History: string;
  Configured: boolean;
  Releasable: boolean;
};
export type AdminAPI = Partial<
  Management &
    InboxAPI &
    DecisionAPI &
    ProtectAPI &
    EditorAPI &
    ResponseAPI &
    ShadowAPI &
    ArmAPI
> & {
  Live?: LiveCall;
  DefenseStatus?(): Promise<Snapshot>;
  Status(): Promise<Status>;
  Execute(action: string, target: string, note: string): Promise<string>;
  Release(): Promise<void>;
  CanRelease(): Promise<boolean>;
};

function history(raw: string) {
  return (
    raw
      .split("\n")
      .reverse()
      .map((line) => {
        try {
          const r = JSON.parse(line);
          return [
            r.at,
            r.action,
            r.target,
            r.state,
            r.note,
            r.operator,
            r.incident && "incident " + r.incident,
            r.decision && "decision " + r.decision,
            r.session && "session " + r.session,
            r.fingerprint,
          ]
            .filter(Boolean)
            .join(" · ");
        } catch {
          return "";
        }
      })
      .filter(Boolean)
      .slice(0, 24)
      .join("\n") || "No actions recorded."
  );
}
export function AdminPanel({
  model,
  route,
  api,
  sample,
  refresh,
}: {
  api: AdminAPI;
  model: Defense;
  route?: { name: string };
  sample?: View["Latest"];
  refresh: () => void;
}) {
  useEffect(() => {
    if (!route || busy) return;
    switchGroup(route.name);
    setError("");
    modal.current?.showModal();
    void check();
    void model.refresh();
  }, [route]);
  const [group, switchGroup] = useState("WinLock");
  const modal = useRef<HTMLDialogElement>(null);
  const [busy, setBusy] = useState("");
  const guide = useRef<HTMLDialogElement>(null);
  const [help, openHelp] = useState(false);
  const showHelp = () => openHelp(true);
  useEffect(() => {
    if (help) guide.current?.showModal();
  }, [help]);
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if (e.key === "F1" && !busy && !e.ctrlKey && !e.metaKey && !e.altKey) {
        e.preventDefault();
        showHelp();
      }
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [busy]);
  const [status, setStatus] = useState<Status>();
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [reason, setReason] = useState("");
  const [peer, setPeer] = useState("");
  const [typed, setTyped] = useState("");
  const [review, setReview] = useState("");
  const [released, setReleased] = useState(false);
  const peers = new Set(
    (sample?.Network ?? [])
      .filter((p) => p.State === "ESTABLISHED")
      .map((p) =>
        p.Remote.slice(0, p.Remote.lastIndexOf(":")).replace(/[\[\]]/g, ""),
      ),
  );
  const selected = peers.has(peer) ? peer : "";
  const recoveryNeeded =
    model.current?.CheckRequired ?? status?.Recovery === "Check required";
  const manualBlocked =
    !!api.DefenseStatus &&
    (model.uncertain ||
      !!model.current?.CheckRequired ||
      !!model.current?.Sessions?.some((s) => s.Mode === "arm-once"));
  const running = status?.Service === "Running";
  const ready =
    !!status && !busy && !recoveryNeeded && reason.trim().length >= 5;
  const checkVersion = useRef(0);
  async function check() {
    const id = ++checkVersion.current;
    try {
      const next = await api.Status();
      if (id === checkVersion.current) setStatus(next);
    } catch (e) {
      if (id !== checkVersion.current) return;
      setStatus(undefined);
      setError(String(e));
    }
  }
  useEffect(() => {
    if (busy !== "restrict") return;
    let active = true;
    const timer = setInterval(async () => {
      try {
        const available = await api.CanRelease();
        if (active) setStatus((s) => s && { ...s, Releasable: available });
      } catch (e) {
        if (active) setError(String(e));
      }
    }, 500);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [busy]);
  async function run(action: string) {
    const target =
      action === "preview" || action === "restrict" ? selected : "";
    const changes = ["start", "stop", "restart", "repair", "restrict"].includes(
      action,
    );
    setBusy(action);
    setMessage("Waiting for " + action + "…");
    setError("");
    setReview("");
    setTyped("");
    setReleased(false);
    try {
      const result = await api.Execute(
        action,
        target,
        changes ? reason.trim() : "",
      );
      setMessage(result || "Completed · " + action);
      if (action === "preview") setReview(target);
      if (changes) setReason("");
    } catch (e) {
      setMessage("");
      setError(String(e));
    } finally {
      setBusy("");
      void check();
      model.invalidate();
      refresh();
    }
  }
  return (
    <>
      <button
        className="primary"
        onClick={() => {
          modal.current?.showModal();
          setError("");
          void check();
          void model.refresh();
        }}
      >
        <SlidersHorizontal />
        Admin
      </button>
      <button onClick={showHelp} aria-keyshortcuts="F1">
        Help
      </button>
      <dialog
        className="winGuide"
        ref={guide}
        aria-label="WinLock help"
        onClose={() => openHelp(false)}
      >
        {help && <Guide sample={sample} close={() => guide.current?.close()} />}
      </dialog>
      <dialog
        onKeyDown={(e) => {
          if (e.key !== "F6" || busy) return;
          e.preventDefault();
          const target = e.currentTarget.querySelector<HTMLElement>(
            e.currentTarget
              .querySelector(".controlTabs")
              ?.contains(e.target as Node)
              ? ".centerContent"
              : '.controlTabs [aria-pressed="true"]',
          );
          target?.focus();
        }}
        ref={modal}
        className="adminPanel fullCenter"
        aria-label="Control center"
        onCancel={(e) => {
          if (busy) e.preventDefault();
        }}
        onClose={() => {
          checkVersion.current++;
          setStatus(undefined);
          switchGroup("WinLock");
          setReview("");
          setTyped("");
          setReason("");
          setPeer("");
          setMessage("");
        }}
      >
        <div className="centerHead">
          <div className="adminLine">
            <h2>
              Control center ·{" "}
              {sample?.Host || model.snapshot?.Host || "Local PC"}
            </h2>
            <button
              disabled={!!busy}
              onClick={() => {
                setError("");
                void check();
                void model.refresh();
                refresh();
              }}
            >
              <RefreshCw />
              Refresh status
            </button>
            <button disabled={!!busy} onClick={showHelp} aria-keyshortcuts="F1">
              Help
            </button>
            <button
              disabled={!!busy}
              aria-label="Close control center"
              onClick={() => modal.current?.close()}
            >
              <X />
            </button>
          </div>
          <RecoveryBar api={api} model={model} />
          {busy === "restrict" && status?.Releasable && (
            <button
              className="primary"
              disabled={released}
              onClick={async () => {
                try {
                  await api.Release();
                  setReleased(true);
                } catch (e) {
                  setError(String(e));
                }
              }}
            >
              {released ? "Checking rollback…" : "Release early"}
            </button>
          )}
        </div>
        <div className="centerGrid">
          {api.Inventory && (
            <div
              className="controlTabs"
              role="navigation"
              aria-label="Admin sections"
              onKeyDown={(e) => {
                const items = Array.from(
                  e.currentTarget.querySelectorAll<HTMLButtonElement>(
                    "button:enabled",
                  ),
                );
                const i = items.indexOf(e.target as HTMLButtonElement);
                if (i < 0 || e.altKey || e.ctrlKey || e.metaKey) return;
                const positions: Record<string, number> = {
                  ArrowUp: i - 1,
                  ArrowLeft: i - 1,
                  ArrowDown: i + 1,
                  ArrowRight: i + 1,
                  Home: 0,
                  End: items.length - 1,
                };
                if (!Object.prototype.hasOwnProperty.call(positions, e.key))
                  return;
                e.preventDefault();
                items[(positions[e.key] + items.length) % items.length].focus();
              }}
            >
              {(api.Incidents
                ? [
                    groups[0],
                    "Incidents",
                    ...(api.Proposals ? ["Protect"] : []),
                    ...(api.Live ? ["Live Defense"] : []),
                    ...(api.ShadowReport ? ["Shadow Defense"] : []),
                    ...(api.PreviewArm ? ["Arm once"] : []),
                    ...(api.PolicySettings ? ["Policy editor"] : []),
                    ...(api.DecisionSettings ? ["Decisions"] : []),
                    ...groups.slice(1),
                  ]
                : groups
              ).map((name) => {
                const Icon = icons[name];
                return (
                  <button
                    key={name}
                    aria-pressed={group === name}
                    disabled={!!busy}
                    onClick={() => {
                      setError("");
                      setMessage("");
                      switchGroup(name);
                    }}
                  >
                    {Icon && <Icon aria-hidden="true" />}
                    {name}
                  </button>
                );
              })}
            </div>
          )}
          <div
            className="centerContent"
            key={group}
            role="region"
            aria-label={group + " controls"}
            tabIndex={-1}
          >
            <p>
              {model.snapshot?.Elevated === false
                ? "Standard access"
                : status
                  ? "Local administrator"
                  : "Access unverified"}{" "}
              · Host changes require Windows confirmation.
            </p>
            {error && <div role="alert">{error}</div>}
            {group !== "WinLock" && api.Inventory && (
              <>
                {status?.IntegrityError && (
                  <div role="alert">{status.IntegrityError}</div>
                )}
                {recoveryNeeded && (
                  <div role="alert">
                    Verify rollback before changing settings.
                  </div>
                )}
                <fieldset disabled={!!busy}>
                  {group === "Policy editor" && api.PolicySettings ? (
                    <PolicyEditor
                      api={api as EditorAPI}
                      setBusy={setBusy}
                      sample={sample}
                      blocked={
                        !status ||
                        !!status.IntegrityError ||
                        !!recoveryNeeded ||
                        model.uncertain ||
                        !!model.current?.Sessions?.length
                      }
                      refresh={() => {
                        void check();
                        model.invalidate();
                      }}
                    />
                  ) : group === "Arm once" && api.PreviewArm ? (
                    <ArmOnce
                      api={api as ArmAPI}
                      model={model}
                      setBusy={setBusy}
                      blocked={
                        !status || !!status.IntegrityError || !!recoveryNeeded
                      }
                    />
                  ) : group === "Shadow Defense" && api.ShadowReport ? (
                    <Shadow
                      api={api as ShadowAPI}
                      model={model}
                      setBusy={setBusy}
                      blocked={
                        !status || !!status.IntegrityError || !!recoveryNeeded
                      }
                    />
                  ) : group === "Live Defense" && api.Live ? (
                    <LiveDefense
                      call={api.Live}
                      model={model}
                      api={api}
                      setBusy={setBusy}
                      blocked={
                        !status || !!status.IntegrityError || !!recoveryNeeded
                      }
                    />
                  ) : group === "Protect" ? (
                    <Protect
                      api={api as ProtectAPI & Management}
                      blocked={
                        !status || !!status.IntegrityError || recoveryNeeded
                      }
                      setBusy={setBusy}
                    />
                  ) : group === "Decisions" ? (
                    <Decisions
                      api={api as DecisionAPI & Management}
                      sample={sample}
                      blocked={
                        !status || !!status.IntegrityError || recoveryNeeded
                      }
                      setBusy={setBusy}
                    />
                  ) : group === "Incidents" ? (
                    <Inbox
                      api={api as InboxAPI}
                      model={model}
                      sample={sample}
                      setBusy={setBusy}
                      blocked={!status || !!status.IntegrityError}
                    />
                  ) : (
                    <ManagementView
                      key={group}
                      api={api as Management}
                      group={group}
                      sample={sample}
                      history={status?.History || ""}
                      blocked={
                        !status || !!status.IntegrityError || recoveryNeeded
                      }
                      setBusy={setBusy}
                      refresh={() => {
                        void check();
                        refresh();
                      }}
                    />
                  )}
                </fieldset>
                {busy && (
                  <p role="status">
                    Waiting for local approval or verification…
                  </p>
                )}
              </>
            )}
            {group === "WinLock" && status && (
              <>
                <div className="adminStats">
                  {[
                    ["Service", status.Service],
                    ["Policy", status.Policy],
                    [
                      "Last rollback",
                      recoveryNeeded
                        ? "Check required"
                        : model.current?.Receipt.ID
                          ? "Verified"
                          : api.DefenseStatus && !model.current
                            ? "Unknown"
                            : status.Recovery,
                    ],
                  ].map(([label, value]) => (
                    <div key={label}>
                      {label}
                      <strong>{value}</strong>
                    </div>
                  ))}
                </div>
                <p>
                  Latest observation ·{" "}
                  {sample?.At
                    ? new Date(sample.At).toUTCString()
                    : "Unavailable"}
                  {sample &&
                    " · Security log " + (sample.SecurityRead || "unknown")}
                </p>
                <details className="recoveryGuide">
                  <summary>Recovery checklist</summary>
                  <p>
                    Use Release early for a manual block in this window. Use
                    Live Defense for a live policy. Pause requests release and
                    prevents new live actions. A closed dashboard may leave
                    another controller running.
                  </p>
                  <p>
                    Keep an independent console available. Check target and
                    recovery connectivity, then select Verify rollback. If
                    verification fails, preserve the receipt and original
                    recovery configuration. Do not start another response.
                  </p>
                  <p>
                    {storeEdition ? "From an elevated terminal with the Store alias enabled," : "From an elevated console in the installed WinLock folder,"}
                    run <code>{controller} live status</code> and{" "}
                    <code>{controller} verify-rollback</code>.
                  </p>
                </details>
                {status.LastFailure && (
                  <p role="status">
                    Last recorded failure · {status.LastFailure}. This record
                    can predate the current service session.
                  </p>
                )}
                {status.IntegrityError ? (
                  <div role="alert">
                    Integrity check failed · {status.IntegrityError}. Verify the
                    installation using trusted setup media.
                  </div>
                ) : (
                  <p>
                    Release {status.Version} · All three executables match the
                    installed manifest.
                  </p>
                )}
                <fieldset disabled={!!status.IntegrityError}>
                  <label>
                    Reason for change
                    <input
                      value={reason}
                      disabled={!!busy}
                      onChange={(e) => setReason(e.target.value)}
                      maxLength={256}
                      placeholder="At least 5 characters · recorded locally, omit secrets"
                    />
                  </label>
                  <div className="adminLine">
                    <button
                      disabled={!ready || status.Service !== "Stopped"}
                      onClick={() => run("start")}
                    >
                      Start
                    </button>
                    <button
                      disabled={!ready || !running}
                      onClick={() => run("restart")}
                    >
                      Restart
                    </button>
                    <button
                      disabled={!ready || !running}
                      onClick={() => run("stop")}
                    >
                      Stop
                    </button>
                    <button
                      disabled={!ready || status.Policy === "OBSERVE"}
                      onClick={() => run("repair")}
                    >
                      Repair policy
                    </button>
                    <button disabled={!!busy} onClick={() => run("audit")}>
                      Audit history
                    </button>
                    <button
                      disabled={
                        !!busy ||
                        (status.Recovery === "No receipt" &&
                          !model.current?.Receipt.ID)
                      }
                      onClick={() => run("verify")}
                    >
                      Verify rollback
                    </button>
                  </div>
                  <h3>Temporary outbound block</h3>
                  {status.Configured ? (
                    <>
                      <p>
                        New connections to one peer across all apps · 60
                        seconds. Use only with independent console access.
                        Record your access path in the reason.
                      </p>
                      <div className="adminLine">
                        <select
                          aria-label="Connected peer"
                          disabled={!!busy}
                          value={selected}
                          onChange={(e) => {
                            setPeer(e.target.value);
                            setReview("");
                            setTyped("");
                            setMessage("");
                          }}
                        >
                          <option value="">Select connected IP</option>
                          {[...peers].map((ip) => (
                            <option key={ip}>{ip}</option>
                          ))}
                        </select>
                        <button
                          disabled={
                            !selected ||
                            manualBlocked ||
                            !!busy ||
                            !running ||
                            recoveryNeeded
                          }
                          onClick={() => run("preview")}
                        >
                          Review peer
                        </button>
                        {review && review === selected && (
                          <>
                            <input
                              aria-label="Confirm peer"
                              placeholder="Retype IP to confirm"
                              value={typed}
                              onChange={(e) => setTyped(e.target.value)}
                            />
                            <button
                              disabled={
                                !ready ||
                                manualBlocked ||
                                !running ||
                                typed !== selected
                              }
                              onClick={() => run("restrict")}
                            >
                              Block for 60s
                            </button>
                          </>
                        )}
                      </div>
                    </>
                  ) : (
                    <p>
                      Disabled. Configure protected networks and a recovery
                      endpoint under Policy editor using the Response guide in
                      the ZIP.
                    </p>
                  )}
                </fieldset>
                {message && <pre role="status">{message}</pre>}
                <details>
                  <summary>Recent admin actions</summary>
                  <pre>{history(status.History)}</pre>
                </details>
              </>
            )}
          </div>
        </div>
      </dialog>
    </>
  );
}
