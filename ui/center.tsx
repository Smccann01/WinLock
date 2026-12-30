import { useEffect, useState, useCallback, useRef } from "react";
import {
  ShieldCheck,
  Timer,
  Activity,
  ShieldAlert,
  RotateCcw,
} from "lucide-react";
import type { AdminAPI } from "./admin";
import type { View } from "./main";

type Session = {
  Mode: "arm-once" | "shadow";
  ID: string;
  Owner: string;
  Heartbeat: string;
  Deadline: string;
};
type Receipt = {
  ArmID?: string;
  Operator?: string;
  Decision?: string;
  ID: string;
  Scope: string;
  Application: string;
  Target: string;
  At: string;
  Deadline: string;
  Effect: string;
  Verified: boolean;
};
type Controller = {
  AllowOnce?: boolean;
  Arm?: {
    ID: string;
    At: string;
    Key: string;
    Owner: string;
    State: string;
    Decision: string;
  } | null;
  Schema: number;
  Captured: string;
  Policy: string;
  Sessions: Session[] | null;
  CooldownUntil: string | null;
  Uncertain: boolean;
  Paused: boolean;
  CheckRequired: boolean;
  Receipt: Receipt;
};
export type Snapshot = {
  Host: string;
  Service: string;
  Failure: string;
  Elevated: boolean;
  Controller: Controller | null;
};
function valid(v: Controller | null): v is Controller {
  if (
    !v ||
    v.Schema !== 1 ||
    !["Scalpel", "Shield", "Unconfigured", "Invalid or expired"].includes(
      v.Policy,
    ) ||
    !Number.isFinite(Date.parse(v.Captured)) ||
    typeof v.Policy !== "string" ||
    typeof v.CheckRequired !== "boolean" ||
    typeof v.Uncertain !== "boolean" ||
    typeof v.Paused !== "boolean" ||
    typeof v.Receipt?.ID !== "string" ||
    typeof v.Receipt.Verified !== "boolean" ||
    (v.CooldownUntil !== null && !Number.isFinite(Date.parse(v.CooldownUntil)))
  )
    return false;
  if (
    v.Arm != null &&
    (!v.Arm.ID ||
      !v.Arm.Owner ||
      !v.Arm.Key ||
      !Number.isFinite(Date.parse(v.Arm.At)) ||
      ![
        "Waiting",
        "Cancel requested",
        "Canceled",
        "Expired",
        "Dispatched",
        "Interrupted",
        "Completed",
      ].includes(v.Arm.State))
  )
    return false;
  if (
    v.Receipt.ID &&
    (typeof v.Receipt.Target !== "string" ||
      typeof v.Receipt.Scope !== "string" ||
      typeof v.Receipt.Effect !== "string" ||
      !Number.isFinite(Date.parse(v.Receipt.Deadline)) ||
      (!v.CheckRequired && !v.Receipt.Verified))
  )
    return false;
  return (
    v.Sessions === null ||
    (Array.isArray(v.Sessions) &&
      v.Sessions.every(
        (s) =>
          s &&
          ["arm-once", "shadow"].includes(s.Mode) &&
          typeof s.ID === "string" &&
          typeof s.Owner === "string" &&
          Number.isFinite(Date.parse(s.Heartbeat)) &&
          Number.isFinite(Date.parse(s.Deadline)),
      ))
  );
}
export function useDefense(api?: AdminAPI) {
  const [snapshot, save] = useState<Snapshot>(),
    [now, tick] = useState(Date.now),
    [failed, fail] = useState(false);
  const reading = useRef(false),
    queued = useRef(false),
    epoch = useRef(0);
  const refresh = useCallback(async () => {
    if (!api?.DefenseStatus) return;
    if (reading.current) {
      queued.current = true;
      return;
    }
    reading.current = true;
    try {
      do {
        queued.current = false;
        const id = epoch.current;
        try {
          const next = await api.DefenseStatus();
          if (id !== epoch.current || queued.current) continue;
          if (
            typeof next.Host !== "string" ||
            typeof next.Service !== "string" ||
            typeof next.Elevated !== "boolean" ||
            (next.Elevated && !valid(next.Controller))
          )
            throw Error();
          save(next);
          tick(Date.now());
          fail(false);
        } catch {
          if (id === epoch.current) fail(true);
        }
      } while (queued.current);
    } finally {
      reading.current = false;
    }
  }, [api]);
  const data = snapshot?.Elevated ? snapshot.Controller : undefined;
  const urgent =
    !!data &&
    (data.CheckRequired ||
      !!data.Sessions?.length ||
      data.Arm?.State === "Dispatched");
  useEffect(() => {
    if (!api?.DefenseStatus) return;
    void refresh();
    const timer = setInterval(
      () => {
        if (!reading.current) void refresh();
      },
      urgent ? 3000 : 12000,
    );
    window.addEventListener("focus", refresh);
    return () => {
      clearInterval(timer);
      window.removeEventListener("focus", refresh);
    };
  }, [refresh, urgent, api]);
  useEffect(() => {
    if (!api) return;
    const t = setInterval(() => tick(Date.now()), 1000);
    return () => clearInterval(t);
  }, [api]);
  const age = data ? now - Date.parse(data.Captured) : Infinity;
  const current = !failed && age >= -5000 && age < 20000 ? data : undefined;
  const uncertain =
    !current ||
    current.Uncertain ||
    !!current.Sessions?.some(
      (s) =>
        now - Date.parse(s.Heartbeat) > 15000 ||
        Date.parse(s.Heartbeat) > Date.parse(current.Captured) ||
        now >= Date.parse(s.Deadline),
    );
  const invalidate = () => {
    epoch.current++;
    fail(true);
    void refresh();
  };
  return { snapshot, now, current, uncertain, refresh, invalidate, failed };
}
export type Defense = ReturnType<typeof useDefense>;
function left(date: string, now: number) {
  const sec = Math.max(0, Math.ceil((Date.parse(date) - now) / 1000));
  return Math.floor(sec / 60) + ":" + String(sec % 60).padStart(2, "0");
}
export function RecoveryBar({
  model,
  api,
  open,
}: {
  model: Defense;
  api: AdminAPI;
  open?: () => void;
}) {
  const { snapshot, current: c, now, uncertain } = model;
  const [message, set] = useState("");
  const answered = useRef("");
  useEffect(() => {
    if (c && answered.current && answered.current !== c.Receipt.ID) set("");
  }, [c]);
  const r = snapshot?.Controller?.Receipt;
  const pending = snapshot?.Controller?.CheckRequired;
  const live = r?.Scope === "Shield" || r?.Scope === "Scalpel";
  const waiting = c?.Sessions?.some((x) => x.Mode === "arm-once");
  const dispatched = c?.Arm?.State === "Dispatched";
  const release = async (action: string) => {
    if (!api.Live) return;
    answered.current = r?.ID || "";
    try {
      await api.Live(action, "");
      set("Request sent. Check recovery before continuing.");
    } catch {
      set("Request failed. Check the controller from an independent console.");
    } finally {
      model.invalidate();
    }
  };
  if (!api.DefenseStatus) return null;
  const title =
    snapshot?.Elevated === false
      ? "Standard access · controller status unavailable"
      : !c
        ? "Controller status unknown"
        : pending
          ? "Recovery check required"
          : c.Paused
            ? "Live defense paused"
            : uncertain
              ? "Controller session uncertain"
              : dispatched
                ? "One-shot dispatched · verify recovery"
                : waiting
                  ? "One-shot controller observed"
                  : c.Policy === "Unconfigured"
                    ? "No live policy"
                    : c.Policy === "Invalid or expired"
                      ? "Check live policy"
                      : c.Policy + " policy configured";
  return (
    <div
      className={
        "recoveryBar" +
        (pending || uncertain || waiting || dispatched ? " attention" : "")
      }
    >
      {pending || uncertain ? <ShieldAlert /> : <ShieldCheck />}
      <div>
        <strong>{title}</strong>
        {snapshot?.Elevated && (
          <span className="roleLabel"> · Administrator</span>
        )}
        {pending && !c && <span> · Last recovery unresolved</span>}
        {pending && r?.ID && (
          <span>
            {" "}
            · {c ? "" : "Last known · "}
            {r.Scope || "Manual"} · {r.Target}
            {c && Date.parse(r.Deadline) > now
              ? " · " + left(r.Deadline, now) + " to planned release"
              : " · Verify removal"}
          </span>
        )}
        {c?.Paused && pending && <span> · Paused</span>}
        {message && <small role="status">{message}</small>}
      </div>
      {snapshot?.Elevated &&
        api.Live &&
        (pending || waiting || uncertain || dispatched) && (
          <>
            {pending && live && (
              <button onClick={() => release("release")}>Release live</button>
            )}
            <button onClick={() => release("pause")}>Pause live</button>
          </>
        )}
      {open && (
        <button onClick={open}>
          <RotateCcw />
          Recovery
        </button>
      )}
    </div>
  );
}
export function DefenseOverview({
  model,
  sample,
  open,
}: {
  model: Defense;
  sample?: View["Latest"];
  open: (name: string) => void;
}) {
  const { current: c, now, snapshot: v, uncertain } = model;
  const r = c?.Receipt;
  const gaps = sample?.Activity?.Gaps,
    drops = sample?.Activity?.Dropped;
  return (
    <section className="defenseOverview" aria-label="Protection overview">
      <div className="healthGrid">
        <div>
          <h3>
            <Activity />
            Collection
          </h3>
          <b>{v?.Elevated && c ? v.Service : "Service unknown"}</b>
          <p>
            {sample
              ? "Audit access · " +
                (sample.SecurityRead || "Unknown") +
                " · " +
                Math.max(0, Math.floor((now - Date.parse(sample.At)) / 1000)) +
                "s ago"
              : "No fresh observation"}
          </p>
          <p>
            {gaps ?? "—"} gaps · {drops ?? "—"} dropped
          </p>
        </div>
        <div>
          <h3>
            <Timer />
            Authorization
          </h3>
          <b>
            {uncertain
              ? "Unknown"
              : c?.Sessions?.length
                ? "Recent controller activity"
                : "No session reported"}
          </b>
          {!uncertain &&
            c?.Sessions?.map((s) => (
              <details key={s.ID}>
                <summary>
                  {s.Mode === "arm-once" ? "One-shot" : "Shadow"} ·{" "}
                  {left(s.Deadline, now)} left
                </summary>
                {s.Owner} · {s.ID}
                <p>Heartbeat · {s.Heartbeat}</p>
              </details>
            ))}
          {c?.CooldownUntil && Date.parse(c.CooldownUntil) > now && (
            <p>Rearm cooldown · {left(c.CooldownUntil, now)}</p>
          )}
          <p>Live policy · {c?.Policy ?? "Unknown"}</p>
        </div>
        <div>
          <h3>
            <RotateCcw />
            Last response
          </h3>
          <b>
            {!c
              ? "Unknown"
              : c.CheckRequired
                ? "Verify rollback"
                : r?.ID
                  ? "Cleanup verified"
                  : "No receipt"}
          </b>
          {r?.ID && (
            <details>
              <summary>
                {r.Scope || "Manual"} · {r.Target}
              </summary>
              {r.At}
              <p>{r.Application}</p>
              <p>{r.Effect || "Traffic effect unknown"}</p>
              {r.ID}
            </details>
          )}
          <button onClick={() => open("WinLock")}>Review recovery</button>
        </div>
      </div>
      {v?.Failure && <p>Last recorded failure · {v.Failure}</p>}
    </section>
  );
}
