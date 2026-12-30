import { useState, useEffect, useRef } from "react";
import { FolderOpen, Shield, RefreshCw, ArrowRight } from "lucide-react";
import type { View } from "./main";
type Draft = {
  Revision: string;
  Scope: string;
  Destination: string;
  Recovery: string;
  Reason: string;
  Protected: string[];
  Minutes: number;
  MaxSeconds: number;
};
type Pin = { Path: string; Digest: string };
type Policy = {
  Application: string;
  SHA256: string;
  Destination: string;
  Scope: string;
  Expires: string;
  AllowOnce: boolean;
  Machine: string;
};
type Safety = {
  protected: string[] | null;
  recovery: string;
  manualPolicy?: Policy;
  maxSeconds?: number;
};
type Settings = { Revision: string; Safety: Safety; Policy: Policy | null };
type Preview = { Token: string; Proposed: Safety };
export type EditorAPI = {
  PolicySettings(): Promise<string>;
  PickApplication(): Promise<Pin>;
  PreviewPolicy(input: Draft): Promise<string>;
  FinishPolicy(token: string): Promise<string>;
};
function describe(s: Safety, p?: Policy | null) {
  return [
    ["Host", p?.Machine],
    ["Scope", p?.Scope],
    ["Application", p?.Application],
    ["SHA-256", p?.SHA256],
    ["Observed IP and port", p?.Destination],
    ["Protected networks", s.protected?.join(", ")],
    ["Recovery listener", s.recovery],
    ["Live limit", p ? (s.maxSeconds || 48) + " seconds" : ""],
    ["Policy expires", p ? new Date(p.Expires).toUTCString() : ""],
    ["One-shot permission", p ? (p.AllowOnce ? "Enabled" : "Disabled") : ""],
  ];
}
export function PolicyEditor({
  api,
  blocked,
  refresh,
  sample,
  setBusy,
}: {
  api: EditorAPI;
  blocked: boolean;
  refresh: () => void;
  sample?: View["Latest"];
  setBusy: (s: string) => void;
}) {
  const panel = useRef<HTMLElement>(null);
  const [settings, show] = useState<Settings>(),
    [pin, select] = useState<Pin>(),
    [preview, review] = useState<Preview>();
  const [scope, choose] = useState("Scalpel"),
    [dest, target] = useState(""),
    [recovery, protect] = useState(""),
    [cidrs, networks] = useState(""),
    [reason, explain] = useState("");
  const [mins, expiry] = useState(60),
    [limit, seconds] = useState(48),
    [error, fail] = useState(""),
    [notice, say] = useState("");
  const peers = [
    ...new Set(
      (sample?.Network ?? [])
        .filter((c) => c.State === "ESTABLISHED")
        .map((c) => c.Remote),
    ),
  ];
  async function load() {
    show(undefined);
    review(undefined);
    select(undefined);
    explain("");
    fail("");
    try {
      const v: Settings = JSON.parse(await api.PolicySettings());
      show(v);
      choose(v.Policy?.Scope || "Scalpel");
      target(v.Policy?.Destination || "");
      protect(v.Safety.recovery || "");
      networks((v.Safety.protected || []).join("\n"));
      seconds(v.Safety.maxSeconds ?? 48);
      expiry(60);
    } catch (e) {
      fail(String(e));
    }
  }
  useEffect(() => {
    void load();
  }, []);
  useEffect(() => {
    if (error || notice || preview)
      panel.current?.closest(".centerContent")?.scrollTo(0, 0);
  }, [error, notice, preview]);
  async function act(name: string) {
    setBusy(name);
    fail("");
    say("");
    try {
      if (name === "reload") {
        await load();
        refresh();
      }
      if (name === "choose") {
        select(undefined);
        select(await api.PickApplication());
      }
      if (name === "preview" && settings) {
        const v: Preview = JSON.parse(
          await api.PreviewPolicy({
            Scope: scope,
            Destination: dest.trim(),
            Protected: cidrs.split(/[\s,]+/).filter(Boolean),
            Recovery: recovery.trim(),
            Revision: settings.Revision,
            Reason: reason.trim(),
            Minutes: mins,
            MaxSeconds: limit,
          }),
        );
        if (!v.Proposed.manualPolicy || !v.Token)
          throw Error("Incomplete preview");
        review(v);
      }
      if (name === "discard") {
        review(undefined);
        await api.FinishPolicy("");
      }
      if (name === "save" && preview) {
        review(undefined);
        const result = JSON.parse(await api.FinishPolicy(preview.Token));
        say(result);
        await load();
        refresh();
      }
    } catch (e) {
      fail(String(e));
    } finally {
      setBusy("");
    }
  }
  const old = settings ? describe(settings.Safety, settings.Policy) : [];
  return (
    <section ref={panel} className="policyEditor">
      <div className="adminLine">
        <h2>
          <Shield /> Defense policy
        </h2>
        <button onClick={() => act("reload")}>
          <RefreshCw />
          Reload settings
        </button>
      </div>
      <p>
        Manual approval only · Saving never installs a filter or arms a
        controller.
      </p>
      {blocked && (
        <div role="alert">
          Editing unavailable. Check administrator access, installation
          integrity, controller sessions and recovery status.
        </div>
      )}
      {notice && (
        <div className="savedPolicy" role="status">
          {notice}
        </div>
      )}
      {error && <div role="alert">{error}</div>}
      {settings &&
        (preview ? (
          <div className="policyReview">
            <h3>Review changes</h3>
            <p>
              {preview.Proposed.manualPolicy?.Scope === "Shield"
                ? "All applications"
                : "All instances at the selected executable path"}{" "}
              · New outbound TCP to this IP on <strong>all ports</strong>.
              Existing connections may continue.
            </p>
            <table>
              <thead>
                <tr>
                  <th>Setting</th>
                  <th>Current</th>
                  <th>Proposed</th>
                </tr>
              </thead>
              <tbody>
                {describe(preview.Proposed, preview.Proposed.manualPolicy).map(
                  ([label, value], i) => (
                    <tr key={label}>
                      <th>{label}</th>
                      <td>{old[i][1] || "—"}</td>
                      <td className={value !== old[i][1] ? "changed" : ""}>
                        {value || "—"}
                      </td>
                    </tr>
                  ),
                )}
              </tbody>
            </table>
            <p>Reason · {reason}</p>
            <p>
              Confirm within two minutes. Windows will ask permission to test
              the recovery listener and replace the policy. This supersedes any
              separate live policy and removes one-shot permission. If the
              recovery address changes, previous receipts cannot be rechecked
              with the new address.
            </p>
            <div className="adminLine">
              <button onClick={() => act("discard")}>Discard preview</button>
              <button
                disabled={blocked}
                className="primary"
                onClick={() => act("save")}
              >
                Confirm save in Windows
              </button>
            </div>
          </div>
        ) : (
          <>
            <details>
              <summary>
                Current settings · {settings.Policy?.Scope || "No live policy"}
              </summary>
              {old.map(([label, value]) => (
                <p key={label}>
                  {label} · {value || "—"}
                </p>
              ))}
            </details>
            <fieldset disabled={blocked} className="policyForm">
              <article>
                <h3>1 · Application and destination</h3>
                <div className="adminLine">
                  {["Scalpel", "Shield"].map((mode) => (
                    <button
                      key={mode}
                      aria-pressed={mode === scope}
                      onClick={() => choose(mode)}
                    >
                      {mode}
                    </button>
                  ))}
                </div>
                <p>
                  {scope === "Scalpel"
                    ? "Affects all instances at one executable path."
                    : "Affects ALL applications. Shared destinations are refused."}{" "}
                  New outbound TCP on all ports.
                </p>
                <button onClick={() => act("choose")}>
                  <FolderOpen />
                  Choose executable
                </button>
                {pin ? (
                  <p>
                    {pin.Path}
                    <br />
                    SHA-256 · {pin.Digest}
                  </p>
                ) : (
                  <p>
                    Select a local .exe up to 8 MiB. Both scopes require a fresh
                    pin.
                  </p>
                )}
                <label>
                  Destination IP and port
                  <input
                    list="policyPeers"
                    placeholder="203.0.113.42:9443"
                    value={dest}
                    onChange={(e) => target(e.target.value)}
                  />
                </label>
                <datalist id="policyPeers">
                  {peers.map((x) => (
                    <option key={x} value={x} />
                  ))}
                </datalist>
                <p>
                  The observed port is an eligibility check. Two matching
                  observations are required before enforcement.
                </p>
              </article>
              <article>
                <h3>2 · Exclusions and recovery</h3>
                <label>
                  Protected networks
                  <textarea
                    placeholder={"10.0.0.0/8\n192.168.0.0/16"}
                    value={cidrs}
                    onChange={(e) => networks(e.target.value)}
                  />
                </label>
                <p>
                  One CIDR per line. Include management, VPN and recovery
                  networks. Use /32 or /128 for an individual host.
                </p>
                <label>
                  Recovery IP and port
                  <input
                    placeholder="10.0.0.74:9444"
                    value={recovery}
                    onChange={(e) => protect(e.target.value)}
                  />
                </label>
                <p>
                  Use a reachable TCP listener on a separate protected host.
                  Keep independent console access. These exclusions also apply
                  to manual peer blocks.
                </p>
              </article>
              <article className="limits">
                <h3>3 · Limits and approval</h3>
                <div className="adminLine">
                  <label>
                    Valid for (minutes)
                    <input
                      type="number"
                      min={5}
                      max={1440}
                      value={mins || ""}
                      onChange={(e) => expiry(+e.target.value)}
                    />
                  </label>
                  <label>
                    Live limit (seconds)
                    <input
                      type="number"
                      min={10}
                      max={48}
                      value={limit || ""}
                      onChange={(e) => seconds(+e.target.value)}
                    />
                  </label>
                  <label>
                    Change reason
                    <input
                      maxLength={256}
                      value={reason}
                      onChange={(e) => explain(e.target.value)}
                    />
                  </label>
                </div>
                <p>
                  Valid 5–1,440 minutes from preview. Live blocks can end before
                  the 10–48 second limit. The separate manual peer block retains
                  its 60-second timer.
                </p>
                <button
                  className="primary"
                  disabled={
                    !pin ||
                    !dest.trim() ||
                    !recovery.trim() ||
                    !cidrs.trim() ||
                    reason.trim().length < 5 ||
                    !Number.isInteger(limit) ||
                    !Number.isInteger(mins) ||
                    mins < 5 ||
                    mins > 1440 ||
                    limit < 10 ||
                    limit > 48
                  }
                  onClick={() => act("preview")}
                >
                  Review policy
                  <ArrowRight />
                </button>
              </article>
            </fieldset>
          </>
        ))}
    </section>
  );
}
