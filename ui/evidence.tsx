import { useState } from "react";
import type { View } from "./main";
export function identity(
  sample: View["Latest"] | undefined,
  c: NonNullable<View["Latest"]["Network"]>[number],
  name?: string,
) {
  if (c.State !== "ESTABLISHED") return "Outside established TCP";
  if (!sample || !c.PID || !name) return "Process unavailable";
  const start = sample.Started?.[c.PID];
  if (
    typeof start !== "string" ||
    !(Date.parse(start) > 0 && Date.parse(start) <= Date.parse(sample.At))
  )
    return "Start time unavailable";
  const image = sample.Images?.[c.PID];
  if (
    typeof image?.Path !== "string" ||
    typeof image.Digest !== "string" ||
    !/^[a-f0-9]{64}$/i.test(image.Digest)
  )
    return "No disk hash recorded";
  if (image.Path.split(/[\\/]/).pop()?.toLowerCase() !== name.toLowerCase())
    return "Image name mismatch";
  const peer = c.Remote.slice(0, c.Remote.lastIndexOf(":")).replace(
    /^\[|\]$/g,
    "",
  );
  const link =
    Array.isArray(sample.MatchedOwners) &&
    sample.MatchedOwners.find(
      (m) =>
        m?.PID === c.PID &&
        m.Peer === peer &&
        m.Started === start &&
        m.Image?.Path === image.Path &&
        m.Image.Digest === image.Digest &&
        typeof m.Until === "string" &&
        Date.parse(m.Until) > Date.parse(sample.At),
    );
  if (!link) return "No matching peer record";
  return link.Shared ? "Shared peer at capture" : "Owner linked at capture";
}

export function ProcessEvidence({
  sample,
  pid,
}: {
  sample: View["Latest"];
  pid: number;
}) {
  const names = sample.Processes?.filter((x) => x.PID === pid) ?? [];
  const name = names.length === 1 ? names[0].Name : undefined;
  const image = sample.Images?.[pid],
    start = sample.Started?.[pid];
  const endpoints =
    sample.Network?.filter((x) => x.PID === pid && pid > 0) ?? [];
  const decisions =
    sample.Decisions?.Recent?.filter((d) =>
      endpoints.some(
        (c) =>
          c.Remote === d.Target ||
          c.Remote.slice(0, c.Remote.lastIndexOf(":")).replace(
            /^\[|\]$/g,
            "",
          ) === d.Target,
      ),
    ) ?? [];
  return (
    <div className="processEvidence">
      <strong>
        {name || "Unknown or ambiguous owner"} · PID {pid}
      </strong>
      <p>Captured · {sample.At}</p>
      <p>Started · {start || "Unavailable"}</p>
      <p>{image?.Path || "No executable path recorded"}</p>
      <p>On-disk SHA-256 · {image?.Digest || "Unavailable"}</p>
      {endpoints.length ? (
        endpoints.map((c, i) => (
          <p key={i}>
            {c.Remote} · {identity(sample, c, name)}
          </p>
        ))
      ) : (
        <p>No recorded TCP endpoint.</p>
      )}
      {decisions.map((d, i) => (
        <p key={i}>
          Destination decision · {d.At} · {d.Target} · {d.Outcome} · {d.Reason}
        </p>
      ))}
      <p>
        A missing hash can reflect an unmatched feed, access limits or the
        eight-image inspection cap. A shared peer can affect multiple programs.
        Recheck identity before any action.
      </p>
    </div>
  );
}

export function IdentityDetails({
  sample,
  pid,
  label,
}: {
  sample: View["Latest"];
  pid: number;
  label: string | number;
}) {
  const [expanded, toggle] = useState(false);
  return (
    <details
      className="identityDetails"
      onToggle={(e) => toggle(e.currentTarget.open)}
    >
      <summary>{label}</summary>
      {expanded && <ProcessEvidence sample={sample} pid={pid} />}
    </details>
  );
}
