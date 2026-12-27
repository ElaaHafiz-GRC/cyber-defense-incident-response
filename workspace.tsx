import { useState } from "react";
import {
  Shell,
  Props,
  Stats,
  useLab,
  Queue,
  Choose,
  Badge,
  Input,
} from "./lab";
const supplemental: [string, string, number, number][] = [
  ["Network", "Denied outbound sessions", 12, 70],
  ["Identity", "Unexpected MFA resets", 2, 80],
  ["Endpoint", "Sensor heartbeat gaps", 3, 85],
  ["Network", "DNS policy blocks", 10, 65],
  ["Identity", "Rejected elevation attempts", 4, 80],
  ["Endpoint", "Quarantined files", 2, 75],
  ["Network", "Proxy category violations", 8, 55],
  ["Identity", "Repeated token rejection", 15, 65],
  ["Endpoint", "Unapproved service installs", 1, 85],
  ["Network", "Gateway certificate failures", 6, 60],
  ["Identity", "Disabled account activity", 1, 90],
  ["Endpoint", "Integrity monitor changes", 3, 75],
];
const refs: Record<string, string> = {
  "Failed sign-ins": "T1110",
  "Unexpected account creation": "T1136",
  "Windows event log disabled": "T1685.001",
};
const steps = [
  "Investigating",
  "Escalated",
  "Contained",
  "Eradicated",
  "Recovered",
  "Closed",
];
const tasks = [
  "Confirm change authorization and scope",
  "Notify incident lead and preserve the timeline",
  "Record simulated isolation and business impact",
  "Document cause removal and integrity review",
  "Validate restored telemetry and owner signoff",
  "Record lessons and follow-up owner",
];
export default function SOC(p: Props) {
  const lab = useLab(6),
    [view, V] = useState("Timeline"),
    [note, N] = useState(""),
    [filter, F] = useState("All signals");
  const rules = [
    ...p.rows
      .filter((x) => x.kind === "Rules")
      .map(({ data: d }) => ({
        source: d.Signal.includes("Windows") ? "Endpoint" : "Identity",
        signal: d.Signal,
        min: +d.Threshold,
        priority: +d.Priority,
        on: d.Enabled === "Yes",
      })),
    ...supplemental.map(([source, signal, min, priority]) => ({
      source,
      signal,
      min,
      priority,
      on: true,
    })),
  ];
  const events = [
    ...p.rows
      .filter((x) => x.kind === "Events")
      .map(({ id, data: d }) => ({
        id,
        name: d.Signal,
        time: d["UTC time"],
        asset: d.Asset,
        count: +d.Count,
        note: d.Notes,
        origin: d.Triage + " / case " + d["Case ID (0 if none)"],
      })),
    ...supplemental.flatMap(([, name, min], i) =>
      [0, 1].map((k) => ({
        id: 100001 + i * 2 + k,
        name,
        time: "2026-06-12T09:" + String(21 + i * 2 + k),
        asset: i === 0 ? "FIN-07" : "LAB-" + i,
        count: min - 1 + k,
        note: "Boundary exercise",
        origin: "Supplement",
      })),
    ),
  ].sort((a, b) => a.time.localeCompare(b.time));
  const [cursor, C] = useState(events.length);
  const feed = events.slice(0, cursor).map((e) => {
    const r = rules
      .filter((r) => r.on && r.signal === e.name && r.min <= e.count)
      .sort((a, b) => b.priority - a.priority)[0];
    const state = lab.get(e.id),
      status = state.stage || (r ? "New" : "Telemetry");
    const severity =
      state.severity ||
      (r?.priority >= 90 ? "Critical" : r?.priority >= 70 ? "Major" : "Minor");
    const rank =
      !r || ["Closed", "False positive"].includes(status)
        ? 0
        : ({ Critical: 300, Major: 200, Minor: 100 }[severity] || 0) +
          r.priority;
    return {
      ...e,
      r,
      status,
      rank,
      severity,
      state,
      source: rules.find((t) => t.signal === e.name)?.source || "Other",
      meta:
        e.asset +
        " · " +
        e.time.slice(5).replace("T", " ") +
        " · " +
        (r ? severity : "Below threshold"),
    };
  });
  const alerts = feed.filter((e) => e.r),
    x = feed.find((e) => e.id === lab.id) || feed.at(-1)!;
  const related = feed.filter(
    (e) =>
      e.asset === x.asset &&
      Math.abs(Date.parse(e.time + "Z") - Date.parse(x.time + "Z")) <= 900000,
  );
  const channels = new Set(related.map((e) => e.source)).size;
  const index = steps.indexOf(x.status),
    final = x.status === "Closed" || x.status === "False positive";
  function decide(stage: string) {
    if (note.trim().length < 8)
      return lab.fail("Supply a review note of at least eight characters.");
    if (stage === "Closed" && (index !== 4 || !x.state.evidence))
      return lab.fail(
        "Preserve evidence and complete recovery before closure.",
      );
    if (stage === "Contained" && !x.state.evidence)
      return lab.fail("Preserve evidence before containment.");
    const evidence: Record<string, string> =
      stage === "Preserve"
        ? {
            evidence:
              "SOC desk / " +
              note +
              " / " +
              related
                .map(
                  (e) =>
                    "#" + e.id + " " + e.time + "Z " + e.name + " × " + e.count,
                )
                .join(" | "),
          }
        : { stage };
    lab.update(
      x.id,
      { ...evidence, reason: note },
      "#" + x.id + " / " + stage + " / " + note,
    );
    N("");
  }
  function replay(n: number) {
    C(n);
    lab.select(events[n - 1].id);
    F("All signals");
    N("");
    lab.fail("");
  }
  const record = {
    Batch: "#" + x.id + " " + x.name,
    Asset: x.asset,
    UTC: x.time + "Z",
    Source: x.source,
    Register: x.origin,
    Signal:
      x.count + " events / " + (x.r ? "threshold " + x.r.min : "no match"),
    Reference: refs[x.name] || "No mapping",
    Disposition: x.status,
    Severity: x.r ? x.severity : "Unclassified",
    Evidence: x.state.evidence || "Not preserved",
    Reason: x.state.reason || x.note,
    Timeline: related
      .map(
        (e) =>
          e.time +
          "Z #" +
          e.id +
          " " +
          e.source +
          " / " +
          e.name +
          " × " +
          e.count,
      )
      .join(" | "),
  };
  return (
    <Shell
      {...p}
      title="Incident command"
      area="response"
      guide="On FIN-07 compare identity, network and endpoint records within 15 minutes. Try closing early. Preserve a reference, escalate and progress through each response gate with a separate decision note. Replay the final hour to challenge the timing."
      report="Incident response record"
      lab={lab}
      record={record}
    >
      <Stats
        items={[
          [
            "Replay cursor",
            feed.length + " / " + events.length,
            "Batches in UTC order",
          ],
          [
            "Rule matches",
            alerts.length,
            rules.filter((r) => r.on).length + " enabled rules",
          ],
          [
            "Open alerts",
            alerts.filter((a) => a.rank).length,
            "Independent replay queue",
          ],
          [
            "Critical",
            alerts.filter((a) => a.rank && a.severity === "Critical").length,
            "Open alerts only",
          ],
        ]}
      />
      <article className="transport">
        <section>
          <b>{feed.at(-1)!.time.replace("T", " ")} UTC</b>
          <div className="tools3">
            <button onClick={() => replay(1)}>Rewind</button>
            <button
              onClick={() =>
                replay(
                  Math.max(
                    1,
                    events.findIndex((e) => e.time >= "2026-06-12T09:00") + 1,
                  ),
                )
              }
            >
              Final hour
            </button>
            <button
              disabled={cursor >= events.length}
              onClick={() => replay(cursor + 1)}
            >
              Next batch
            </button>
            <button onClick={() => replay(events.length)}>Full feed</button>
          </div>
        </section>
        <progress
          aria-label="Telemetry replay"
          max={events.length}
          value={cursor}
        />
      </article>
      <div className="trio">
        <Queue
          title={filter}
          list={feed.filter(
            (e) => filter === "All signals" || e.name === filter,
          )}
          id={x.id}
          select={(id) => {
            lab.select(id);
            N("");
            lab.fail("");
          }}
        />
        <article id="inspect" tabIndex={-1}>
          <section>
            <h2>
              {x.asset} / #{x.id}
            </h2>
            <Badge text={x.status} />
          </section>
          <h3>{x.name}</h3>
          <p>
            {record.Signal} · {record.Reference} · {x.source}
          </p>
          <p>
            Original · {x.origin} · {x.note}
          </p>
          <nav className="labnav">
            {["Timeline", "Detections"].map((s) => (
              <button key={s} aria-pressed={view === s} onClick={() => V(s)}>
                {s}
              </button>
            ))}
          </nav>
          {view === "Timeline" ? (
            <>
              <div className="notice">
                {channels} sources · {related.length} batches · same asset ±15
                minutes
              </div>
              {related.map((e) => (
                <button
                  className="trace"
                  key={e.id}
                  aria-pressed={x.id === e.id}
                  onClick={() => {
                    lab.select(e.id);
                    N("");
                  }}
                >
                  <span>
                    {e.time.slice(11)}Z · {e.source}
                  </span>
                  <b>
                    {e.name} × {e.count}
                  </b>
                </button>
              ))}
              <p>
                Co-occurrence is a lead. Confirm with the owner before
                attributing activity.
              </p>
            </>
          ) : (
            <>
              <button onClick={() => F("All signals")}>All signals</button>
              <div className="list3">
                {rules.map((r, i) => (
                  <button className="item" key={i} onClick={() => F(r.signal)}>
                    <span>
                      {r.signal}
                      <small>
                        {r.source} · {refs[r.signal] || "Local policy"} ·{" "}
                        {r.on ? "Active" : "Disabled"}
                      </small>
                    </span>
                    ≥ {r.min}
                  </button>
                ))}
              </div>
            </>
          )}
        </article>
        <article>
          <h2>Response playbook</h2>
          {!x.r ? (
            <p>No enabled threshold met. Select an alert to investigate.</p>
          ) : final ? (
            <>
              <Badge text={x.status} />
              <p>{x.state.reason}</p>
            </>
          ) : (
            <>
              <Choose
                name="Severity"
                value={x.severity}
                options={["Critical", "Major", "Minor"]}
                on={(severity) =>
                  lab.update(
                    x.id,
                    { severity },
                    "#" + x.id + " / Severity " + severity,
                  )
                }
              />
              {steps.map((s, i) => (
                <div className="step7" key={s}>
                  <b>
                    {i <= index ? "✓" : i + 1} · {s}
                  </b>
                  {i === index + 1 && <p>{tasks[i]}</p>}
                </div>
              ))}
              <Input name="Decision or evidence note" value={note} on={N} />
              <div className="tools3">
                <button className="go" onClick={() => decide(steps[index + 1])}>
                  {steps[index + 1]}
                </button>
                {!x.state.evidence && (
                  <button onClick={() => decide("Preserve")}>Preserve</button>
                )}
                {index < 1 && (
                  <button onClick={() => decide("False positive")}>
                    False positive
                  </button>
                )}
                {index < 4 && (
                  <button onClick={() => decide("Closed")}>
                    Close incident
                  </button>
                )}
              </div>
            </>
          )}
          <h3>Evidence register</h3>
          <p>{record.Evidence}</p>
          <small>
            Replay retains decisions. Reset starts a fresh exercise.
            Preservation snapshots visible data only. No systems are contacted.
          </small>
        </article>
      </div>
    </Shell>
  );
}
