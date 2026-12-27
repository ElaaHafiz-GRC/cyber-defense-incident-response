from datetime import datetime

title = "Cyber defense & incident response"
accent = "#973c50"
base = {"Name": "text", "Owner": "text"}
signals = [
    "Failed sign-ins",
    "Unexpected account creation",
    "Windows event log disabled",
]
forms = {
    "Events": {
        **base,
        "UTC time": "datetime-local",
        "Asset": "text",
        "Signal": signals,
        "Count": (1, 99999),
        "Triage": ["New", "Investigating", "False positive", "Escalated", "Resolved"],
        "Case ID (0 if none)": (0, 999999),
        "Notes": "memo",
    },
    "Rules": {
        **base,
        "Signal": signals,
        "Threshold": (1, 99999),
        "ATT&CK technique": "text",
        "Priority": (1, 100),
        "Enabled": ["Yes", "No"],
    },
    "Cases": {
        **base,
        "Severity": ["Critical", "Major", "Minor"],
        "Status": ["Open", "Contained", "Recovered", "Closed"],
        "Playbook": "memo",
        "Response log": "memo",
    },
}
seed = [
    ("Rules", name, "Detection", s, n, t, p, "Yes")
    for s, name, n, t, p in zip(
        signals,
        ["Authentication spike", "Account lifecycle anomaly", "Audit silence"],
        ["8", "1", "1"],
        ["T1110", "T1136", "T1685.001"],
        ["75", "85", "95"],
    )
]
seed += [
    (
        "Cases",
        "Finance workstation review",
        "Response lead",
        "Critical",
        "Contained",
        "Preserve records → verify change approval → isolate affected endpoint → confirm telemetry → document recovery",
        "09:30 UTC · Endpoint contained",
    ),
    (
        "Cases",
        "Payroll identity anomaly",
        "Identity lead",
        "Major",
        "Open",
        "Review sign-in history → validate employee activity → review sessions → document disposition",
        "09:10 UTC · Employee verification requested",
    ),
]
seed += [
    (
        "Events",
        n,
        "SOC desk",
        "2026-06-12T" + t,
        a,
        signals[s],
        str(v),
        state,
        str(c),
        m,
    )
    for n, t, a, s, v, state, c, m in [
        (
            "Audit service stopped",
            "09:26",
            "FIN-07",
            2,
            1,
            "Escalated",
            4,
            "Unscheduled interruption",
        ),
        (
            "New local identity",
            "09:20",
            "FIN-07",
            1,
            1,
            "Investigating",
            4,
            "No ticket located",
        ),
        (
            "Payroll sign-in burst",
            "09:03",
            "PAY-04",
            0,
            19,
            "Escalated",
            5,
            "Review session context",
        ),
        (
            "Warehouse account created",
            "09:41",
            "WH-11",
            1,
            1,
            "New",
            0,
            "Awaiting triage",
        ),
        ("Routine password retry", "09:12", "HR-23", 0, 2, "New", 0, "Below threshold"),
        (
            "Approved maintenance",
            "08:30",
            "OPS-03",
            2,
            1,
            "False positive",
            0,
            "Scheduled restart",
        ),
        ("Portal retry burst", "09:35", "WEB-02", 0, 12, "New", 0, "Awaiting triage"),
    ]
]


def analyze(rows):
    rules = []
    cases = {}
    for x in rows:
        a = x["data"]
        if x["kind"] == "Rules":
            x.update(
                score=int(a["Priority"]),
                label="Enabled" if a["Enabled"] == "Yes" else "Disabled",
                note=a["Signal"]
                + " ≥ "
                + a["Threshold"]
                + " · "
                + a["ATT&CK technique"],
            )
            if x["label"] == "Enabled":
                rules.append(a)
        if x["kind"] == "Cases":
            cases[x["id"]] = x
            x["timeline"] = []
    pending = hits = events = 0
    for x in rows:
        if x["kind"] != "Events":
            continue
        events += 1
        a = x["data"]
        if (
            datetime.strptime(a["UTC time"], "%Y-%m-%dT%H:%M").isoformat(
                timespec="minutes"
            )
            != a["UTC time"]
        ):
            raise ValueError("Use UTC minutes")
        i = int(a["Case ID (0 if none)"])
        if (i or a["Triage"] == "Escalated") and i not in cases:
            raise ValueError("Select a valid case ID")
        matches = [
            r
            for r in rules
            if r["Signal"] == a["Signal"] and int(a["Count"]) >= int(r["Threshold"])
        ]
        mappings = ", ".join(r["ATT&CK technique"] for r in matches) or "No match"
        label = a["Triage"] if matches else "Telemetry"
        score = (
            max([int(r["Priority"]) for r in matches], default=0)
            if label not in ["False positive", "Resolved"]
            else 0
        )
        hits += bool(matches)
        pending += score > 0
        x.update(
            label=label,
            score=score,
            note=a["Asset"]
            + " · "
            + mappings
            + " · "
            + a["UTC time"].replace("T", " "),
        )
        if i:
            cases[i]["timeline"].append(
                a["UTC time"].replace("T", " ")
                + f" · #{x['id']} "
                + a["Name"]
                + " · "
                + mappings
                + " · "
                + a["Triage"]
            )
            if score and cases[i]["data"]["Status"] == "Closed":
                raise ValueError("Resolve linked alerts before closure")
    for x in cases.values():
        a = x["data"]
        x["timeline"].sort()
        x.update(
            label=a["Status"],
            score=0
            if a["Status"] == "Closed"
            else {"Critical": 100, "Major": 75, "Minor": 30}[a["Severity"]],
            note=a["Severity"] + f" · {len(x['timeline'])} events",
        )
    return {
        "Active alerts": pending,
        "Matched events": f"{hits}/{events}",
        "Open cases": sum(x["label"] != "Closed" for x in cases.values()),
        "Enabled rules": len(rules),
    }


def dashboard(title, caption, scope, group, flag, chart, series, guidance):
    buckets = {}
    for x in scope:
        k = group(x)
        item = buckets.setdefault(k, dict(name=k, ids=[], total=0))
        item["total"] += 1
        if flag(x):
            item["ids"].append(x["id"])
    return dict(
        title=title,
        caption=caption,
        buckets=sorted(buckets.values(), key=lambda b: -len(b["ids"])),
        chart=chart,
        series=series,
        guidance=guidance,
    )


from datetime import timedelta

for j, asset in enumerate(["OPS-17", "WH-09", "PAY-12", "ENG-08", "FIN-03", "CRM-11"]):
    seed.append(
        (
            "Cases",
            asset + " historical review",
            "Shift " + str(j % 3 + 1),
            ["Major", "Minor", "Critical"][j % 3],
            "Closed",
            "Confirm ticket and preserve logs. Validate recovery with service owner.",
            "June exercise · linked activity reviewed and monitoring restored.",
        )
    )
for j in range(993):
    stamp = datetime(2026, 6, 5) + timedelta(minutes=10 * j)
    k = 2 if j % 91 == 0 else 1 if j % 37 == 0 else 0
    count = 1 if k else 11 + j % 7 if j % 32 == 0 else 1 + j % 5
    hit = k or count >= 8
    case = 13 + j % 6 if hit else 0
    asset = (
        ["OPS-17", "WH-09", "PAY-12", "ENG-08", "FIN-03", "CRM-11"][j % 6]
        if hit
        else f"SVC-{j % 83:02}"
    )
    state = ("Resolved" if j % 3 else "False positive") if hit else "New"
    note = (
        (
            "Validated service recovery"
            if state == "Resolved"
            else "Authorized change confirmed"
        )
        if hit
        else "Routine retry batch"
    )
    seed.append(
        (
            "Events",
            f"{asset} / {signals[k]} / {j + 1:03}",
            "Shift " + str(1 + stamp.hour // 8),
            stamp.isoformat(timespec="minutes"),
            asset,
            signals[k],
            str(count),
            state,
            str(case),
            note,
        )
    )


def insight(rows):
    from collections import Counter

    events = [x for x in rows if x["kind"] == "Events"]
    hits = Counter(
        x["data"]["UTC time"][5:10] for x in events if x["label"] != "Telemetry"
    )
    days = sorted({x["data"]["UTC time"][5:10] for x in events})
    return dashboard(
        "Active investigation queue",
        "Unresolved matches / all batches by signal",
        events,
        lambda x: x["data"]["Signal"],
        lambda x: x["score"] > 0,
        "Matched batches · UTC month-day",
        [(day, hits[day]) for day in days],
        "Review correlated signals in case 4. Preserve the timeline, verify authorization and document recovery before closure.",
    )
