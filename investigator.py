import argparse
import json
from collections import defaultdict
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from xml.etree import ElementTree as ET

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
LABELS = {4624: "Logon", 4672: "Privileges assigned", 4688: "Process created", 4634: "Logoff"}


def read_events(path):
    root = ET.parse(path).getroot()
    nodes = [root] if root.tag == NS + "Event" else root.findall(NS + "Event")
    if not nodes:
        raise ValueError("Expected Windows Event XML with the Windows events namespace")
    events = []
    for event in nodes:
        system = event.find(NS + "System")
        if system.find(NS + "Provider").get("Name") != "Microsoft-Windows-Security-Auditing":
            continue
        code = int(system.findtext(NS + "EventID"))
        if code not in LABELS:
            continue
        fields = {d.get("Name"): d.text or "" for d in event.findall(NS + "EventData/" + NS + "Data")}
        prefix = "Target" if code in (4624, 4634) else "Subject"
        stamp = datetime.fromisoformat(system.find(NS + "TimeCreated").get("SystemTime").replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            raise ValueError("Timestamp must include its UTC offset")
        events.append(dict(time=stamp.astimezone(timezone.utc).isoformat(), code=code,
                           host=system.findtext(NS + "Computer"), record=int(system.findtext(NS + "EventRecordID")),
                           session=fields.get(prefix + "LogonId", "").lower(),
                           user=fields.get(prefix + "UserName", ""), kind=fields.get("LogonType", ""),
                           detail=fields.get("NewProcessName") or fields.get("PrivilegeList") or fields.get("IpAddress", "")))
    return sorted(events, key=lambda e: (e["time"], e["record"]))


def correlate(events):
    active = {}
    cases = []
    unmatched = []
    seen = set()
    for event in events:
        identity = event["host"].casefold(), event["record"], event["time"]
        if identity in seen:
            continue
        seen.add(identity)
        key = identity[0], event["session"]
        if not key[1] or key[1] in ("-", "0x0"):
            unmatched.append(event)
            continue
        if event["code"] == 4624:
            case = dict(host=event["host"], user=event["user"], session=key[1], events=[], review=False)
            cases.append(case)
            active[key] = case
        case = active.get(key)
        if case is None:
            unmatched.append(event)
            continue
        case["events"].append(event)
        if event["code"] == 4634:
            del active[key]
    for case in cases:
        chain = case["events"]
        codes = [e["code"] for e in chain]
        case["review"] = chain[0]["kind"] == "10" and 4672 in codes and 4688 in codes[codes.index(4672)+1:]
    return dict(sessions=cases, unmatched=unmatched)


def render(report):
    body = []
    for case in report["sessions"]:
        status = "Review" if case["review"] else "Observed"
        rows = "".join(f"<li><time>{escape(e['time'])}</time> <b>{LABELS[e['code']]}</b> "
                       f"<small>#{e['record']}</small><br>{escape(e['detail'])}</li>" for e in case["events"])
        body.append(f"<article><strong>{status}</strong><h2>{escape(case['host'])} / {escape(case['user'])}</h2>"
                    f"<p>Logon ID {escape(case['session'])}</p><ol>{rows}</ol></article>")
    return ("<!doctype html><html lang=en><meta charset=utf-8><title>Windows session investigation</title>"
            "<style>body{font:16px system-ui;max-width:850px;margin:40px auto;padding:12px;color:#172d40}"
            "article{padding:20px;border:1px solid #acbdc8;margin:16px 0}li{border-left:3px solid #22807a;"
            "padding:8px 14px;list-style:none}strong{color:#934517}time,small{color:#485e70}</style>"
            f"<h1>Windows session investigation</h1><p>{len(report['sessions'])} sessions · "
            f"{len(report['unmatched'])} unmatched events</p>" + "".join(body) + "</html>")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Reconstruct logon sessions from Windows Security XML")
    parser.add_argument("xml", type=Path)
    parser.add_argument("--out", type=Path, default=Path("report"))
    args = parser.parse_args()
    result = correlate(read_events(args.xml))
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "sessions.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    (args.out / "index.html").write_text(render(result), encoding="utf-8")
