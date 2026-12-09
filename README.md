# Windows Session Investigator

An offline investigation tool for a SOC analyst reviewing a Windows Security log export. It builds a timeline per logon session and highlights remote interactive logons that receive special privileges and subsequently create a process. Each step retains the event record ID so an analyst can inspect the original evidence.

## Run the case

Requires Python 3.11 or newer. The application uses the Python standard library.

```powershell
python investigator.py sample.xml --out report
start report/index.html
python -m unittest -v
```

Open the HTML in a browser for the session timeline. Use sessions.json for structured results, including unmatched records. Reusing the output directory replaces both reports.

## Follow the demonstration

The synthetic capture interleaves two computers using the same logon ID. Follow the records by host:

| Record | Computer | Observation | Investigation result |
|---:|---|---|---|
| 1 | LAB-A | Remote interactive logon | Opens session 0x30a |
| 2 | LAB-B | Local interactive logon | Opens an independent session with the same ID |
| 3 | LAB-A | Special privileges assigned | Adds privilege evidence to LAB-A |
| 4 | LAB-A | whoami.exe created | Completes the review sequence |
| 5 | LAB-A | Logoff | Closes the session |
| 6 | LAB-A | Another process recorded | Retained as unmatched |

```mermaid
sequenceDiagram
    participant A as LAB-A
    participant I as Investigator
    participant B as LAB-B
    A->>I: 4624 remote logon
    B->>I: 4624 local logon
    A->>I: 4672 special privileges
    A->>I: 4688 process creation
    Note over I: Flag LAB-A for review
    A->>I: 4634 logoff
    A->>I: 4688 after closure
    Note over I: Preserve unmatched record
```

## Input and correlation

Supply a Windows Security event XML export containing an Event element or Events wrapper in the Windows event namespace. Raw EVTX files require export to XML first. Use a trusted export covering one boot per computer. The parser filters by provider and event ID, converts timestamps to UTC, and sorts by time then record ID. Duplicate host, timestamp and record ID tuples contribute once.

| Event | Session field | Evidence retained |
|---|---|---|
| 4624 | TargetLogonId | Account, logon type, source IP if present |
| 4672 | SubjectLogonId | Assigned privileges |
| 4688 | SubjectLogonId | Creator session and new process image |
| 4634 | TargetLogonId | Session closure |

The review rule requires logon type 10, followed by a privilege assignment and then a process creation within that open session. An administrator doing routine maintenance can satisfy the rule. Check the account, source IP, maintenance window and original process event before escalating.

## Coverage and limitations

Collection gaps can hide activity. Missing logons leave orphan records, and missing logoffs leave sessions open. The tool keeps all selected events in memory and expects a bounded case export. It does not ingest live logs, identify reboot boundaries, correlate process ancestry or determine whether a process is malicious. The included data is synthetic and contains no real account telemetry.

## Repository contents

- investigator.py contains the XML parser, correlation logic, HTML renderer and CLI.
- sample.xml supplies six labeled demonstration records.
- example/index.html and example/sessions.json are generated from the sample.
- test_investigator.py checks host isolation, session closure, duplicate handling, sequence order and HTML escaping.
