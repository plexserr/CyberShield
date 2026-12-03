# CyberShieldAI — Local Windows Security Monitoring Prototype


CyberShieldAI is a local-first Windows security monitoring prototype. It
collects host telemetry and analyzes uploaded logs, URLs, and email files,
normalizes them into a shared event schema, stores them in MongoDB, and
evaluates them with a YAML rule engine. The Flask API exposes events, alerts,
and correlated incidents.

The backend ingestion, detection, alert, and incident components are
implemented, along with separate synthetic and live Flask polling dashboards.
The synthetic dashboard includes a clearly labeled, template-based demo
narrative; it is not AI-generated. Real-time Socket.IO updates, dynamic MITRE
dataset integration, and PDF reports are future work.
The dashboard and APIs use a single shared demo login. This is not
production-grade authentication or role-based authorization; keep the service
on a trusted local machine and do not expose it to a public or shared network.

For a step-by-step Windows laptop setup, including PowerShell commands and
synthetic/live demo instructions, see [`setup/README.md`](setup/README.md).

---

## 1. Prerequisites (one-time setup, everyone needs this)

```powershell
pip install -r requirements.txt
```

**MongoDB must be running locally** before the API, collectors, or detection
runner will start — `models.py` connects to `mongodb://localhost:27017` by
default.

1. Install MongoDB Community Server: https://www.mongodb.com/try/download/community
2. Either enable it as a Windows service (`net start MongoDB`) or run
   `mongod` manually in its own terminal and leave it running
3. Confirm it's up: `mongosh` should open a shell prompt (`test>`)

If MongoDB isn't running, `python -m backend.server` will fail immediately with a
`ServerSelectionTimeoutError` — this is expected and not a bug in this
module.

**Windows Event Log access** requires an elevated terminal for the
Security log. If you see `A required privilege is not held by the
client`, close your terminal and reopen it via **Run as Administrator**.
Event Log CSV fallback is not implemented. The process, network, and
filesystem collectors can still run when Event Log access is unavailable.

---

## 2. The Event Schema (read this before touching the DB or rule engine)

Every single event in this system — live telemetry or uploaded artifact —
is shaped exactly like this. This is defined in `backend/schema.py` and
should not be changed without a team discussion, since the rule engine,
and database layer depend on these field names. The AI layer is not yet
implemented.

```json
{
  "event_id": "uuid4 string",
  "timestamp": "ISO 8601 UTC, e.g. 2026-08-07T10:03:11.123456+00:00",
  "source": "process | network | eventlog | filesystem | upload_log | upload_url | upload_email",
  "type": "process_start | process_end | connection | file_created | file_modified | file_deleted | file_moved | eventlog_entry | log_line | url_check | email_header",
  "host": "machine hostname",
  "details": { "...": "type-specific fields, see §3 below" },
  "raw": "original raw string/line, for traceability (can be null)"
}
```

Build events with `schema.make_event(source, type_, details, raw)` —
never construct the dict by hand. Validate with `schema.validate_event(event)`.
Append to the offline/reference file with
`schema.append_event_jsonl(event, filepath)`; MongoDB is the authoritative
runtime event store.

---

## 3. What each source produces (in `details`)

| source | type | key `details` fields |
|---|---|---|
| `process` | `process_start` / `process_end` | `pid`, `ppid`, `name`, `parent_name`, `username`, `exe`, `cmdline`, `created` |
| `network` | `connection` | `pid`, `process_name`, `local_addr`, `remote_addr`, `status` |
| `filesystem` | `file_created` / `file_modified` / `file_deleted` / `file_moved` | `path`, `is_directory`, `dest_path` (moved only) |
| `eventlog` | `eventlog_entry` | `event_id`, `source_name`, `event_type`, `time_generated`, `category`, `computer_name`, `log_type` |
| `upload_log` | `log_line` | varies — syslog fields (`log_timestamp`, `log_host`, `process`, `pid`, `message`) or raw `message` for plain text/CSV |
| `upload_url` | `url_check` | `url`, `hostname`, `risk_score` (0–100), `severity` (Low/Medium/High/Critical), `reasons` (list) |
| `upload_email` | `email_header` | `subject`, `from`, `reply_to`, `return_path`, `from_domain`, `reply_domain`, `risk_score`, `severity`, `reasons` |

`ppid`/`parent_name` on process events exist specifically so the rule
engine can detect lineage-based attacks (e.g. `winword.exe → cmd.exe`).

---

## 4. Folder structure

```
backend/
├── schema.py                    # THE CONTRACT — build all events through this
├── run_agent.py                 # compatibility entry point for the collectors
├── ingest_routes.py             # Flask Blueprint: /upload/log, /upload/url, /upload/email
├── regenerate_sample_email.py   # recreates the sample .eml test file if it ever gets corrupted
├── collectors/
│   ├── process_monitor.py       # psutil process diffing, parent lineage
│   ├── network_monitor.py       # psutil connection diffing
│   ├── file_monitor.py          # watchdog filesystem watcher
│   └── eventlog_monitor.py      # win32evtlog live collection
└── ingest/
    ├── log_parser.py            # syslog / CSV / plain text log parsing
    ├── url_analyzer.py          # heuristic URL risk scoring
    └── email_analyzer.py        # SPF/DKIM/DMARC + domain-mismatch phishing checks
data/
├── events.jsonl                 # optional/offline reference output; MongoDB is authoritative
└── sample_data/
    ├── sample_log.txt
    ├── sample_email.eml
    └── sample_eventlog.csv      # sample only; current collector has no CSV fallback
```

---

## 5. Start the project

After MongoDB is running, launch the complete synthetic demo from the project
root with one command:

```powershell
python -m backend.server
```

This starts the synthetic telemetry generator, detection and incident
correlation workers, and Flask dashboard together. Open
<http://127.0.0.1:5000/> and sign in with `admin` / `1234`. The server binds to
loopback only; keep it on this computer. Press **Ctrl+C** to stop the server
and its in-process workers. This default launcher uses the
`cybershield_synthetic_live` MongoDB database and does not collect real PC
activity.

Set `DEMO_USERNAME` and `DEMO_PASSWORD` before launch to override the local
demo login. Set `CYBERSHIELD_SYNTHETIC_DB` to use another dedicated synthetic
database; it cannot be `cybershield_live_demo`. The dashboard supports
event-source and alert-source/severity filters and can load linked alert
evidence for each open incident.

### Synthetic live simulation

The generator adds batches every eight seconds without running commands,
creating processes, or making network connections. Each batch contains benign
PowerShell and HTTPS examples plus simulated Office-child-process and
unusual-port events. Suspicious examples exercise R001 and R015. The dashboard
labels them `SYNTHETIC LIVE`; these are illustrative records, not evidence of
real activity. The separate live telemetry dashboard remains optional on port
5001 and uses `cybershield_live_demo`.

#### Synthetic demo summary

The summary button is available only on the synthetic dashboard. It builds a
fabricated, template-based narrative from the current `SYNTHETIC LIVE` event
and rule-alert counts. It requires no AI service, sends no data outside the
application, and does not read the live database. The narrative is explicitly
identified as demo output and is not an AI analysis or security verdict.

### Live-demo dashboard

The live dashboard uses a separate MongoDB database from the synthetic
simulation. Start these three commands in separate terminals from the project
root, keeping `MONGO_DB` set to the same live database in each terminal:

```powershell
$env:MONGO_DB = "cybershield_live_demo"
python -m backend.collector_runner
```

```powershell
$env:MONGO_DB = "cybershield_live_demo"
python -m backend.detection_runner --watermark "$env:TEMP\cybershield-live-demo.watermark"
```

```powershell
$env:MONGO_DB = "cybershield_live_demo"
$env:DEMO_USERNAME = "admin"
$env:DEMO_PASSWORD = "1234"
$env:APP_PORT = "5001"
python -m backend.app
```

Open the live view at `http://127.0.0.1:5001/live`. Process, network, and
Downloads-folder file events are collected locally. Windows Event Log
collection may be unavailable without elevated permission; it logs the issue
and other collectors continue. The synthetic live simulation is an alternative
for predictable dashboard activity; it uses port 5000 and its own database.
Keep all three `MONGO_DB` values distinct to avoid mixing the live, streaming
synthetic, and one-shot fallback datasets.

To compare live events with alerts expected from the current rules without
writing to MongoDB, run this from another terminal:

```powershell
$env:MONGO_DB = "cybershield_live_demo"
python -m backend.live_validation
```

The audit skips events from the last 10 seconds to allow the detection runner
to catch up. It reports source coverage, expected matches missing from alert
storage, and stored alerts no longer matched by the current rules. A
`no_rule_matches` status means the observed live activity did not exercise a
detection rule; it is not a positive-trigger validation. A missing source means
no events from it were observed in the scanned data; it does not by itself
prove why collection was unavailable. Check the collector output for
permission errors, especially for the Windows Security log.

Run the automated rule and backend tests from the repository root:
```powershell
python -m pytest -q
```
Rule fixtures are in `tests/fixtures/`; they include benign and suspicious
examples for common LOLBin/admin commands plus sample log and email uploads.

---

## 6. Windows Event Log

Event Log collection is live-only in the current collector. Reading the
Windows Security log may require an elevated terminal. CSV export/import
fallback is not currently implemented.

For demos on machines where Security-log access is unavailable, use the
synthetic-data injector instead:

```powershell
python -m backend.demo_data
```

It inserts clearly marked `SYNTHETIC DEMO:` events into MongoDB, evaluates
them with the normal rule engine, creates alerts/incidents, and requires no
administrator permission. Repeat the scenario every 10 seconds with:

```powershell
python -m backend.demo_data --interval 10
```

---

## 7. REST API — used by the local dashboard

The dashboard polls the existing `/api/events`, `/api/alerts`, and
`/api/incidents` endpoints. Uploads and event/alert filters remain available
through the API as documented below.

All routes other than `/login` require the demo session. State-changing
requests, including uploads, also require the CSRF token from the authenticated
dashboard page in the `X-CSRF-Token` header. The API examples below show the
endpoint payloads; a standalone client must first sign in and preserve its
session cookie and CSRF token.

### `POST /upload/log`
Multipart form upload, field name `file`. Accepts `.txt`, `.log`, `.csv`.
```powershell
curl.exe -X POST -F "file=@../data/sample_data/sample_log.txt" http://localhost:5000/upload/log
```
Returns: `{ "count": N, "events": [ ...normalized events... ] }`

### `POST /upload/url`
JSON body: `{"url": "..."}`
```powershell
Invoke-RestMethod -Uri http://localhost:5000/upload/url -Method Post -ContentType "application/json" -Body '{"url":"http://example.com"}'
```
Returns: one normalized event with `details.severity` and `details.reasons`.

### `POST /upload/email`
Multipart form upload, field name `file`. Accepts `.eml` only.
```powershell
curl.exe -X POST -F "file=@../data/sample_data/sample_email.eml" http://localhost:5000/upload/email
```
Returns: one normalized event with SPF/DKIM/DMARC + domain-mismatch findings.

All three endpoints persist their result(s) to MongoDB via `insert_event()`,
so uploaded artifacts flow into the same pipeline as live telemetry. The active
data store is MongoDB (`cybershield.events` collection); `data/events.jsonl` is
retained for offline testing and reference only.

---

## 8. Known gotchas (save yourself the debugging time)

- **PowerShell + curl quoting:** `curl.exe -d "{...}"` with escaped double
  quotes often breaks on Windows. Use single quotes around the JSON body,
  or use `Invoke-RestMethod` instead — much more reliable on Windows.
- **Creating test files with special characters (quotes, multi-line) on
  Windows:** don't paste into `python -c "..."` — PowerShell's escaping
  will silently produce a 0-byte or corrupted file. Write a small `.py`
  script instead (see `regenerate_sample_email.py` for the pattern).
- **`data/` folder must exist** before writing to `events.jsonl` —
  `schema.append_event_jsonl()` creates it automatically now, but if
  you're on an older copy of `schema.py`, update it.
- **Module double-import warnings:** keep `collectors/__init__.py` and
  `ingest/__init__.py` completely empty. Adding re-exports there causes
  `RuntimeWarning` when running a submodule directly with `python -m`.
- **MongoDB must be running** before `app.py` starts — see §1.

---

## 9. Current pipeline and future integration

- **Rule Engine:** reads from MongoDB using `MongoEventStream`
  in `backend/rules/mongo_reader.py`. The `read_all()` and `read_new()` methods
  provide incremental event processing with watermark-based resumption. Build
  detection logic against the schema in §2–3. Process events already carry
  `ppid`/`parent_name` for lineage-based rules. `data/events.jsonl` is available
  for offline testing via `EventStream` in `backend/rules/events_reader.py`.
- **DB / Integration:** MongoDB (`cybershield.events` collection) is the
  authoritative event store. All collectors and upload endpoints write through
  `models.insert_event()` which validates against `schema.py` before persisting.
- **Summary:** the synthetic dashboard creates a template-based demo narrative
  from synthetic event and rule-alert counts. It is not AI analysis and does
  not use an external service.
- **Frontend/Dashboard:** a minimal Flask-served polling dashboard is
  implemented for synthetic and live modes. A richer frontend remains future
  work.
- **Alert pipeline:** run `python -m backend.detection_runner` to evaluate
  new MongoDB events and persist idempotent alerts. Query them through
  `GET /api/alerts`.
