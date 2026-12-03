# Set up CyberShieldAI on a Windows laptop

This guide starts the local synthetic demo first, then explains how to try live
telemetry. The synthetic demo needs no Windows Event Log permission. Live mode
can collect available process and network activity without elevation, but
reading the Windows Security Event Log may require an elevated terminal.

CyberShieldAI uses a single shared demo login, not production-grade
authentication or role-based authorization. Keep it on your own trusted
computer, use the loopback URLs in this guide, and do not expose it to your
network or the internet.

## 1. Install prerequisites

Install the following:

- **64-bit Python 3.11 or newer** from <https://www.python.org/downloads/windows/>.
  During installation, enable **Add python.exe to PATH**.
- **MongoDB Community Server** from
  <https://www.mongodb.com/try/download/community>. In the installer, choose
  to install MongoDB as a Windows Service. `mongosh` is useful for checking the
  database connection.
- **Git for Windows** from <https://git-scm.com/download/win> if you plan to
  clone the project. Otherwise, download and extract the project files.

Open a new PowerShell window and confirm Python and Git are available:

```powershell
py --version
git --version
```

If you downloaded the project as a ZIP rather than using Git, the Git check is
optional.

## 2. Get the project and create its Python environment

Open PowerShell in the folder containing the project. For a ZIP extraction,
change this path to the folder where you extracted `CyberShieldAI-main`:

```powershell
Set-Location "$HOME\Downloads\CyberShieldAI-main"
```

If you cloned the repository instead, use that clone's folder in each
`Set-Location` command below.

If you have the repository's Git URL, clone it and enter its folder instead:

```powershell
New-Item -ItemType Directory -Force "$HOME\source" | Out-Null
Set-Location "$HOME\source"
git clone <repository-url> CyberShieldAI
Set-Location "$HOME\source\CyberShieldAI"
```

Replace `<repository-url>` with the URL provided by the project owner. Do not
include the angle brackets. If you already opened PowerShell in the project
folder, skip the `Set-Location` command.

Create and activate a virtual environment, then install the application and
test dependencies:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m pip install pytest
```

If PowerShell says script execution is disabled, allow activation only in the
current PowerShell process and activate again:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

The virtual environment is local to this project. In a new PowerShell window,
go to the project folder and run `.\.venv\Scripts\Activate.ps1` again before
running Python commands.

## 3. Start MongoDB and verify it

MongoDB stores events, alerts, and incidents. If the installer created the
MongoDB Windows Service, check whether it is running:

```powershell
Get-Service MongoDB
```

If its status is `Stopped`, start the service:

```powershell
Start-Service MongoDB
```

If Windows denies permission to start the service, ask the laptop
administrator to start the MongoDB service. This does not require granting the
app permission to read Windows Security logs.

If `mongosh` is installed, check the local database connection:

```powershell
mongosh "mongodb://localhost:27017" --quiet --eval "db.runCommand({ ping: 1 })"
```

The result should contain `ok: 1`. If MongoDB uses a different connection URL,
set `MONGO_URI` in every PowerShell window used for the app:

```powershell
$env:MONGO_URI = "mongodb://localhost:27017"
```

## 4. Start the complete synthetic demo

Make sure MongoDB is running, then from the project root (with the virtual
environment active) run one command:

```powershell
python -m backend.server
```

This starts the synthetic telemetry generator, detection and correlation
workers, and the Flask dashboard together. Open
<http://127.0.0.1:5000/> and sign in with `admin` / `1234`. This intentionally
weak demo password is local-only; do not reuse it or expose the service beyond
your computer. To choose another local login, set `DEMO_USERNAME` and
`DEMO_PASSWORD` before launch. The runner uses a dedicated
`cybershield_synthetic_live` database and refuses to use
`cybershield_live_demo`. Press **Ctrl+C** to stop the dashboard and workers.

Synthetic activity is added every eight seconds; no displayed process runs and
no network connection is made. Each batch includes benign and suspicious
examples; suspicious scenarios exercise rules R001 and R015. All records are
marked `SYNTHETIC LIVE:` and are not observations from the real computer.

For the original one-shot synthetic scenario, you can separately run
`python -m backend.demo_data`; it evaluates the fixed demo events directly
instead of starting the continuously running detector.

Events show the highest severity of matching rule alerts. **No rule match**
means only that the configured rules did not match; it does not mean the event
is safe.

### Synthetic demo summaries

Choose **Generate demo summary** on the synthetic dashboard to display a
fabricated, template-based narrative from the current `SYNTHETIC LIVE` event
and rule-alert counts. No Ollama installation, internet connection, or external
AI service is needed. The endpoint is restricted to the synthetic dashboard
and synthetic-live records; the output is a demo narrative, not AI analysis or
a security verdict.

## 5. Optional: run the live local telemetry demo

Live mode uses its own database so synthetic records do not mix with live
telemetry. Keep `$env:MONGO_DB` set to `cybershield_live_demo` in each of the
three PowerShell windows below.

**PowerShell window 1 — start available collectors:**

```powershell
Set-Location "$HOME\Downloads\CyberShieldAI-main"
.\.venv\Scripts\Activate.ps1
$env:MONGO_DB = "cybershield_live_demo"
python -m backend.collector_runner
```

This collects process and network activity and watches the current user's
Downloads folder when it exists. Event Log collection may report a permission
error. The other collectors can continue; do not run the app as administrator
unless Security Event Log collection is specifically needed and approved.

**PowerShell window 2 — start detection and incident correlation:**

```powershell
Set-Location "$HOME\Downloads\CyberShieldAI-main"
.\.venv\Scripts\Activate.ps1
$env:MONGO_DB = "cybershield_live_demo"
python -m backend.detection_runner --watermark "$env:TEMP\cybershield-live-demo.watermark"
```

The watermark records which MongoDB events have been evaluated. Keep it for
normal restarts so the detector resumes from where it stopped. To intentionally
replay all events, stop the detector and remove only this named watermark:

```powershell
Remove-Item "$env:TEMP\cybershield-live-demo.watermark"
```

**PowerShell window 3 — start the live dashboard:**

```powershell
Set-Location "$HOME\Downloads\CyberShieldAI-main"
.\.venv\Scripts\Activate.ps1
$env:MONGO_DB = "cybershield_live_demo"
$env:DEMO_USERNAME = "admin"
$env:DEMO_PASSWORD = "1234"
$env:APP_PORT = "5001"
python -m backend.app
```

Open <http://127.0.0.1:5001/live> and sign in with `admin` / `1234`. The login
credentials are configured separately in each web-app process. Ordinary
activity may not match any detection rule, so zero alerts can be a valid
observation rather than a pipeline failure. Use the synthetic demo for a
guaranteed alert scenario.

## 6. Check tests and audit observed live telemetry

From the project folder with the virtual environment active:

```powershell
python -m pytest -q
```

To compare the observed live events with alerts expected from the current rules
without changing MongoDB, open another PowerShell window:

```powershell
Set-Location "$HOME\Downloads\CyberShieldAI-main"
.\.venv\Scripts\Activate.ps1
$env:MONGO_DB = "cybershield_live_demo"
python -m backend.live_validation
```

The audit skips the last ten seconds to allow the detector to catch up. A
`no_rule_matches` status means this captured activity did not exercise a rule;
it is not positive-trigger validation.

## Troubleshooting

- **MongoDB connection error:** make sure the MongoDB service is running and
  that `MONGO_URI` points to it.
- **No events in a dashboard:** confirm the dashboard and the injector or
  collector use the same `MONGO_DB`. The live collector and live detector must
  use the same live database too.
- **No live alerts:** check that the detector is running and inspect its
  terminal output. Live behavior may simply not match a heuristic rule.
- **Security Event Log access denied:** this is an optional live source, not a
  prerequisite for the synthetic demo or for process/network collection.
- **Port already in use:** stop the old app process with Ctrl+C, or choose an
  unused `APP_PORT` and open that port's loopback URL. The live/synthetic
  navigation links expect the conventional ports 5000 and 5001.
