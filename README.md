# CODE HUNTER PHANTOM v1.0

Local-first deception lab starter for Windows. It includes:
- HTTP decoy admin/login endpoints
- Optional localhost-only SSH authentication honeypot (rejects every login; no shell)
- Dummy decoy credentials and files
- Canary URL triggers
- SQLite event log and dashboard
- Optional local Ollama analysis using `qwen2.5-coder:3b`

## Requirements
- Windows 10/11
- Python 3.10+
- Optional: Ollama with `qwen2.5-coder:3b`

## Install
Open PowerShell in this folder:

```powershell
py -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

## Run dashboard and HTTP honeypot
```powershell
python -m uvicorn main:app --host 127.0.0.1 --port 8088
```
Open http://127.0.0.1:8088

The dashboard is bound to localhost only. The HTTP decoy admin page is at
http://127.0.0.1:8088/decoy/admin. Use the dashboard buttons to create decoys.

## Optional SSH honeypot
Open a second PowerShell window in the project folder, activate the venv, then:
```powershell
python start_ssh_honeypot.py
```
It listens only on 127.0.0.1:2222, rejects every authentication attempt, never opens a shell,
and never executes submitted commands. Test only from your own machine:
```powershell
ssh -p 2222 demo@127.0.0.1
```
The password value is not stored. Only username, source IP, timestamp and attempt metadata are recorded.

## Local AI analysis
Install/start Ollama and pull the model:
```powershell
ollama pull qwen2.5-coder:3b
ollama run qwen2.5-coder:3b
```
Keep Ollama running. In the dashboard click **Analyze Recent Events**.
If Ollama is unavailable, the rest of the application still works.

## What is implemented / limits
- HTTP honeypot: decoy admin page and login capture.
- SSH honeypot: optional, loopback-only Paramiko server; rejects all logins.
- Honeytokens: unique token IDs stored in SQLite.
- Decoy credentials/files: synthetic only.
- Canary tokens: unique local trigger URLs.
- Breadcrumbs: decoy file contains a synthetic reference; v1 logs explicit canary triggers and decoy access events.
- AI analyst: summarizes recent event metadata. It is advisory, not proof or attribution.
- Dashboard: counters, events, decoy inventory and AI analysis.

File access monitoring is not a stealth endpoint-detection agent. Decoy file triggers in v1 are generated through the canary URL or explicit token trigger route. Do not place these decoys in real user folders.
No public network exposure, real credentials, exploit actions, command execution, or attacker retaliation.
Use only on systems and networks you own or are explicitly authorized to test.
