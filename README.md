# 👻 CODE HUNTER PHANTOM

### AI-Powered Cyber Deception & Threat Intelligence Platform
![Dashboard 1](screenshots/code-hunter1.png)

**Detect. Deceive. Analyze. Defend.**

CODE HUNTER PHANTOM is a localhost-based defensive cybersecurity platform designed to monitor suspicious activity, capture simulated attack attempts, and analyze potential threats through cyber deception techniques and AI-assisted threat intelligence.

It combines honeypot technology, decoy resources, real-time event monitoring, and risk analysis in one interactive Cyber Command Center.

---

## 🖥️ Project Overview

CODE HUNTER PHANTOM creates a controlled environment where simulated attackers interact with decoy services and resources.

The platform captures security events, analyzes suspicious behavior, calculates IP-based activity risk scores, and displays findings through a real-time dashboard.

**Built for cybersecurity learning, defensive research, and controlled security testing.**

## ✨ Key Features

### 🛡️ SSH Honeypot
- Local SSH honeypot running on port `2222`.
- Captures SSH login attempts.
- Records attempted usernames and source IP addresses.
- Rejects authentication attempts.
- Does not store passwords.
- Does not provide shell access or execute attacker commands.
![Dashboard 5](screenshots/codehunter5.png)


### 🎭 Web Deception
- Decoy admin login interface.
- Captures simulated unauthorized login attempts.
- Canary URL generation.
- Tracks interactions with generated deception tokens.
  ![Dashboard 3](screenshots/codehunter3.png)


### 🧠 AI Threat Analyst
- Groq-powered AI security analysis.
- Generates contextual threat assessments.
- Provides security recommendations.
- Includes rule-based fallback analysis.
![Dashboard 6](screenshots/codehunter6.png)


### 📊 Threat Intelligence Engine
- IP-based activity analysis.
- SSH and HTTP brute-force detection.
- Suspicious activity classification.
- Risk scoring system.
- Threat severity assessment.
- Attack frequency analysis.
- Attack timeline.
- 15-minute, 1-hour, and 24-hour analysis windows.
![Dashboard 2](screenshots/codehunter2.png)

### ⚡ Real-Time Cyber Dashboard
- Live event monitoring through WebSockets.
- Threat intelligence overview.
- IP risk score visualization.
- Attack frequency analytics.
- Threat classification.
- Interactive threat map.
- System and honeypot status.

![Dashboard 3](screenshots/codehunter3.png)

### 💾 Event Storage
- SQLite database.
- Structured security event records.
- Timestamped event history.
- Local event storage.

---

## 🧰 Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application |
| FastAPI | Backend API |
| SQLite | Event storage |
| JavaScript | Dashboard functionality |
| HTML5 | Dashboard structure |
| CSS3 | Cyber-themed interface |
| WebSockets | Real-time monitoring |
| Paramiko | SSH honeypot |
| Groq API | AI threat analysis |
| Leaflet.js | Interactive threat map |

---

## 🏗️ Project Architecture

```text
CODE-HUNTER-PHANTOM/
│
├── main.py
├── config.py
├── requirements.txt
├── run.bat
├── start_ssh_honeypot.py
│
├── backend/
│   ├── database.py
│   ├── deception.py
│   ├── ai_analyst.py
│   ├── ssh_honeypot.py
│   ├── threat_intelligence.py
│   └── live_monitor.py
│
├── frontend/
│   ├── index.html
│   ├── style.css
│   ├── app.js
│   └── hacker.jpeg
│
├── data/
│
├── .env
├── .gitignore
└── README.md
```

*Note: Runtime data and secret configuration files should remain local and must not be committed to GitHub.*

---

## ⚙️ Installation & Setup

### 1. Clone the Repository

```bash
git clone https://github.com/YOUR_USERNAME/CODE-HUNTER-PHANTOM.git
```

### 2. Open Project Directory

```bash
cd CODE-HUNTER-PHANTOM
```

### 3. Create Virtual Environment

```bash
python -m venv venv
```

### 4. Activate Virtual Environment

**Windows PowerShell:**

```powershell
.\venv\Scripts\Activate.ps1
```

### 5. Install Dependencies

```bash
pip install -r requirements.txt
```

### 6. Configure Environment

Create a `.env` file in the project root:

```env
AI_PROVIDER=groq
GROQ_API_KEY=YOUR_GROQ_API_KEY
```

Keep your actual API key private. Never upload `.env` to GitHub.

### 7. Start the Application

```bash
python -m uvicorn main:app --host 127.0.0.1 --port 8088
```

### 8. Open Cyber Command Center

```text
http://127.0.0.1:8088
```

---

## 🧪 Testing the SSH Honeypot

With the application running, open another terminal:

```bash
ssh -p 2222 testuser@127.0.0.1
```

The honeypot captures the login attempt and rejects authentication.

Check the dashboard for the corresponding security event.

---

## 🔌 API Endpoint

| Endpoint | Description |
|---|---|
| `/` | Main dashboard |
| `/api/threat-intelligence` | Threat intelligence analysis |
| `/ws/events` | Real-time event WebSocket |
| `/decoy/admin` | Decoy admin interface |
| `/canary/{token_id}` | Canary token endpoint |

---

## 🔐 Security & Ethical Use

CODE HUNTER PHANTOM is designed as a defensive cybersecurity learning and monitoring project.

- Configured for localhost operation.
- Uses dummy decoy resources.
- SSH authentication is rejected.
- Passwords are never stored.
- No attacker shell or command execution is provided.
- No unauthorized system access is intended.
- API credentials and private runtime files must remain excluded from version control.

**Important:** This project is a controlled research prototype, not a production-grade enterprise security system.

---

## 🚀 Future Development

Potential future improvements:

- MITRE ATT&CK technique mapping.
- Advanced behavioral anomaly detection.
- GeoIP-based threat visualization.
- Automated incident report generation.
- Email and desktop security alerts.
- Multi-sensor monitoring.
- Historical threat trend analysis.
- Advanced threat correlation.

---

## 👨‍💻 Project Information

**Project:** CODE HUNTER PHANTOM  
**Category:** Defensive Cybersecurity / Cyber Deception  
**Backend:** Python + FastAPI  
**Database:** SQLite  
**AI Integration:** Groq  
**Interface:** Cyber Command Center  

---

## ⭐ Support

If you find this project interesting, consider giving the repository a ⭐ on GitHub.

**CODE HUNTER PHANTOM**

*Detect threats. Capture signals. Understand attacks.* 👻
