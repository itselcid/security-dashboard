# Security Dashboard & Honeypot System

A Dockerized security monitoring system that detects web attacks in real-time, blocks malicious IPs, and dynamically redirects them to a high-interaction honeypot.

## Architecture

The system consists of 4 main components working in harmony:

1.  **Gatekeeper (Nginx)**: The entry point for all traffic. It checks incoming IPs against a dynamic blocklist (`honeypot_ips.conf`). Normal users are served the website; identified attackers are silently proxied to the Honeypot.
2.  **Guard (Detector)**: A Python service that tails the Nginx `access.log` in real-time. It uses regex patterns to detect threats (SQL Injection, XSS, Command Injection). When a threat is detected, it updates the blocklist and reloads Nginx.
3.  **Trap (Honeypot)**: A Python FastAPI application designed to look like a vulnerable backend. It records all attacker interactions and serves fake "success" responses (e.g., fake user databases) to keep the attacker engaged.
4.  **Control Center (Assistant)**: A Web Dashboard (FastAPI + React/Static) to monitor attacks, view the blocklist, and watch honeypot sessions live.

## Project Structure

Files marked with (ignored) are ignored by git (see `.gitignore`) but are created automatically or required for local setup.

### Core Configuration
- **`docker-compose.yml`**: Orchestrates all services (Nginx, Detector, Honeypot, Dashboard).
- **`.env`** (ignored): Environment variables (API keys, secrets). Needs to be created locally.

### Services
- **`nginx/`**
    - `default.conf`: Configures the reverse proxy and the generic "Normal" vs "Honeypot" routing logic.
- **`detector/`**
    - `detector.py`: The detection logic script. Reading the logs and managing the blocklist.
- **`honeypot/`**
    - `honeypot.py`: The fake vulnerable application.
- **`assistant/`**
    - `main.py`: Backend for the dashboard UI.
    - `blocklist_service.py`: Logic for reading/writing the IP blocklists.
    - `log_parser.py`: Parses raw logs for the UI.
- **`attacker/`**
    - `attacker.py`: A script to simulate attacks for testing purposes.
- **`reset_all.sh`**: Helper script to wipe logs and reset the system.
- **`verify_setup.sh`**: Helper script to automate system testing.

### Shared State (`shared_logs/`)
This directory is mounted as a volume across containers to verify traffic and rules.
- `access.log` (ignored): Nginx access logs (Read by Detector & Dashboard).
- `honeypot_ips.conf` (ignored): The dynamic list of bad IPs. Created/Updated by Detector.
- `error.log` (ignored): Nginx error logs.
- `honeypot/honeypot.log` (ignored): Logs from the honeypot service.

## Setup from Scratch

Since sensitive files and logs are ignored by Git, you must create them manually after cloning.

### 1. Clone the Repository
```bash
git clone <your-repo-url>
cd security-dashboard
```

### 2. Create the `.env` File
This file is ignored for security. Create it in the root directory:

```bash
touch .env
```

**Paste the following content into provided `.env`:**
```env
# Optional: Discord Webhook for alerts (leave empty if not used)
DISCORD_WEBHOOK=
# Optional: Gemini API Key for AI Analysis
GEMINI_API_KEY= planing to add AI feature
```

### 3. Create Required Directories & Logs
The system relies on shared log files to communicate. Create them manually:

```bash
# Create directory structure
mkdir -p shared_logs/honeypot

# Create empty configuration files (Vital for Nginx startup)
touch shared_logs/honeypot_ips.conf
touch shared_logs/blocked_ips.conf
touch shared_logs/access.log
touch shared_logs/error.log
```

### 4. Build and Run
Now that the structure is ready, start the containers:

```bash
docker compose up -d --build
```


## Testing & Verification

We have provided tools to help you verify the system works as intended.

### Option A: The "Magic Button" (Automated)
Run the verification script to automatically perform a full Reset -> Test -> Attack -> Verify cycle:

```bash
chmod +x verify_setup.sh
./verify_setup.sh
```
Look for **Green** checks in the output.

---

### Option B: Manual Testing & Observation

Follow these steps to visibly see the difference between a "Clean" user and a "Blocked" attacker.

#### 1. Reset the System
Start fresh to ensure you are not already blocked.
```bash
chmod +x reset_all.sh
./reset_all.sh
```

#### 2. The "Ref" (Normal User)
Open your browser or use `curl` to visit the site:
*   **Command**: `curl http://localhost/`
*   **Visual Result**: You will see the standard **"Welcome to nginx!"** page.
    *   *This means you are accessing the real, safe web server.*
*   **Dashboard Check**: Go to `http://localhost:8000/`. The "Blocked IPs" list should be **Empty**.

#### 3. The "Attack"
Simulate a malicious SQL Injection attack. This will trigger the Detector.
```bash
# We send a malicious 'UNION SELECT' query
curl "http://localhost/login?user=admin'%20OR%20'1'='1"
```
*   **Result**: You might see a huge JSON response or a generic error. The important part happens in the background: **The Detector has marked your IP.**

#### 4. The "Trap" (Blocked User)
Now, try to visit the homepage again (acting as the same user):
*   **Command**: `curl http://localhost/`
*   **Visual Result**: You will NO LONGER see "Welcome to nginx!".
    *   Instead, you will see: **"Welcome to Our Website"** (with an "Admin Panel" link).
    *   *Why?* Nginx is now silently proxying you to the **Honeypot**. It looks like a real site, but it's a trap.
*   **Dashboard Check**:
    *   Your IP (`172...` or `127...`) now appears in **Blocked IPs**.
    *   Refresh the Honeypot Logs on the dashboard to see your requests being tracked.

## How It Works (The Flow)

1.  **Traffic** hits **Nginx**.
2.  **Nginx** logs the request to `shared_logs/access.log`.
3.  **Detector** reads the log. If it finds a pattern like `UNION SELECT`:
    - Validates the IP.
    - Writes `IP 1;` to `shared_logs/honeypot_ips.conf`.
    - Reloads Nginx.
4.  **Next Request** from IPs in `honeypot_ips.conf` is sent to **Honeypot Service** (Port 8081) instead of the real site.
5.  **Honeypot** logs the specific attack vectors for analysis.
