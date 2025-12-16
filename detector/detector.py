
import time, re, os, docker, requests


LOG_FILE = "/var/log/nginx/access.log"
HONEYPOT_IPS = "/var/log/nginx/honeypot_ips.conf"
WEBHOOK = os.environ.get("DISCORD_WEBHOOK")
docker_client = docker.from_env()
seen_ips = set()
alerted_ips = set()



THREATS = {
    "CMD_INJ": r"\$\(|`|\|\||&&|;\s",   # Shell special chars (safer)
    "SQL_INJ": r"UNION\s+SELECT|'\s*OR\s*|'\s*=\s*'",   # Specific SQLi patterns
    "TRAVERSAL": r"\.\./",              # Dot-dot-slash
    "XSS": r"<script|javascript:|onerror=|onload="           # HTML code tags
}

def alert(ip, threat, payload):
    if WEBHOOK and ip not in alerted_ips:
        alerted_ips.add(ip)
        requests.post(WEBHOOK, json={
            "content": f"**{threat}** detected from `{ip}`\n```{payload[:150]}```"
        })

def block(ip):
    if ip not in seen_ips:
        with open(HONEYPOT_IPS, 'a') as f: f.write(f"{ip} 1;\n")
        docker_client.containers.get("nginx_server").exec_run("nginx -s reload")
        seen_ips.add(ip)
        print(f"BLOCK: {ip}")

print(f" Compact Detector Active")
while not os.path.exists(LOG_FILE): time.sleep(1)
f = open(LOG_FILE, "r"); f.seek(0, 2)

while True:
    line = f.readline()
    if not line: time.sleep(0.1); continue
    
    for threat, pattern in THREATS.items():
        if re.search(pattern, line, re.IGNORECASE):
            parts = line.split(" ")
            block(parts[0])
            alert(parts[0], threat, line.strip())
            break
