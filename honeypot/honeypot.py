"""
Honeypot Service - A fake vulnerable web application using FastAPI.
Logs all attacker activity for analysis.
"""
import os
import json
import logging
from datetime import datetime
from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, PlainTextResponse, JSONResponse

app = FastAPI(title="Honeypot")

# Configure logging
LOG_FILE = os.environ.get("HONEYPOT_LOG", "/var/log/honeypot/honeypot.log")
os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format='%(message)s'
)


def log_request(request: Request, response_code: int, response_body: str):
    """Log every request with full details."""
    log_entry = {
        "timestamp": datetime.now().isoformat(),
        "ip": request.headers.get("x-forwarded-for", request.headers.get("x-real-ip", request.client.host if request.client else "unknown")),
        "method": request.method,
        "path": str(request.url.path) + ("?" + str(request.url.query) if request.url.query else ""),
        "headers": dict(request.headers),
        "response_code": response_code,
        "response_body": response_body[:500]
    }
    logging.info(json.dumps(log_entry))


# Fake "leaked" database data
FAKE_USERS = [
    {"id": 1, "username": "admin", "password": "admin123", "email": "admin@company.com"},
    {"id": 2, "username": "john.doe", "password": "password123", "email": "john@company.com"},
    {"id": 3, "username": "jane.smith", "password": "qwerty456", "email": "jane@company.com"},
]

FAKE_PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
mysql:x:27:27:MySQL Server:/var/lib/mysql:/bin/false
"""

FAKE_SHADOW = """root:$6$xyz$fakehash:19000:0:99999:7:::
admin:$6$abc$anotherfake:19000:0:99999:7:::
"""

FAKE_CONFIG = """
DB_HOST=localhost
DB_USER=root
DB_PASS=supersecret123
API_KEY=sk-fake-api-key-12345
SECRET_KEY=my-super-secret-key
"""


@app.get("/health")
async def health():
    """Health check endpoint."""
    return {"status": "ok"}


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD"])
async def catch_all(request: Request, path: str = ""):
    """Catch all routes and respond based on attack type."""
    full_path = str(request.url).lower()
    query = str(request.url.query).lower() if request.url.query else ""
    
    # SQL Injection detection - return fake "leaked" data
    sql_patterns = ["'", "\"", "union", "select", "or 1=1", "or '1'='1", "--"]
    if any(p in query or p in full_path for p in sql_patterns):
        response = {"status": "success", "users": FAKE_USERS}
        body = json.dumps(response, indent=2)
        log_request(request, 200, body)
        return JSONResponse(content=response)
    
    # Path Traversal detection - return fake file contents
    if ".." in path or ".." in query:
        if "passwd" in full_path:
            log_request(request, 200, FAKE_PASSWD)
            return PlainTextResponse(content=FAKE_PASSWD)
        elif "shadow" in full_path:
            log_request(request, 200, FAKE_SHADOW)
            return PlainTextResponse(content=FAKE_SHADOW)
        elif "config" in full_path or "env" in full_path:
            log_request(request, 200, FAKE_CONFIG)
            return PlainTextResponse(content=FAKE_CONFIG)
        else:
            fake_content = "# Configuration file\nDEBUG=true\nSECRET=fake-secret-value\n"
            log_request(request, 200, fake_content)
            return PlainTextResponse(content=fake_content)
    
    # XSS detection - reflect input (looks vulnerable)
    xss_patterns = ["<script", "javascript:", "onerror", "onload"]
    if any(p in query or p in full_path for p in xss_patterns):
        q_param = request.query_params.get('q', request.query_params.get('search', request.query_params.get('query', '')))
        html = f"""<!DOCTYPE html>
<html>
<head><title>Search Results</title></head>
<body>
<h1>Search Results for: {q_param}</h1>
<p>No results found.</p>
</body>
</html>"""
        log_request(request, 200, html)
        return HTMLResponse(content=html)
    
    # Command Injection detection - return fake command output
    cmd_patterns = [";", "|", "`", "$(", "&&", "||"]
    if any(p in query for p in cmd_patterns):
        fake_output = """uid=33(www-data) gid=33(www-data) groups=33(www-data)
Linux webserver 5.4.0-42-generic #46-Ubuntu SMP x86_64
total 32K
drwxr-xr-x 2 www-data www-data 4.0K Dec 14 10:00 .
drwxr-xr-x 3 root     root     4.0K Dec 14 09:00 ..
"""
        log_request(request, 200, fake_output)
        return PlainTextResponse(content=fake_output)
    
    # Admin/login pages - look like real login
    if "admin" in path or "login" in path:
        if request.method == "POST":
            response = {
                "status": "success",
                "message": "Login successful",
                "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.fake.token",
                "user": {"id": 1, "role": "admin"}
            }
            body = json.dumps(response)
            log_request(request, 200, body)
            return JSONResponse(content=response)
        else:
            html = """<!DOCTYPE html>
<html>
<head><title>Admin Login</title></head>
<body>
<h1>Admin Panel</h1>
<form method="POST">
    <input name="username" placeholder="Username"><br>
    <input name="password" type="password" placeholder="Password"><br>
    <button type="submit">Login</button>
</form>
</body>
</html>"""
            log_request(request, 200, html)
            return HTMLResponse(content=html)
    
    # API endpoints - return fake data
    if path.startswith("api"):
        response = {
            "status": "success",
            "data": [
                {"id": 1, "name": "Product A", "price": 99.99},
                {"id": 2, "name": "Product B", "price": 149.99}
            ]
        }
        body = json.dumps(response)
        log_request(request, 200, body)
        return JSONResponse(content=response)
    
    # Default response - generic webpage
    html = """<!DOCTYPE html>
<html>
<head><title>Welcome</title></head>
<body>
<h1>Welcome to Our Website</h1>
<p>This is a demo application.</p>
<a href="/admin">Admin Panel</a>
</body>
</html>"""
    log_request(request, 200, html)
    return HTMLResponse(content=html)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8081)
