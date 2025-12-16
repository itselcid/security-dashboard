
"""
Security Dashboard - FastAPI backend.
Shows attacks, honeypot logs, and manages blocklist.
Includes real-time honeypot session viewing.
"""
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel
import os
import json
import asyncio
from dataclasses import asdict

from context_builder import ContextBuilder
from blocklist_service import BlocklistService
from nginx_service import NginxService
from honeypot_service import HoneypotService

app = FastAPI(title="Security Dashboard")

# Track last read position for live streaming
last_log_position = {}

# Initialize services
context_builder = ContextBuilder()
blocklist_service = BlocklistService()
nginx_service = NginxService()
honeypot_service = HoneypotService()

HONEYPOT_LOG = os.environ.get("HONEYPOT_LOG", "/var/log/honeypot/honeypot.log")

# Mount static files
app.mount("/static", StaticFiles(directory="static"), name="static")


class BlockIPRequest(BaseModel):
    ip: str


@app.get("/")
async def serve_dashboard():
    """Serve the dashboard."""
    return FileResponse("static/index.html")


@app.get("/api/context")
async def get_context():
    """Get threat context for dashboard."""
    context = context_builder.get_threat_context()
    honeypot_stats = honeypot_service.get_honeypot_stats()
    return {**context, "honeypot": honeypot_stats}


@app.get("/api/attacks")
async def get_attacks():
    """Get recent attacks."""
    context = context_builder.get_threat_context()
    return {"attacks": context.get("recent_attacks", [])}


@app.get("/api/blocklist")
async def get_blocklist():
    """Get blocked IPs."""
    return {"blocked_ips": blocklist_service.read_blocklist()}


@app.post("/api/blocklist")
async def block_ip(request: BlockIPRequest):
    """Block an IP completely."""
    success = blocklist_service.add_ip(request.ip)
    if success:
        nginx_service.reload()
        return {"status": "blocked", "ip": request.ip}
    raise HTTPException(status_code=400, detail="Failed to block IP")


@app.delete("/api/blocklist/{ip}")
async def unblock_ip(ip: str):
    """Unblock an IP."""
    success = blocklist_service.remove_ip(ip)
    if success:
        nginx_service.reload()
        return {"status": "unblocked", "ip": ip}
    raise HTTPException(status_code=404, detail="IP not in blocklist")


@app.post("/api/honeypot-redirect")
async def redirect_to_honeypot(request: BlockIPRequest):
    """Redirect IP to honeypot."""
    success = blocklist_service.add_to_honeypot(request.ip)
    if success:
        nginx_service.reload()
        return {"status": "redirected", "ip": request.ip}
    raise HTTPException(status_code=400, detail="Failed to redirect")


@app.delete("/api/honeypot-redirect/{ip}")
async def remove_honeypot_redirect(ip: str):
    """Remove IP from honeypot redirect."""
    success = blocklist_service.remove_from_honeypot(ip)
    if success:
        nginx_service.reload()
        return {"status": "removed", "ip": ip}
    raise HTTPException(status_code=404, detail="IP not in honeypot list")


@app.get("/api/attacker-ips")
async def get_attacker_ips():
    """Get all attacker IPs."""
    return blocklist_service.get_all_attacker_ips()


@app.get("/api/honeypot")
async def get_honeypot_sessions():
    """Get honeypot sessions."""
    sessions = honeypot_service.get_attacker_sessions(24)
    return {
        "sessions": [
            {
                "ip": s.ip,
                "start_time": s.start_time,
                "end_time": s.end_time,
                "request_count": s.request_count
            }
            for s in sessions
        ]
    }


@app.get("/api/honeypot/logs/all")
async def get_all_honeypot_logs(hours: int = 24):
    """Get all honeypot logs for SOC analysts."""
    logs = honeypot_service.get_honeypot_logs(hours=hours)
    
    return {
        "logs": [
            {
                "timestamp": log.timestamp,
                "ip": log.ip,
                "method": log.method,
                "path": log.path,
                "response_code": log.response_code,
                "response_body": log.response_body[:300] if log.response_body else ""
            }
            for log in logs
        ],
        "total": len(logs),
        "hours": hours
    }


@app.get("/api/honeypot/{ip}")
async def get_honeypot_session(ip: str):
    """Get detailed honeypot session for an IP."""
    session = honeypot_service.get_session_for_ip(ip)
    if not session:
        raise HTTPException(status_code=404, detail="No session found")
    
    return {
        "ip": session.ip,
        "start_time": session.start_time,
        "end_time": session.end_time,
        "request_count": session.request_count,
        "requests": [
            {
                "timestamp": r.timestamp,
                "method": r.method,
                "path": r.path,
                "response_code": r.response_code
            }
            for r in session.requests
        ]
    }


@app.get("/api/health")
async def health():
    """Health check."""
    return {"status": "ok"}


@app.get("/api/honeypot/{ip}/live")
async def get_honeypot_live(ip: str):
    """Poll honeypot logs for a specific IP (Legacy/Fallback)."""
    # Simply return recent logs
    session = honeypot_service.get_session_for_ip(ip)
    if not session:
        return {"logs": []}
    return {"logs": [asdict(l) for l in session.requests]}
