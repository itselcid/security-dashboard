"""
Honeypot Service - Read and parse honeypot logs.
"""
import os
import json
from typing import List, Dict, Optional
from datetime import datetime, timedelta
from dataclasses import dataclass, asdict

HONEYPOT_LOG = os.environ.get("HONEYPOT_LOG", "/var/log/honeypot/honeypot.log")


@dataclass
class HoneypotLog:
    timestamp: str
    ip: str
    method: str
    path: str
    headers: dict
    body: str
    response_code: int
    response_body: str


@dataclass
class AttackerSession:
    ip: str
    start_time: str
    end_time: str
    request_count: int
    requests: List[HoneypotLog]
    ai_analysis: Optional[str] = None


class HoneypotService:
    def __init__(self, log_file: str = None):
        self.log_file = log_file or HONEYPOT_LOG
    
    def get_honeypot_logs(self, hours: int = 24) -> List[HoneypotLog]:
        """Get honeypot logs from the last N hours."""
        logs = []
        cutoff = datetime.now() - timedelta(hours=hours)
        
        if not os.path.exists(self.log_file):
            return logs
        
        try:
            with open(self.log_file, 'r') as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        data = json.loads(line)
                        log_time = datetime.fromisoformat(data['timestamp'])
                        if log_time >= cutoff:
                            logs.append(HoneypotLog(
                                timestamp=data['timestamp'],
                                ip=data['ip'],
                                method=data['method'],
                                path=data['path'],
                                headers=data.get('headers', {}),
                                body=data.get('body', ''),
                                response_code=data['response_code'],
                                response_body=data.get('response_body', '')
                            ))
                    except (json.JSONDecodeError, KeyError, ValueError):
                        continue
        except Exception as e:
            print(f"Error reading honeypot logs: {e}")
        
        return logs
    
    def get_attacker_sessions(self, hours: int = 24) -> List[AttackerSession]:
        """Group honeypot logs by attacker IP into sessions."""
        logs = self.get_honeypot_logs(hours)
        
        # Group by IP
        sessions_by_ip: Dict[str, List[HoneypotLog]] = {}
        for log in logs:
            if log.ip not in sessions_by_ip:
                sessions_by_ip[log.ip] = []
            sessions_by_ip[log.ip].append(log)
        
        # Create session objects
        sessions = []
        for ip, ip_logs in sessions_by_ip.items():
            # Sort by timestamp
            ip_logs.sort(key=lambda x: x.timestamp)
            
            sessions.append(AttackerSession(
                ip=ip,
                start_time=ip_logs[0].timestamp,
                end_time=ip_logs[-1].timestamp,
                request_count=len(ip_logs),
                requests=ip_logs
            ))
        
        # Sort by most recent activity
        sessions.sort(key=lambda x: x.end_time, reverse=True)
        return sessions
    
    def get_session_for_ip(self, ip: str, hours: int = 24) -> Optional[AttackerSession]:
        """Get detailed session for a specific IP."""
        sessions = self.get_attacker_sessions(hours)
        for session in sessions:
            if session.ip == ip:
                return session
        return None
    
    def get_session_summary(self, session: AttackerSession) -> str:
        """Create a text summary of a session for AI analysis."""
        lines = [f"Attacker Session: {session.ip}"]
        lines.append(f"Duration: {session.start_time} to {session.end_time}")
        lines.append(f"Total Requests: {session.request_count}")
        lines.append("\nRequest Log:")
        
        for req in session.requests:
            time_part = req.timestamp.split('T')[1][:8] if 'T' in req.timestamp else req.timestamp
            lines.append(f"[{time_part}] {req.method} {req.path}")
            if req.body:
                lines.append(f"    Body: {req.body[:100]}")
        
        return "\n".join(lines)
    
    def get_honeypot_stats(self) -> Dict:
        """Get summary statistics for honeypot activity."""
        sessions = self.get_attacker_sessions(24)
        logs = self.get_honeypot_logs(24)
        
        return {
            "total_sessions": len(sessions),
            "total_requests": len(logs),
            "unique_ips": len(sessions),
            "active_sessions": [
                {
                    "ip": s.ip,
                    "request_count": s.request_count,
                    "start_time": s.start_time,
                    "end_time": s.end_time
                }
                for s in sessions[:10]  # Top 10 most recent
            ]
        }
