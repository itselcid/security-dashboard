"""
Log Parser for nginx access logs.
Extracts attack events using signatures from detector.
"""
import os
import re
from datetime import datetime, timedelta
from typing import Dict, List, Any

LOG_FILE = os.environ.get("LOG_FILE", "/var/log/nginx/access.log")

# Heuristic Threat Patterns (Matches detector.py)
THREAT_PATTERNS = {
    "CMD_INJECTION": [r"\$\(|`|\|\||&&|;\s"], 
    "SQL_INJECTION": [r"UNION\s+SELECT|'\s*OR\s*|'\s*=\s*'"],
    "PATH_TRAVERSAL": [r"\.\./"],
    "XSS_ATTACK": [r"<script|javascript:|onerror=|onload="]
}


class LogParser:
    def __init__(self, log_file: str = None):
        self.log_file = log_file or LOG_FILE
    
    def _parse_log_line(self, line: str) -> Dict[str, Any]:
        """Parse a single nginx log line."""
        # nginx combined log format:
        # IP - - [timestamp] "METHOD path HTTP/x.x" status size "referer" "user-agent"
        parts = line.split(" ")
        if len(parts) < 7:
            return None
        
        ip = parts[0]
        
        # Extract timestamp
        timestamp_match = re.search(r'\[([^\]]+)\]', line)
        timestamp = "unknown"
        if timestamp_match:
            try:
                # Convert 14/Dec/2025:19:00:11 +0000 to ISO format
                ts_str = timestamp_match.group(1)
                dt = datetime.strptime(ts_str.split(' ')[0], "%d/%b/%Y:%H:%M:%S")
                timestamp = dt.isoformat()
            except Exception:
                timestamp = "unknown"
        
        # Extract request path
        request_match = re.search(r'"([A-Z]+)\s+([^\s]+)', line)
        request_path = request_match.group(2) if request_match else "unknown"
        
        return {
            "ip": ip,
            "timestamp": timestamp,
            "request_path": request_path,
            "raw": line.strip()
        }
    
    def _detect_threat(self, line: str) -> str:
        """Detect threat type from log line."""
        for threat_type, patterns in THREAT_PATTERNS.items():
            for pattern in patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    return threat_type
        return None
    
    def get_recent_attacks(self, hours: int = 24) -> List[Dict[str, Any]]:
        """Parse attacks from access.log within the specified hours."""
        attacks = []
        
        if not os.path.exists(self.log_file):
            return attacks
        
        try:
            with open(self.log_file, 'r') as f:
                for line in f:
                    threat_type = self._detect_threat(line)
                    if threat_type:
                        parsed = self._parse_log_line(line)
                        if parsed:
                            attacks.append({
                                "timestamp": parsed["timestamp"],
                                "ip": parsed["ip"],
                                "threat_type": threat_type,
                                "request_path": parsed["request_path"]
                            })
        except Exception as e:
            print(f"Error reading log file: {e}")
        
        return attacks
    
    def get_stats(self) -> Dict[str, int]:
        """Count attacks by type."""
        attacks = self.get_recent_attacks()
        stats = {}
        
        for attack in attacks:
            threat_type = attack["threat_type"]
            stats[threat_type] = stats.get(threat_type, 0) + 1
        
        return stats
    
    def get_events_for_ip(self, ip: str) -> List[Dict[str, Any]]:
        """Get all events for a specific IP."""
        attacks = self.get_recent_attacks()
        return [a for a in attacks if a["ip"] == ip]
