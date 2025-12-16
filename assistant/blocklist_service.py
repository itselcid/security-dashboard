"""
Blocklist Service for managing blocked IPs and honeypot routing.
Manages two files:
- blocked_ips.conf: IPs that are completely blocked (deny)
- honeypot_ips.conf: IPs that are redirected to honeypot
"""
import os
import re
from typing import List

BLOCKLIST_FILE = os.environ.get("BLOCKLIST_FILE", "/var/log/nginx/blocked_ips.conf")
HONEYPOT_IPS_FILE = os.environ.get("HONEYPOT_IPS_FILE", "/var/log/nginx/honeypot_ips.conf")


class BlocklistService:
    def __init__(self, blocklist_file: str = None, honeypot_file: str = None):
        self.blocklist_file = blocklist_file or BLOCKLIST_FILE
        self.honeypot_file = honeypot_file or HONEYPOT_IPS_FILE
    
    def read_blocklist(self) -> List[str]:
        """Get current blocked IPs (completely denied)."""
        blocked_ips = []
        
        if not os.path.exists(self.blocklist_file):
            return blocked_ips
        
        try:
            with open(self.blocklist_file, 'r') as f:
                for line in f:
                    # Parse "deny x.x.x.x;" format
                    match = re.search(r'deny\s+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line)
                    if match:
                        blocked_ips.append(match.group(1))
        except Exception as e:
            print(f"Error reading blocklist: {e}")
        
        return blocked_ips
    
    def read_honeypot_ips(self) -> List[str]:
        """Get IPs currently being redirected to honeypot."""
        honeypot_ips = []
        
        if not os.path.exists(self.honeypot_file):
            return honeypot_ips
        
        try:
            with open(self.honeypot_file, 'r') as f:
                for line in f:
                    # Parse 'IP 1;' format (Geo module)
                    parts = line.strip().split(' ')
                    if len(parts) >= 2 and parts[1].startswith('1'):
                        honeypot_ips.append(parts[0])
        except Exception as e:
            print(f"Error reading honeypot IPs: {e}")
        
        return honeypot_ips
    
    def _validate_ip(self, ip: str) -> bool:
        """Validate IP format."""
        return bool(re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', ip))
    
    def add_ip(self, ip: str) -> bool:
        """Block an IP address completely (deny access)."""
        if not self._validate_ip(ip):
            return False
        
        # Check if already blocked
        current = self.read_blocklist()
        if ip in current:
            return True  # Already blocked
        
        # Remove from honeypot list if present
        self.remove_from_honeypot(ip)
        
        try:
            with open(self.blocklist_file, 'a') as f:
                f.write(f"deny {ip};\n")
            return True
        except Exception as e:
            print(f"Error adding IP to blocklist: {e}")
            return False
    
    def remove_ip(self, ip: str) -> bool:
        """Unblock an IP address."""
        current = self.read_blocklist()
        
        if ip not in current:
            return False  # Not in blocklist
        
        try:
            with open(self.blocklist_file, 'r') as f:
                lines = f.readlines()
            
            with open(self.blocklist_file, 'w') as f:
                for line in lines:
                    if f"deny {ip};" not in line:
                        f.write(line)
            
            return True
        except Exception as e:
            print(f"Error removing IP from blocklist: {e}")
            return False
    
    def add_to_honeypot(self, ip: str) -> bool:
        """Add IP to honeypot redirect list (attacker can still access honeypot)."""
        if not self._validate_ip(ip):
            return False
        
        # Check if already in honeypot list
        current = self.read_honeypot_ips()
        if ip in current:
            return True
        
        # Remove from blocklist if present (honeypot takes priority)
        self.remove_ip(ip)
        
        try:
            # Format: IP 1; (for Nginx geo module)
            with open(self.honeypot_file, 'a') as f:
                f.write(f"{ip} 1;\n")
            return True
        except Exception as e:
            print(f"Error adding IP to honeypot list: {e}")
            return False
    
    def remove_from_honeypot(self, ip: str) -> bool:
        """Remove IP from honeypot redirect list."""
        current = self.read_honeypot_ips()
        
        if ip not in current:
            return False
        
        try:
            with open(self.honeypot_file, 'r') as f:
                lines = f.readlines()
            
            with open(self.honeypot_file, 'w') as f:
                for line in lines:
                    # Check for both 'IP 1;' and 'if ($remote_addr = "IP")' formats
                    if f"{ip} 1;" not in line and f'$remote_addr = "{ip}"' not in line:
                        f.write(line)
            
            return True
        except Exception as e:
            print(f"Error removing IP from honeypot list: {e}")
            return False
    
    def get_all_attacker_ips(self) -> dict:
        """Get all attacker IPs with their status."""
        blocked = self.read_blocklist()
        honeypot = self.read_honeypot_ips()
        
        return {
            "blocked": blocked,
            "honeypot": honeypot,
            "total": len(blocked) + len(honeypot)
        }
