"""
Context Builder for AI Security Assistant.
Gathers threat data and formats it for AI consumption.
"""
from typing import Dict, List, Any
from log_parser import LogParser
from blocklist_service import BlocklistService


class ContextBuilder:
    def __init__(self):
        self.log_parser = LogParser()
        self.blocklist_service = BlocklistService()
    
    def get_threat_context(self) -> Dict[str, Any]:
        """Gather recent attacks, stats, and blocklist."""
        recent_attacks = self.log_parser.get_recent_attacks(hours=24)
        stats = self.log_parser.get_stats()
        blocked_ips = self.blocklist_service.read_blocklist()
        
        return {
            "recent_attacks": recent_attacks,
            "stats": stats,
            "blocked_ips": blocked_ips,
            "total_attacks_24h": len(recent_attacks)
        }
    
    def format_for_ai(self, context: Dict[str, Any]) -> str:
        """Format context for Gemini prompt."""
        lines = []
        
        # Summary
        lines.append(f"SUMMARY: {context['total_attacks_24h']} attacks detected in the last 24 hours")
        lines.append("")
        
        # Stats by type
        if context['stats']:
            lines.append("ATTACK BREAKDOWN:")
            for threat_type, count in context['stats'].items():
                lines.append(f"  - {threat_type}: {count}")
            lines.append("")
        
        # Blocked IPs
        if context['blocked_ips']:
            lines.append(f"BLOCKED IPs ({len(context['blocked_ips'])}):")
            for ip in context['blocked_ips']:
                lines.append(f"  - {ip}")
            lines.append("")
        else:
            lines.append("BLOCKED IPs: None")
            lines.append("")
        
        # Recent attacks (last 10)
        if context['recent_attacks']:
            lines.append("RECENT ATTACKS (last 10):")
            for attack in context['recent_attacks'][:10]:
                lines.append(f"  - [{attack['timestamp']}] {attack['threat_type']} from {attack['ip']}: {attack['request_path'][:50]}")
        else:
            lines.append("RECENT ATTACKS: None detected")
        
        return "\n".join(lines)
