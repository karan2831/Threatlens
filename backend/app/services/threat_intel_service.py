import logging
from typing import Dict, Any, List, Optional
from services.ioc_enrichment import IocEnricher
from services.mitre_mapper import MitreMapper

logger = logging.getLogger("threatlens")

# Hardcoded realistic enterprise CVE database
SEEDED_CVES: List[Dict[str, Any]] = [
    {
        "id": "CVE-2021-44228",
        "title": "Log4Shell RCE Anomaly",
        "severity": "CRITICAL",
        "base_score": 10.0,
        "mitre_technique": "T1190 - Exploit Public-Facing Application",
        "affected_product": "Apache Log4j Core 2.0-beta9 to 2.15.0",
        "description": "Apache Log4j2 JNDI features do not protect against adversary-controlled LDAP and other JNDI endpoints, enabling complete remote code execution.",
        "mitigated": True,
        "date_discovered": "2021-12-10"
    },
    {
        "id": "CVE-2024-3094",
        "title": "XZ Utils Compression Library Backdoor",
        "severity": "CRITICAL",
        "base_score": 10.0,
        "mitre_technique": "T1195.002 - Supply Chain Compromise: Compromise Software Dependencies",
        "affected_product": "XZ Utils versions 5.6.0 and 5.6.1",
        "description": "Malicious code injected in release tarballs intercepts the SSH daemon (sshd) authentication cycle, enabling remote backdoor access.",
        "mitigated": True,
        "date_discovered": "2024-03-29"
    },
    {
        "id": "CVE-2024-21626",
        "title": "runc Container Sandbox Breakout",
        "severity": "CRITICAL",
        "base_score": 8.6,
        "mitre_technique": "T1611 - Escape to Host",
        "affected_product": "runc through 1.1.11",
        "description": "An internal file descriptor leakage enables malicious containers to access the host directory structure and hijack host executable files.",
        "mitigated": True,
        "date_discovered": "2024-01-31"
    },
    {
        "id": "CVE-2024-23389",
        "title": "ConnectWise ScreenConnect Remote Auth Bypass",
        "severity": "CRITICAL",
        "base_score": 9.8,
        "mitre_technique": "T1190 - Exploit Public-Facing Application",
        "affected_product": "ConnectWise ScreenConnect 23.9.7 and prior",
        "description": "Authentication bypass vulnerability enables administrative session initiation and subsequent code execution on target instances.",
        "mitigated": False,
        "date_discovered": "2024-02-19"
    }
]

class ThreatIntelService:
    @staticmethod
    def enrich_alert_context(
        alert_title: str, 
        source_ip: str, 
        hostname: str, 
        mitre_technique: Optional[str]
    ) -> Dict[str, Any]:
        """
        Enrich a correlation alert with threat intelligence lookups.
        Resolves IP reputation details, country identification, confidence level,
        malware family categorization, and specific MITRE mapping tactics.
        """
        logger.info(f"Enriching alert target context: IP {source_ip}, Tech {mitre_technique}")
        
        # 1. Inspect IP Reputation details
        ip_enrichment = IocEnricher.inspect_ip(source_ip)
        
        # 2. Inspect MITRE technique details
        mitre_enrichment = MitreMapper.get_details(mitre_technique)
        
        # Determine fallback malware family and reputation category
        malware_family = ip_enrichment.get("malware_family")
        if not malware_family or malware_family == "None":
            malware_family = mitre_enrichment.get("malware_family", "Generic Security Tool")

        reputation = ip_enrichment.get("reputation", "Suspicious")
        confidence = ip_enrichment.get("confidence", "85%")
        threat_source = ip_enrichment.get("threat_source", "SIEM Dynamic Correlation Service")
        country = ip_enrichment.get("country", "Unknown Country")

        return {
            "reputation": reputation,
            "confidence": confidence,
            "malware_family": malware_family,
            "threat_source": threat_source,
            "country": country,
            "risk_score": ip_enrichment.get("risk_score", 50),
            "tactic": mitre_enrichment.get("tactic", "Execution"),
            "description": mitre_enrichment.get("description", alert_title),
            "mitre_url": mitre_enrichment.get("mitre_url", "https://attack.mitre.org/")
        }

    @staticmethod
    def get_cves() -> List[Dict[str, Any]]:
        """Fetch seeded high-profile CVE records."""
        return SEEDED_CVES

    @staticmethod
    def get_ip_reputation(ip: str) -> Dict[str, Any]:
        """Resolve specific IP reputation data directly."""
        return IocEnricher.inspect_ip(ip)
