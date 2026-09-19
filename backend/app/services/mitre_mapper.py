from typing import Dict, Any, Optional

MITRE_TECHNIQUE_MAP: Dict[str, Dict[str, Any]] = {
    "T1110": {
        "id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "description": "Adversaries may use brute force techniques to attempt access to accounts when passwords or keys are unknown.",
        "malware_family": "Hydra SSH / Medusa",
        "mitre_url": "https://attack.mitre.org/techniques/T1110/",
        "severity": "HIGH"
    },
    "T1486": {
        "id": "T1486",
        "name": "Data Encrypted for Impact",
        "tactic": "Impact",
        "description": "Adversaries may encrypt data on target systems or on large numbers of systems in a network to disrupt system availability.",
        "malware_family": "LockBit 3.0 / WannaCry",
        "mitre_url": "https://attack.mitre.org/techniques/T1486/",
        "severity": "CRITICAL"
    },
    "T1046": {
        "id": "T1046",
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "description": "Adversaries may attempt to get a listing of services running on target hosts to identify vulnerable entry points.",
        "malware_family": "Nmap Scanning Utility",
        "mitre_url": "https://attack.mitre.org/techniques/T1046/",
        "severity": "MEDIUM"
    },
    "T1098": {
        "id": "T1098",
        "name": "Account Manipulation",
        "tactic": "Persistence",
        "description": "Adversaries may manipulate accounts to maintain access or escalate privileges, such as modifying Active Directory groups.",
        "malware_family": "Active Directory Exploitation Tools",
        "mitre_url": "https://attack.mitre.org/techniques/T1098/",
        "severity": "CRITICAL"
    },
    "T1003.001": {
        "id": "T1003.001",
        "name": "OS Credential Dumping: LSASS Memory",
        "tactic": "Credential Access",
        "description": "Adversaries may attempt to dump credentials from the LSASS process memory to obtain plaintext credentials or password hashes.",
        "malware_family": "Mimikatz / ProcDump",
        "mitre_url": "https://attack.mitre.org/techniques/T1003/001/",
        "severity": "CRITICAL"
    },
    "T1071.001": {
        "id": "T1071.001",
        "name": "Application Layer Protocol: Web Protocols",
        "tactic": "Command and Control",
        "description": "Adversaries may communicate using application layer protocols associated with web traffic (HTTP/HTTPS) to avoid detection.",
        "malware_family": "Cobalt Strike Beacon",
        "mitre_url": "https://attack.mitre.org/techniques/T1071/001/",
        "severity": "HIGH"
    },
    "T1021.002": {
        "id": "T1021.002",
        "name": "Remote Services: SMB/Windows Admin Shares",
        "tactic": "Lateral Movement",
        "description": "Adversaries may use remote services to interact with systems, such as SMB/Windows admin shares to execute commands or copy malware.",
        "malware_family": "PSExec Lateral Engine",
        "mitre_url": "https://attack.mitre.org/techniques/T1021/002/",
        "severity": "HIGH"
    }
}

class MitreMapper:
    @staticmethod
    def get_details(technique_str: Optional[str]) -> Dict[str, Any]:
        """
        Extract details for a MITRE technique name or ID.
        Supports inputs like "T1110" or "T1110 - Brute Force".
        """
        if not technique_str:
            return {
                "id": "N/A",
                "name": "Unknown Technique",
                "tactic": "General Operations",
                "description": "No specific MITRE ATT&CK mapping is defined for this correlation rule.",
                "malware_family": "Generic Malware / Unknown",
                "mitre_url": "https://attack.mitre.org/",
                "severity": "MEDIUM"
            }

        # Normalize input (extract the technique ID like T1110)
        tech_id = technique_str.split(" - ")[0].strip().split(" ")[0].strip()
        
        if tech_id in MITRE_TECHNIQUE_MAP:
            return MITRE_TECHNIQUE_MAP[tech_id]
            
        # Partial match fallback
        for key, val in MITRE_TECHNIQUE_MAP.items():
            if key in tech_id or tech_id in key:
                return val

        return {
            "id": tech_id,
            "name": technique_str.split(" - ")[-1] if " - " in technique_str else "Custom SIEM Correlation technique",
            "tactic": "Lateral Movement" if "lateral" in technique_str.lower() else "Execution",
            "description": f"Standard adversary tactics aligned with technique ID {tech_id}.",
            "malware_family": "Generic Utility",
            "mitre_url": f"https://attack.mitre.org/techniques/{tech_id}/" if tech_id.startswith("T") else "https://attack.mitre.org/",
            "severity": "MEDIUM"
        }
