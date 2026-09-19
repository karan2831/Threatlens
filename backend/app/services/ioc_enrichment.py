import hashlib
from typing import Dict, Any, List

# Seeded threat indicators with structured attributes
SEEDED_IPS: Dict[str, Dict[str, Any]] = {
    "185.190.140.22": {
        "ip": "185.190.140.22",
        "reputation": "Malicious",
        "risk_score": 95,
        "threat_category": "Command & Control (C2)",
        "malware_family": "Cobalt Strike Beacon",
        "confidence": "98%",
        "threat_source": "AbuseIPDB / CrowdStrike Threat Feeds",
        "country": "Russia",
        "country_code": "RU",
        "isp": "Petersburg Internet Network",
        "threat_actor": "APT29 (Cozy Bear)"
    },
    "198.51.100.45": {
        "ip": "198.51.100.45",
        "reputation": "Suspicious",
        "risk_score": 78,
        "threat_category": "Credential Access (SSH Brute Force)",
        "malware_family": "Hydra Brute-Forcer",
        "confidence": "90%",
        "threat_source": "AlienVault OTX",
        "country": "China",
        "country_code": "CN",
        "isp": "Chinanet Jiangsu Province Network",
        "threat_actor": "APT41 (Double Dragon)"
    },
    "203.0.113.110": {
        "ip": "203.0.113.110",
        "reputation": "Malicious",
        "risk_score": 98,
        "threat_category": "Host Encryption (Ransomware Delivery)",
        "malware_family": "LockBit 3.0 Encryptor",
        "confidence": "96%",
        "threat_source": "Spamhaus / Talos Intelligence",
        "country": "North Korea",
        "country_code": "KP",
        "isp": "Star Joint Venture Co.",
        "threat_actor": "Lazarus Group (APT38)"
    },
    "8.8.8.8": {
        "ip": "8.8.8.8",
        "reputation": "Clean",
        "risk_score": 0,
        "threat_category": "Safe Service (DNS)",
        "malware_family": "None",
        "confidence": "100%",
        "threat_source": "Google Public DNS",
        "country": "United States",
        "country_code": "US",
        "isp": "Google LLC",
        "threat_actor": "None"
    }
}

SEEDED_DOMAINS: Dict[str, Dict[str, Any]] = {
    "malicious-c2.com": {
        "domain": "malicious-c2.com",
        "reputation": "Malicious",
        "risk_score": 92,
        "threat_category": "Command & Control",
        "malware_family": "Cobalt Strike Beacon",
        "confidence": "95%",
        "threat_source": "UrlVoid / Mandiant Feeds",
        "country": "Netherlands",
        "country_code": "NL",
        "registrar": "Namecheap Inc.",
        "threat_actor": "APT29"
    },
    "ransomware-payload.ru": {
        "domain": "ransomware-payload.ru",
        "reputation": "Malicious",
        "risk_score": 99,
        "threat_category": "Malware Distribution",
        "malware_family": "LockBit 3.0",
        "confidence": "98%",
        "threat_source": "Palo Alto Unit 42",
        "country": "Russia",
        "country_code": "RU",
        "registrar": "REG.RU",
        "threat_actor": "LockBit Affiliate Group"
    },
    "exfil-dns-proxy.org": {
        "domain": "exfil-dns-proxy.org",
        "reputation": "Suspicious",
        "risk_score": 74,
        "threat_category": "Data Exfiltration",
        "malware_family": "DNS Tunneling Utility",
        "confidence": "85%",
        "threat_source": "AlienVault OTX",
        "country": "Germany",
        "country_code": "DE",
        "registrar": "Key-Systems GmbH",
        "threat_actor": "APT39"
    }
}

SEEDED_HASHES: Dict[str, Dict[str, Any]] = {
    "5c478a594892c2db5efcb81d6d8dc814f828a2a0eb52d43cb4d75d338a088924": {
        "hash": "5c478a594892c2db5efcb81d6d8dc814f828a2a0eb52d43cb4d75d338a088924",
        "reputation": "Malicious",
        "risk_score": 96,
        "threat_category": "OS Credential Dumping",
        "malware_family": "Mimikatz LSASS Dump Tool",
        "confidence": "99%",
        "threat_source": "VirusTotal / ESET Antivirus",
        "threat_actor": "Common Cybercrime Tool"
    },
    "8f36c84fef94c63cb32d8de163351cfcb82a8a89db52c43ab4a75e338a088f11": {
        "hash": "8f36c84fef94c63cb32d8de163351cfcb82a8a89db52c43ab4a75e338a088f11",
        "reputation": "Malicious",
        "risk_score": 100,
        "threat_category": "Host Encryption Anomaly",
        "malware_family": "LockBit 3.0 ransomware",
        "confidence": "99%",
        "threat_source": "VirusTotal / Kaspersky Labs",
        "threat_actor": "LockBit Devs"
    }
}

class IocEnricher:
    @staticmethod
    def inspect_ip(ip: str) -> Dict[str, Any]:
        """
        Lookup reputation and metadata for a specific IPv4 address.
        Uses a deterministic hash fallback for unseeded IPs to keep simulations highly realistic.
        """
        if ip in SEEDED_IPS:
            return SEEDED_IPS[ip]

        # Ignore local or loopback networks
        if ip.startswith("127.") or ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("172.16."):
            return {
                "ip": ip,
                "reputation": "Clean",
                "risk_score": 5,
                "threat_category": "Internal Intranet Network",
                "malware_family": "None",
                "confidence": "100%",
                "threat_source": "ThreatLens Internal White-lists",
                "country": "Local Corporate Network",
                "country_code": "LAN",
                "isp": "ThreatLens Core Network",
                "threat_actor": "None"
            }

        # Deterministic generation for realistic mock lookups
        hasher = hashlib.md5(ip.encode('utf-8'))
        digest = hasher.digest()
        score = int(digest[0] % 85) + 15 # Risk score between 15 and 99
        
        reputation = "Clean"
        if score >= 85:
            reputation = "Malicious"
        elif score >= 60:
            reputation = "Suspicious"

        countries = [
            ("United States", "US", "Amazon Web Services"),
            ("Russia", "RU", "Selectel PJSC"),
            ("China", "CN", "AliCloud Compute"),
            ("Germany", "DE", "Hetzner Online GmbH"),
            ("Netherlands", "NL", "Leaseweb Global B.V."),
            ("Ukraine", "UA", "Volia Broadband")
        ]
        country_choice = countries[digest[1] % len(countries)]
        
        threats = [
            ("Cryptomining Node", "XMRig Miner", "SentinelOne OTX"),
            ("Spam SMTP Relay", "Mirai Botnet Affiliate", "Spamhaus Blocklist"),
            ("Adware Server Proxy", "GootLoader Payload", "AlienVault Intel"),
            ("Port-Scanner Agent", "Network Scanning Tool", "Shodan Analytics")
        ]
        threat_choice = threats[digest[2] % len(threats)]

        return {
            "ip": ip,
            "reputation": reputation,
            "risk_score": score,
            "threat_category": threat_choice[0] if score >= 60 else "Uncorrelated Egress Node",
            "malware_family": threat_choice[1] if score >= 60 else "None",
            "confidence": f"{int(digest[3] % 30) + 70}%",
            "threat_source": threat_choice[2],
            "country": country_choice[0],
            "country_code": country_choice[1],
            "isp": country_choice[2],
            "threat_actor": "Fin7" if score >= 85 else "None"
        }

    @staticmethod
    def inspect_domain(domain: str) -> Dict[str, Any]:
        """Lookup metadata for a web domain."""
        if domain in SEEDED_DOMAINS:
            return SEEDED_DOMAINS[domain]

        # White-listed domains
        if domain.endswith(".google.com") or domain == "google.com" or domain.endswith(".github.com") or domain == "github.com":
            return {
                "domain": domain,
                "reputation": "Clean",
                "risk_score": 0,
                "threat_category": "Trusted Service Domain",
                "malware_family": "None",
                "confidence": "100%",
                "threat_source": "ThreatLens Internal White-lists",
                "country": "United States",
                "country_code": "US",
                "registrar": "MarkMonitor Inc.",
                "threat_actor": "None"
            }

        hasher = hashlib.md5(domain.encode('utf-8'))
        digest = hasher.digest()
        score = int(digest[0] % 80) + 15

        reputation = "Clean"
        if score >= 80:
            reputation = "Malicious"
        elif score >= 55:
            reputation = "Suspicious"

        countries = [
            ("United States", "US"),
            ("Germany", "DE"),
            ("Seychelles", "SC"),
            ("Panama", "PA")
        ]
        country_choice = countries[digest[1] % len(countries)]

        return {
            "domain": domain,
            "reputation": reputation,
            "risk_score": score,
            "threat_category": "Phishing Landing Portal" if score >= 75 else "Adware Gateway",
            "malware_family": "SocGholish Delivery Node" if score >= 75 else "None",
            "confidence": f"{int(digest[2] % 25) + 75}%",
            "threat_source": "UrlVoid Threat Index",
            "country": country_choice[0],
            "country_code": country_choice[1],
            "registrar": "WhoisPrivacy Corp",
            "threat_actor": "Unknown C2 Operator"
        }

    @staticmethod
    def inspect_hash(file_hash: str) -> Dict[str, Any]:
        """Lookup hash malware classification."""
        if file_hash in SEEDED_HASHES:
            return SEEDED_HASHES[file_hash]

        hasher = hashlib.md5(file_hash.encode('utf-8'))
        digest = hasher.digest()
        score = int(digest[0] % 75) + 20

        reputation = "Clean"
        if score >= 75:
            reputation = "Malicious"
        elif score >= 50:
            reputation = "Suspicious"

        return {
            "hash": file_hash,
            "reputation": reputation,
            "risk_score": score,
            "threat_category": "Obfuscated Downloader" if score >= 75 else "Unsigned Process Executable",
            "malware_family": "AgentTesla Loader" if score >= 75 else "None",
            "confidence": f"{int(digest[1] % 20) + 80}%",
            "threat_source": "VirusTotal Community Feeds",
            "threat_actor": "Adversary Sandbox Triage"
        }

    @staticmethod
    def get_all_iocs() -> List[Dict[str, Any]]:
        """Combine all seeded indicators into a clean list for the threat-intelligence dashboard interface."""
        all_iocs = []
        
        # Format IPs
        for ip, details in SEEDED_IPS.items():
            if details["reputation"] != "Clean":
                all_iocs.append({
                    "id": f"IOC-IP-{ip.replace('.', '-')}",
                    "type": "IPv4",
                    "value": ip,
                    "reputation": details["reputation"],
                    "risk_score": details["risk_score"],
                    "threat_category": details["threat_category"],
                    "malware_family": details["malware_family"],
                    "confidence": details["confidence"],
                    "threat_source": details["threat_source"],
                    "country": details["country"],
                    "status": "Active" if details["reputation"] == "Malicious" else "Monitored",
                    "updated_at": "2026-05-19 00:00:00"
                })

        # Format Domains
        for domain, details in SEEDED_DOMAINS.items():
            all_iocs.append({
                "id": f"IOC-DOM-{domain.replace('.', '-')}",
                "type": "Domain",
                "value": domain,
                "reputation": details["reputation"],
                "risk_score": details["risk_score"],
                "threat_category": details["threat_category"],
                "malware_family": details["malware_family"],
                "confidence": details["confidence"],
                "threat_source": details["threat_source"],
                "country": details["country"],
                "status": "Active" if details["reputation"] == "Malicious" else "Monitored",
                "updated_at": "2026-05-19 00:00:00"
            })

        # Format Hashes
        for file_hash, details in SEEDED_HASHES.items():
            all_iocs.append({
                "id": f"IOC-HASH-{file_hash[:10]}",
                "type": "SHA-256",
                "value": file_hash,
                "reputation": details["reputation"],
                "risk_score": details["risk_score"],
                "threat_category": details["threat_category"],
                "malware_family": details["malware_family"],
                "confidence": details["confidence"],
                "threat_source": details["threat_source"],
                "country": "Global Triage Sandbox",
                "status": "Active",
                "updated_at": "2026-05-19 00:00:00"
            })

        return all_iocs
