import logging
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session

from models.alert import AlertDB
from models.investigation import EvidenceDB, TimelineItemResponse

logger = logging.getLogger("threatlens")

class AttackChainBuilder:
    @staticmethod
    def generate_timeline(db: Session, alert_db: AlertDB) -> List[Dict[str, Any]]:
        """
        Synthesizes a realistic attack chain timeline of security events leading up to the alert.
        """
        timeline = []
        base_time = alert_db.created_at

        title_lower = alert_db.title.lower()

        # Phase 1: Reconnaissance (Common to all attacks)
        timeline.append({
            "time": (base_time - timedelta(minutes=45)).isoformat().replace("T", " ")[:19],
            "icon": "search",
            "text": f"Reconnaissance: Port scan sweep originating from host IP {alert_db.source_ip}.",
            "type": "network"
        })

        # Phase 2: Initial Access & Exploitation
        if "brute force" in title_lower or "failed_login" in title_lower:
            timeline.append({
                "time": (base_time - timedelta(minutes=20)).isoformat().replace("T", " ")[:19],
                "icon": "key",
                "text": f"Credential Access: Dynamic password spray sequence targeted on SSH host daemon by account 'miller'.",
                "type": "auth"
            })
            timeline.append({
                "time": (base_time - timedelta(minutes=5)).isoformat().replace("T", " ")[:19],
                "icon": "shield-alert",
                "text": f"Execution: Multiple failed login thresholds exceeded. Elevated logging profile applied.",
                "type": "auth"
            })
        elif "mimikatz" in title_lower or "credential" in title_lower:
            timeline.append({
                "time": (base_time - timedelta(minutes=25)).isoformat().replace("T", " ")[:19],
                "icon": "shield-alert",
                "text": f"Execution: Interactive remote PowerShell session spawned by user 'chen'.",
                "type": "process"
            })
            timeline.append({
                "time": (base_time - timedelta(minutes=10)).isoformat().replace("T", " ")[:19],
                "icon": "activity",
                "text": f"Credential Access: LSASS process virtual memory dumped to disk via procdump parameters.",
                "type": "process"
            })
        elif "ransomware" in title_lower or "encrypt" in title_lower:
            timeline.append({
                "time": (base_time - timedelta(minutes=30)).isoformat().replace("T", " ")[:19],
                "icon": "shield-alert",
                "text": f"Execution: Executable 'encryptor.exe' loaded into system hook structure by user 'miller'.",
                "type": "process"
            })
            timeline.append({
                "time": (base_time - timedelta(minutes=15)).isoformat().replace("T", " ")[:19],
                "icon": "file-warning",
                "text": f"Impact: Volume encryption pattern detected in C:\\Users\\miller\\Documents directories.",
                "type": "process"
            })
        elif "beacon" in title_lower or "outbound" in title_lower:
            timeline.append({
                "time": (base_time - timedelta(minutes=35)).isoformat().replace("T", " ")[:19],
                "icon": "activity",
                "text": f"Execution: winlogon.exe process injection anomaly verified via system hooks.",
                "type": "process"
            })
            timeline.append({
                "time": (base_time - timedelta(minutes=18)).isoformat().replace("T", " ")[:19],
                "icon": "globe",
                "text": f"Command & Control: Outbound DNS request tunnel beacon connected to domain 'evil-control.com'.",
                "type": "network"
            })
        elif "privilege" in title_lower or "active directory" in title_lower:
            timeline.append({
                "time": (base_time - timedelta(minutes=28)).isoformat().replace("T", " ")[:19],
                "icon": "key",
                "text": f"Credential Access: Security group parameters altered by principal account 'petrov'.",
                "type": "auth"
            })
            timeline.append({
                "time": (base_time - timedelta(minutes=12)).isoformat().replace("T", " ")[:19],
                "icon": "user-plus",
                "text": f"Persistence: Target service principal user elevated to Domain Admins active group.",
                "type": "auth"
            })
        else:
            timeline.append({
                "time": (base_time - timedelta(minutes=15)).isoformat().replace("T", " ")[:19],
                "icon": "shield-alert",
                "text": f"Initial Intrusion: Executable anomalies logged by endpoint security agents.",
                "type": "process"
            })

        # Phase 3: Correlated SIEM Incident (Conclusion)
        timeline.append({
            "time": base_time.isoformat().replace("T", " ")[:19],
            "icon": "alert-triangle",
            "text": f"Detection: SIEM rule correlated successfully. Alarm raised for: {alert_db.title}.",
            "type": "alert"
        })

        return timeline

    @staticmethod
    def seed_evidence_for_investigation(db: Session, investigation_id: str, alert_db: AlertDB):
        """
        Extracts and seeds evidence items for a given investigation into the database.
        """
        try:
            base_time = alert_db.created_at
            title_lower = alert_db.title.lower()

            evidence_items = []

            # 1. IP Network evidence (Common)
            evidence_items.append(EvidenceDB(
                id=f"EVD-NET-{uuid_str()[:6]}",
                investigation_id=investigation_id,
                type="Network Packet",
                name=f"TCP Outbound Connection Profile",
                details=f"Remote Host: {alert_db.source_ip} | Target: 443 (HTTPS) | Volumetric egress: 154KB",
                timestamp=base_time - timedelta(minutes=18)
            ))

            # 2. Attack specific evidence
            if "mimikatz" in title_lower or "credential" in title_lower:
                evidence_items.append(EvidenceDB(
                    id=f"EVD-FILE-{uuid_str()[:6]}",
                    investigation_id=investigation_id,
                    type="File Hash",
                    name="mimikatz.exe",
                    details="SHA-256: d8ec8e0f1cb684c787a26f7a63d91cf3e63d3fb49d5c5cfc9b0e12d4d9c73ef2 | Detected: EDR Memory Hook",
                    timestamp=base_time - timedelta(minutes=10)
                ))
                evidence_items.append(EvidenceDB(
                    id=f"EVD-PROC-{uuid_str()[:6]}",
                    investigation_id=investigation_id,
                    type="Process Spawn",
                    name="powershell.exe",
                    details="Execution Arguments: -NoProfile -ExecutionPolicy Bypass -File DumpLsass.ps1",
                    timestamp=base_time - timedelta(minutes=25)
                ))
            elif "ransomware" in title_lower or "encrypt" in title_lower:
                evidence_items.append(EvidenceDB(
                    id=f"EVD-FILE-{uuid_str()[:6]}",
                    investigation_id=investigation_id,
                    type="File Hash",
                    name="encryptor.exe",
                    details="SHA-256: 41b12b25ac0fcf648a30fb7b28292c300f898393bc3eb61ab6d091219b165b4c | Volumetric write actions",
                    timestamp=base_time - timedelta(minutes=30)
                ))
                evidence_items.append(EvidenceDB(
                    id=f"EVD-FILE-{uuid_str()[:6]}",
                    investigation_id=investigation_id,
                    type="File Write",
                    name="C:\\Users\\miller\\Documents\\financials.xlsx.locked",
                    details="Encrypted and suffix modified. Entropy score: 7.99 (High cryptographic correlation)",
                    timestamp=base_time - timedelta(minutes=15)
                ))
            elif "privilege" in title_lower or "active directory" in title_lower:
                evidence_items.append(EvidenceDB(
                    id=f"EVD-AUTH-{uuid_str()[:6]}",
                    investigation_id=investigation_id,
                    type="Authorization Log",
                    name="Directory Service Group Change",
                    details="Principal: petrov | Target Group: Domain Admins | Severity: CRITICAL | Active Directory Domain Services hook",
                    timestamp=base_time - timedelta(minutes=28)
                ))
            elif "beacon" in title_lower or "outbound" in title_lower:
                evidence_items.append(EvidenceDB(
                    id=f"EVD-NET-{uuid_str()[:6]}",
                    investigation_id=investigation_id,
                    type="Network Profile",
                    name="winlogon.exe beacon tunnel",
                    details="Target Domain: evil-control.com | Jitter interval: 3000ms | Payload entropy: 7.85",
                    timestamp=base_time - timedelta(minutes=18)
                ))
            else:
                evidence_items.append(EvidenceDB(
                    id=f"EVD-FILE-{uuid_str()[:6]}",
                    investigation_id=investigation_id,
                    type="File Verification",
                    name="suspicious_payload.bin",
                    details="SHA-256: 1f0e4b85c3cd3ab98ef11b8577e3fb2bc92bcde588bcf3fe1b5592ecf64a108c",
                    timestamp=base_time - timedelta(minutes=15)
                ))

            # Persist Evidence items
            for item in evidence_items:
                exists = db.query(EvidenceDB).filter(EvidenceDB.id == item.id).first()
                if not exists:
                    db.add(item)
            db.commit()
            logger.info(f"Seeded {len(evidence_items)} evidence nodes for investigation {investigation_id}")
        except Exception as e:
            db.rollback()
            logger.error(f"Failed to seed evidence items for investigation: {e}")

def uuid_str() -> str:
    import uuid
    return str(uuid.uuid4()).replace("-", "")
