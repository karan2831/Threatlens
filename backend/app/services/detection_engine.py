import json
import logging
import random
from datetime import datetime
import uuid
from typing import List, Dict, Any
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from models.telemetry import TelemetryEvent
from models.alert import AlertDB
from models.incident import IncidentDB
from models.asset import AssetDB
from websocket.socket_manager import manager
from services.threat_intel_service import ThreatIntelService

logger = logging.getLogger("threatlens")

class EventCorrelationMemory:
    def __init__(self, max_age_seconds: int = 15):
        self.events: List[TelemetryEvent] = []
        self.max_age_seconds = max_age_seconds

    def push(self, event: TelemetryEvent):
        self.events.append(event)
        self.cleanup()

    def cleanup(self):
        now = datetime.utcnow()
        # Keep only events newer than cutoff
        self.events = [
            e for e in self.events 
            if (now - datetime.fromisoformat(e.timestamp)).total_seconds() <= self.max_age_seconds
        ]

    def get_recent_auth_failures(self, username: str, source_ip: str) -> List[TelemetryEvent]:
        return [
            e for e in self.events
            if e.event_type in ["failed_login", "brute_force_attempt"]
            and (e.username == username or e.source_ip == source_ip)
        ]

    def get_recent_port_scans(self, source_ip: str) -> List[TelemetryEvent]:
        return [
            e for e in self.events
            if e.event_type == "port_scan" and e.source_ip == source_ip
        ]

    def get_recent_file_modifications(self, hostname: str) -> List[TelemetryEvent]:
        return [
            e for e in self.events
            if e.event_type == "ransomware_indicator" and e.hostname == hostname
        ]

correlation_memory = EventCorrelationMemory()
processed_stress_events = 0

def process_telemetry_packet(event: TelemetryEvent, db: Session, connector_id: str = None) -> Dict[str, Any]:
    """
    Core SIEM threat correlation rules engine running on the FastAPI backend server.
    Applies rules, persists triggered Alerts/Incidents to DB, and broadcasts enrichment data.
    """
    global processed_stress_events
    
    if connector_id == "stress_tester":
        processed_stress_events += 1
        if processed_stress_events % 100 == 0:
            logger.info(f"[STRESS] Processed {processed_stress_events} events")
    else:
        logger.info(f"[STAGE 4: DETECTION ENGINE RECEIVED] Received event id={event.id}, type={event.event_type}, host={event.hostname}, src={event.source_ip}")
    try:
        correlation_memory.push(event)

        rule_matched = None
        mitre_technique = None
        severity_score = 0

        event_type = event.event_type
        host = event.hostname
        user = event.username or "unknown"
        source_ip = event.source_ip
        dest_ip = event.destination_ip

        # 1. SSH / RDP Brute Force Login correlation
        if event_type == "failed_login":
            rule_matched = "SSH / RDP Authentication Spraying (Brute Force)"
            mitre_technique = "T1110 - Brute Force"
            severity_score = 78

        elif event_type == "brute_force_attempt":
            rule_matched = "Active Brute Force Password Spraying Sequence"
            mitre_technique = "T1110 - Brute Force"
            severity_score = 85

        # 2. Shadow Administrator Privilege Escalation
        elif event_type == "privilege_escalation":
            rule_matched = "Active Directory Security Group Manipulation"
            mitre_technique = "T1098 - Account Manipulation"
            severity_score = 96

        # 3. Horizontal Network Scan
        elif event_type == "port_scan":
            recent_probes = correlation_memory.get_recent_port_scans(source_ip)
            if len(recent_probes) >= 2:
                rule_matched = "Horizontal / Vertical Service Port Scanning Probe"
                mitre_technique = "T1046 - Network Service Discovery"
                severity_score = 54

        # 4. Obfuscated EDR Process Scrapes
        elif event_type == "suspicious_process_execution":
            rule_matched = "Suspicious Process Invocation (Mimikatz LSASS Dump)"
            mitre_technique = "T1003.001 - OS Credential Dumping: LSASS Memory"
            severity_score = 95

        # 5. Ransomware Mass File Modification
        elif event_type == "ransomware_indicator":
            rule_matched = "Rapid Volumetric File Encryption Anomaly (Ransomware)"
            mitre_technique = "T1486 - Data Encrypted for Impact"
            severity_score = 98

        # 6. Egress Outbound Socket Route
        elif event_type == "unusual_outbound_traffic":
            rule_matched = "Cobalt Strike Outbound WAN Beacon Traffic Route"
            mitre_technique = "T1071.001 - Application Layer Protocol: Web Protocols"
            severity_score = 82

        # 7. PSExec Lateral Sweep
        elif event_type == "lateral_movement_attempt":
            rule_matched = "Lateral Movement command propagation target IP: " + str(dest_ip)
            mitre_technique = "T1021.002 - Remote Services: SMB/Windows Admin Shares"
            severity_score = 88

        # If correlation triggers and severity score is high, persist alert/incident
        if rule_matched:
            logger.info(f"[STAGE 5: RULE MATCHED] Rule match: {rule_matched} | Technique: {mitre_technique} | Severity Score: {severity_score}")
            severity = "LOW"
            if severity_score >= 90:
                severity = "CRITICAL"
            elif severity_score >= 75:
                severity = "HIGH"
            elif severity_score >= 50:
                severity = "MEDIUM"

            created_at_dt = datetime.utcnow()

            # Retrieve rich threat intelligence context
            enrichment = ThreatIntelService.enrich_alert_context(
                alert_title=rule_matched,
                source_ip=source_ip,
                hostname=host,
                mitre_technique=mitre_technique
            )

            alert_id = None
            alert_db = None
            for attempt in range(3):
                try:
                    alert_id = f"ALT-{uuid.uuid4().hex[:12]}"
                    # 1. Create and Save Alert in DB with threat enrichment
                    alert_db = AlertDB(
                        id=alert_id,
                        title=rule_matched,
                        severity=severity,
                        mitre_technique=mitre_technique,
                        source_ip=source_ip,
                        hostname=host,
                        status="New",
                        created_at=created_at_dt,
                        reputation=enrichment["reputation"],
                        confidence=enrichment["confidence"],
                        malware_family=enrichment["malware_family"],
                        threat_source=enrichment["threat_source"],
                        country=enrichment["country"]
                    )
                    db.add(alert_db)
                    db.commit()
                    db.refresh(alert_db)
                    logger.info(f"[STAGE 6: ALERT PERSISTED] Alert persisted successfully: {alert_id}")
                    logger.info(f"SIEM Alert enriched and persisted in DB: {alert_id} - Severity: {severity}")
                    break
                except IntegrityError:
                    db.rollback()
                    if attempt == 2:
                        raise

            # 2. Update parent Asset risk score if it exists in assets table
            asset = db.query(AssetDB).filter(AssetDB.hostname == host).first()
            if asset:
                asset.risk_score = min(100, max(asset.risk_score, severity_score))
                db.commit()

            # 3. Create Incident case ticket in DB if it exceeds threshold (HIGH/CRITICAL, severity_score >= 75)
            incident_id = None
            if severity_score >= 75:
                for attempt in range(3):
                    try:
                        incident_id = f"INC-{uuid.uuid4().hex[:12]}"
                        timeline_items = [
                            {
                                "time": created_at_dt.isoformat().replace("T", " ").substring(0, 19) if hasattr("", "substring") else created_at_dt.isoformat().replace("T", " ")[:19],
                                "icon": "warning",
                                "text": f"Incident automatically generated by SIEM correlation Engine from Alert {alert_id}."
                            }
                        ]
                        incident_db = IncidentDB(
                            id=incident_id,
                            owner="Unassigned",
                            priority=severity,
                            status="New",
                            alert_ids=[alert_id],
                            timeline=timeline_items,
                            created_at=created_at_dt
                        )
                        db.add(incident_db)
                        db.commit()
                        db.refresh(incident_db)
                        logger.info(f"[STAGE 7: INCIDENT PERSISTED] Incident persisted successfully: {incident_id}")
                        logger.info(f"SIEM Incident case created in DB: {incident_id} - Priority: {severity}")
                        break
                    except IntegrityError:
                        db.rollback()
                        if attempt == 2:
                            raise

            # 3.5 Create Automated Investigation and Graph mapping
            if event.source_type == "simulated" and connector_id == "stress_tester":
                logger.info("[STRESS MODE] Investigation generation skipped")
            else:
                try:
                    from services.investigation_service import InvestigationService
                    InvestigationService.create_investigation_from_alert(db, alert_db, incident_id)
                except Exception as e:
                    logger.error(f"Failed to auto-create investigation for alert {alert_id}: {e}")

            # 4. Broadcast correlated alert event details to all WebSocket connections
            alert_payload = {
                "type": "CORRELATED_ALERT",
                "alert": {
                    "id": alert_db.id,
                    "timestamp": alert_db.created_at.isoformat(),
                    "title": alert_db.title,
                    "severity": alert_db.severity,
                    "status": alert_db.status,
                    "host": alert_db.hostname,
                    "ip": alert_db.source_ip,
                    "source": "SIEM-Correlation-Engine",
                    "mitre": alert_db.mitre_technique or "N/A",
                    "description": enrichment["description"],
                    "reputation": alert_db.reputation,
                    "confidence": alert_db.confidence,
                    "malware_family": alert_db.malware_family,
                    "threat_source": alert_db.threat_source,
                    "country": alert_db.country,
                    "correlatedEventIds": [event.id]
                },
                "incident_id": incident_id
            }

            # Send alert asynchronously
            asyncio = __import__("asyncio")
            try:
                loop = asyncio.get_running_loop()
                loop.create_task(manager.broadcast(json.dumps(alert_payload)))
                logger.info("[WS] Alert broadcast scheduled")
            except RuntimeError:
                logger.warning("[WS] No active event loop; skipping websocket broadcast")

            return {"triggered": True, "alert_id": alert_id, "incident_id": incident_id}

        return {"triggered": False}
    except Exception as e:
        logger.error(f"Error in detection engine processing: {e}", exc_info=True)
        raise
