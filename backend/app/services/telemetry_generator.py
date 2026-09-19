import random
import uuid
import asyncio
from datetime import datetime
from typing import Callable, Coroutine
from models.telemetry import TelemetryEvent, SeverityType, EventType

HOSTS = [
    {"hostname": "FINANCE-SRV-01", "ip": "10.0.12.15"},
    {"hostname": "HR-LAPTOP-17", "ip": "192.168.10.45"},
    {"hostname": "DB-NODE-02", "ip": "10.0.4.88"},
    {"hostname": "DC-PROD-01", "ip": "172.16.1.10"},
    {"hostname": "GATEWAY-FW", "ip": "10.0.1.1"},
    {"hostname": "API-PROXY-09", "ip": "10.0.2.14"}
]

THREAT_IPS = [
    "45.22.110.12",
    "185.190.140.22",
    "92.222.12.85",
    "141.98.10.155"
]

USERS = ["admin", "j.smith", "finance_user", "svc-temp-01", "root", "dev_api_service"]

EVENT_TYPES = [
    "failed_login",
    "brute_force_attempt",
    "privilege_escalation",
    "port_scan",
    "suspicious_process_execution",
    "ransomware_indicator",
    "unusual_outbound_traffic",
    "lateral_movement_attempt"
]

class TelemetryGenerator:
    @staticmethod
    def generate_event() -> TelemetryEvent:
        event_type = random.choice(EVENT_TYPES)
        host = random.choice(HOSTS)
        user = random.choice(USERS)
        
        event_id = f"EVT-{random.randint(100000, 999999)}"
        timestamp = datetime.utcnow().isoformat()
        
        # Base schema setup according to the event type matching realistic vectors
        source_ip = host["ip"]
        destination_ip = None
        severity: SeverityType = "LOW"
        username = user

        if event_type == "failed_login":
            source_ip = random.choice(THREAT_IPS)
            severity = random.choice(["LOW", "MEDIUM"])
            status = "New"
        elif event_type == "brute_force_attempt":
            source_ip = random.choice(THREAT_IPS)
            severity = "HIGH"
            status = "New"
        elif event_type == "privilege_escalation":
            severity = "CRITICAL"
            status = "New"
        elif event_type == "port_scan":
            source_ip = random.choice(THREAT_IPS)
            severity = "MEDIUM"
            status = "New"
        elif event_type == "suspicious_process_execution":
            severity = random.choice(["HIGH", "CRITICAL"])
            status = "New"
        elif event_type == "ransomware_indicator":
            severity = "CRITICAL"
            status = "New"
        elif event_type == "unusual_outbound_traffic":
            destination_ip = random.choice(THREAT_IPS)
            severity = "MEDIUM"
            status = "New"
        elif event_type == "lateral_movement_attempt":
            destination_ip = random.choice([h["ip"] for h in HOSTS if h["ip"] != host["ip"]])
            severity = "HIGH"
            status = "New"

        return TelemetryEvent(
            id=event_id,
            hostname=host["hostname"],
            source_ip=source_ip,
            destination_ip=destination_ip,
            username=username,
            event_type=event_type,
            severity=severity,
            timestamp=timestamp,
            status="New",
            source_type="simulated"
        )

    @classmethod
    async def start_streaming(cls, broadcast_fn: Callable[[str], Coroutine]):
        """Runs an infinite loop generating event logs every 2-5 seconds, persisting and correlating alerts."""
        from db.database import SessionLocal
        from services.detection_engine import process_telemetry_packet
        import json

        while True:
            # Emit event every 2 to 5 seconds
            await asyncio.sleep(random.uniform(2.0, 5.0))
            event = cls.generate_event()
            
            # Wrap raw telemetry event and broadcast it to subscribers
            raw_payload = {
                "type": "RAW_TELEMETRY",
                "event": event.model_dump()
            }
            await broadcast_fn(json.dumps(raw_payload))

            # Trigger core SIEM threat correlation rules on backend
            db = SessionLocal()
            try:
                process_telemetry_packet(event, db)
            except Exception as e:
                print(f"Error executing correlation rules for event: {e}")
            finally:
                db.close()
