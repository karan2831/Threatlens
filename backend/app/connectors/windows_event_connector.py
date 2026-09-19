import random
import uuid
from datetime import datetime
from connectors.collector_manager import CollectorManager

class WindowsEventConnector:
    CONNECTOR_ID = "conn-win-01"
    
    @staticmethod
    def initialize(db):
        CollectorManager.register_connector(
            db, 
            connector_id=WindowsEventConnector.CONNECTOR_ID,
            name="Windows Event Forwarder",
            c_type="Windows",
            desc="Ingests Microsoft Windows Security Event Logs (EventID 4624, 4625, 4688, etc.) via WEF."
        )

    @staticmethod
    def normalize_event(raw_event: dict) -> dict:
        """Normalizes Windows EVTX JSON into the standard SIEM TelemetryEvent schema."""
        return {
            "id": str(uuid.uuid4()),
            "hostname": raw_event.get("Computer", "UNKNOWN-HOST"),
            "source_ip": raw_event.get("IpAddress", "0.0.0.0"),
            "destination_ip": "127.0.0.1",
            "username": raw_event.get("TargetUserName", "SYSTEM"),
            "event_type": WindowsEventConnector._map_event_id(raw_event.get("EventID")),
            "severity": "HIGH" if raw_event.get("EventID") in [4625, 4672, 1102] else "LOW",
            "timestamp": datetime.utcnow().isoformat(),
            "status": "New",
            "source_type": "real",
        }

    @staticmethod
    def _map_event_id(event_id: int) -> str:
        mapping = {
            4624: "unusual_outbound_traffic",
            4625: "failed_login",
            4688: "suspicious_process_execution",
            4672: "privilege_escalation"
        }
        return mapping.get(event_id, "unusual_outbound_traffic")
