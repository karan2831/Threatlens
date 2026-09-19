import uuid
from datetime import datetime
from connectors.collector_manager import CollectorManager

class EDRConnector:
    CONNECTOR_ID = "conn-edr-01"
    
    @staticmethod
    def initialize(db):
        CollectorManager.register_connector(
            db, 
            connector_id=EDRConnector.CONNECTOR_ID,
            name="EDR Telemetry Sensor",
            c_type="EDR",
            desc="Ingests live EDR process trees, memory hooks, and agent signals."
        )

    @staticmethod
    def normalize_event(raw_event: dict) -> dict:
        return {
            "id": str(uuid.uuid4()),
            "hostname": raw_event.get(
                "hostname",
                "UNKNOWN-ENDPOINT"
            ),
            "source_ip": raw_event.get(
                "source_ip",
                "0.0.0.0"
            ),
            "destination_ip": "127.0.0.1",
            "username": raw_event.get(
                "username",
                "SYSTEM"
            ),
            "event_type":
                "suspicious_process_execution",
            "severity":
                "HIGH"
                if "powershell"
                in raw_event.get(
                    "command_line",
                    ""
                ).lower()
                else "MEDIUM",
            "timestamp":
                datetime.utcnow().isoformat(),
            "status": "New",
            "source_type": "real"
        }
