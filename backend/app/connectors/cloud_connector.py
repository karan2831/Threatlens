import uuid
from datetime import datetime
from connectors.collector_manager import CollectorManager

class CloudConnector:
    CONNECTOR_ID = "conn-cld-01"
    
    @staticmethod
    def initialize(db):
        CollectorManager.register_connector(
            db, 
            connector_id=CloudConnector.CONNECTOR_ID,
            name="CloudTrail IAM Log Connector",
            c_type="Cloud",
            desc="Collects AWS CloudTrail / Azure AD IAM authentication and configuration APIs."
        )

    @staticmethod
    def normalize_event(raw_event: dict) -> dict:
        return {
            "id": str(uuid.uuid4()),
            "hostname": "cloud-iam-service",
            "source_ip": raw_event.get("sourceIPAddress", "0.0.0.0"),
            "destination_ip": "cloud-api",
            "username": raw_event.get("userIdentity", {}).get("userName", "unknown_iam_user"),
            "event_type": "privilege_escalation",
            "severity": "HIGH",
            "timestamp": datetime.utcnow().isoformat(),
            "status": "New",
            "source_type": "real"
        }
