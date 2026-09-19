import uuid
from datetime import datetime
from connectors.collector_manager import CollectorManager

class FirewallConnector:
    CONNECTOR_ID = "conn-fw-01"
    
    @staticmethod
    def initialize(db):
        CollectorManager.register_connector(
            db, 
            connector_id=FirewallConnector.CONNECTOR_ID,
            name="Perimeter Firewall",
            c_type="Firewall",
            desc="Ingests network connection events and deny rules from pfSense/Palo Alto."
        )

    @staticmethod
    def normalize_event(raw_log: dict) -> dict:
        return {
            "id": str(uuid.uuid4()),
            "hostname": "FIREWALL",
            "source_ip": raw_log.get("src_ip", "0.0.0.0"),
            "destination_ip": raw_log.get("dst_ip", "0.0.0.0"),
            "username": "network",
            "event_type": "port_scan",
            "severity": "MEDIUM",
            "timestamp": datetime.utcnow().isoformat(),
            "status": "New",
            "source_type": "real"
        }
