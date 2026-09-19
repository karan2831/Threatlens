import uuid
from datetime import datetime
from sqlalchemy.orm import Session
from models.metrics import HealthSnapshotDB
from websocket.socket_manager import manager

class HealthService:
    """
    Evaluates and records the health of specific ThreatLens microservices.
    """
    @staticmethod
    def capture_health_snapshots(db: Session):
        timestamp = datetime.utcnow()
        
        # Mock checks for various subsystem boundaries
        services = [
            {"name": "database_postgres", "status": "healthy", "latency": 12.4, "connections": 5, "queue": 0},
            {"name": "websocket_relay", "status": "healthy", "latency": 2.1, "connections": len(manager.active_connections), "queue": 0},
            {"name": "connector_engine", "status": "healthy", "latency": 15.5, "connections": 0, "queue": 45},
            {"name": "detection_rules_engine", "status": "healthy", "latency": 45.2, "connections": 0, "queue": 12},
        ]
        
        for s in services:
            record = HealthSnapshotDB(
                id=str(uuid.uuid4()),
                timestamp=timestamp,
                service_name=s["name"],
                status=s["status"],
                latency_ms=s["latency"],
                active_connections=s["connections"],
                queue_size=s["queue"]
            )
            db.add(record)
        
        db.commit()

    @staticmethod
    def get_latest_health(db: Session):
        # Retrieve the most recent snapshot for each service
        snapshots = db.query(HealthSnapshotDB).order_by(HealthSnapshotDB.timestamp.desc()).limit(20).all()
        # Deduplicate to get only the absolute latest for each distinct service
        latest = {}
        for snap in snapshots:
            if snap.service_name not in latest:
                latest[snap.service_name] = snap
        return list(latest.values())
