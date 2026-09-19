import uuid
import psutil
from datetime import datetime
from sqlalchemy.orm import Session
from models.metrics import SystemMetricDB

class MetricsService:
    """
    Captures exact OS-level metrics and SIEM pipeline throughput.
    """
    @staticmethod
    def capture_system_metrics(db: Session, eps: float = 0.0):
        timestamp = datetime.utcnow()
        
        # OS Level Metrics
        cpu = psutil.cpu_percent(interval=None)
        mem = psutil.virtual_memory().percent
        
        metrics = [
            {"name": "cpu_usage_percent", "value": cpu},
            {"name": "memory_usage_percent", "value": mem},
            {"name": "events_per_second", "value": eps},
            {"name": "active_investigations", "value": 3.0} # Mock metric for demo
        ]
        
        for m in metrics:
            record = SystemMetricDB(
                id=str(uuid.uuid4()),
                timestamp=timestamp,
                metric_name=m["name"],
                metric_value=m["value"]
            )
            db.add(record)
        
        db.commit()

    @staticmethod
    def get_recent_metrics(db: Session, limit: int = 100):
        return db.query(SystemMetricDB).order_by(SystemMetricDB.timestamp.desc()).limit(limit).all()
