from sqlalchemy import Column, String, Float, DateTime, Integer
from pydantic import BaseModel
from datetime import datetime
from typing import Optional
from db.database import Base

class SystemMetricDB(Base):
    __tablename__ = "system_metrics"

    id = Column(String, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    metric_name = Column(String, index=True) # e.g., 'cpu_usage', 'memory_usage', 'api_latency_ms', 'eps'
    metric_value = Column(Float, nullable=False)
    node_name = Column(String, default="threatlens-core-01")

class HealthSnapshotDB(Base):
    __tablename__ = "health_snapshots"

    id = Column(String, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    service_name = Column(String, index=True) # e.g., 'database', 'websocket_relay', 'connector_engine', 'ml_engine'
    status = Column(String) # 'healthy', 'degraded', 'down'
    latency_ms = Column(Float, nullable=True)
    active_connections = Column(Integer, default=0)
    queue_size = Column(Integer, default=0)

# Pydantic Schemas
class SystemMetricOut(BaseModel):
    timestamp: datetime
    metric_name: str
    metric_value: float
    node_name: str

    class Config:
        from_attributes = True

class HealthSnapshotOut(BaseModel):
    timestamp: datetime
    service_name: str
    status: str
    latency_ms: Optional[float]
    active_connections: int
    queue_size: int

    class Config:
        from_attributes = True
