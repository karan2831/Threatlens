from sqlalchemy import Column, String, Boolean, Float, DateTime, Integer, ForeignKey
from sqlalchemy.orm import relationship
from pydantic import BaseModel
from datetime import datetime
from typing import Optional
from db.database import Base

class ConnectorDB(Base):
    __tablename__ = "connectors"

    id = Column(String, primary_key=True, index=True)
    name = Column(String, index=True, nullable=False)
    type = Column(String, nullable=False)  # Windows, Syslog, Firewall, Cloud, EDR
    status = Column(String, nullable=False, default="Active") # Active, Disabled, Error
    is_enabled = Column(Boolean, default=True)
    description = Column(String, nullable=True)
    
    # Relationships
    health_metrics = relationship("ConnectorHealthDB", back_populates="connector", uselist=False, cascade="all, delete-orphan")

class ConnectorHealthDB(Base):
    __tablename__ = "connector_health"

    id = Column(String, primary_key=True, index=True)
    connector_id = Column(String, ForeignKey("connectors.id"), unique=True)
    last_heartbeat = Column(DateTime, default=datetime.utcnow)
    events_per_second = Column(Float, default=0.0)
    total_events_ingested = Column(Integer, default=0)
    latency_ms = Column(Float, default=0.0)

    connector = relationship("ConnectorDB", back_populates="health_metrics")

# Pydantic Schemas
class ConnectorHealthOut(BaseModel):
    last_heartbeat: datetime
    events_per_second: float
    total_events_ingested: int
    latency_ms: float

    class Config:
        from_attributes = True

class ConnectorOut(BaseModel):
    id: str
    name: str
    type: str
    status: str
    is_enabled: bool
    description: Optional[str]
    health_metrics: Optional[ConnectorHealthOut] = None

    class Config:
        from_attributes = True
