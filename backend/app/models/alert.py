from sqlalchemy import Column, String, DateTime
from datetime import datetime
from pydantic import BaseModel
from typing import Optional, List
from db.database import Base

class AlertDB(Base):
    __tablename__ = "alerts"

    id = Column(String, primary_key=True, index=True)
    title = Column(String, nullable=False)
    severity = Column(String, nullable=False) # CRITICAL, HIGH, MEDIUM, LOW
    mitre_technique = Column(String, nullable=True)
    source_ip = Column(String, nullable=False)
    hostname = Column(String, nullable=False)
    status = Column(String, default="New") # New, Review, Escalated, Resolved
    created_at = Column(DateTime, default=datetime.utcnow)
    
    # Threat Intelligence Enrichment columns
    reputation = Column(String, nullable=True)
    confidence = Column(String, nullable=True)
    malware_family = Column(String, nullable=True)
    threat_source = Column(String, nullable=True)
    country = Column(String, nullable=True)

# Pydantic validation schemas for API serialization
class AlertBase(BaseModel):
    title: str
    severity: str
    mitre_technique: Optional[str] = None
    source_ip: str
    hostname: str
    status: str = "New"
    reputation: Optional[str] = None
    confidence: Optional[str] = None
    malware_family: Optional[str] = None
    threat_source: Optional[str] = None
    country: Optional[str] = None

class AlertCreate(AlertBase):
    id: str

class AlertOut(AlertBase):
    id: str
    created_at: datetime

    class Config:
        from_attributes = True

class AlertAssignRequest(BaseModel):
    analyst_name: str

class AlertResolveRequest(BaseModel):
    resolution_details: Optional[str] = None
