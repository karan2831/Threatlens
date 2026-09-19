from sqlalchemy import Column, String, DateTime, JSON
from datetime import datetime
from pydantic import BaseModel
from typing import Optional, List, Dict, Any
from db.database import Base

class IncidentDB(Base):
    __tablename__ = "incidents"

    id = Column(String, primary_key=True, index=True)
    owner = Column(String, default="Unassigned")
    priority = Column(String, nullable=False) # CRITICAL, HIGH, MEDIUM, LOW
    status = Column(String, default="New") # New, In Review, Pending, Resolved, Escalated
    alert_ids = Column(JSON, default=list) # JSON List of alert IDs [ALT-101, ALT-102]
    timeline = Column(JSON, default=list) # List of audit actions [{time, icon, text}]
    created_at = Column(DateTime, default=datetime.utcnow)

# Pydantic serialization schemas
class IncidentTimelineItem(BaseModel):
    time: str
    icon: str
    text: str

class IncidentBase(BaseModel):
    owner: str = "Unassigned"
    priority: str
    status: str = "New"
    alert_ids: List[str] = []
    timeline: List[Dict[str, Any]] = []

class IncidentCreate(IncidentBase):
    id: str

class IncidentOut(IncidentBase):
    id: str
    created_at: datetime

    class Config:
        from_attributes = True

class IncidentStatusRequest(BaseModel):
    status: str
