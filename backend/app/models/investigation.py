from datetime import datetime
from typing import List, Dict, Any, Optional
from sqlalchemy import Column, String, DateTime, ForeignKey, JSON
from sqlalchemy.orm import relationship
from pydantic import BaseModel

from db.database import Base

class InvestigationDB(Base):
    __tablename__ = "investigations"

    id = Column(String, primary_key=True, index=True)
    title = Column(String, nullable=False)
    severity = Column(String, nullable=False) # CRITICAL, HIGH, MEDIUM, LOW
    status = Column(String, default="Active") # Active, Resolved, Suspended
    created_at = Column(DateTime, default=datetime.utcnow)

    # Relationships
    evidence = relationship("EvidenceDB", back_populates="investigation", cascade="all, delete-orphan")
    nodes = relationship("EntityNodeDB", back_populates="investigation", cascade="all, delete-orphan")
    relationships = relationship("EntityRelationshipDB", back_populates="investigation", cascade="all, delete-orphan")

class EvidenceDB(Base):
    __tablename__ = "evidence"

    id = Column(String, primary_key=True, index=True)
    investigation_id = Column(String, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    type = Column(String, nullable=False) # File, Process, Network, Auth
    name = Column(String, nullable=False)
    details = Column(String, nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow)

    # Back relation
    investigation = relationship("InvestigationDB", back_populates="evidence")

class EntityNodeDB(Base):
    __tablename__ = "entity_nodes"

    id = Column(String, primary_key=True, index=True)
    investigation_id = Column(String, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    type = Column(String, nullable=False) # User, Host, IP, Process, Domain, Alert, Incident
    label = Column(String, nullable=False)
    details = Column(JSON, nullable=True)

    # Back relation
    investigation = relationship("InvestigationDB", back_populates="nodes")

class EntityRelationshipDB(Base):
    __tablename__ = "entity_relationships"

    id = Column(String, primary_key=True, index=True)
    investigation_id = Column(String, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    source_id = Column(String, nullable=False)
    target_id = Column(String, nullable=False)
    type = Column(String, nullable=False) # USER_TO_HOST, HOST_TO_PROCESS, PROCESS_TO_IP, IP_TO_ALERT, ALERT_TO_INCIDENT

    # Back relation
    investigation = relationship("InvestigationDB", back_populates="relationships")

# Pydantic Schemas for API Serialization
class EvidenceOut(BaseModel):
    id: str
    investigation_id: str
    type: str
    name: str
    details: Optional[str] = None
    timestamp: datetime

    class Config:
        from_attributes = True

class EntityNodeOut(BaseModel):
    id: str
    type: str
    label: str
    details: Optional[Dict[str, Any]] = None

    class Config:
        from_attributes = True

class EntityRelationshipOut(BaseModel):
    id: str
    source_id: str
    target_id: str
    type: str

    class Config:
        from_attributes = True

class InvestigationOut(BaseModel):
    id: str
    title: str
    severity: str
    status: str
    created_at: datetime

    class Config:
        from_attributes = True

class GraphResponse(BaseModel):
    nodes: List[EntityNodeOut]
    relationships: List[EntityRelationshipOut]

class TimelineItemResponse(BaseModel):
    time: str
    icon: str
    text: str
    type: str # process, network, auth, alert
