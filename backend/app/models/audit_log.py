from sqlalchemy import Column, String, DateTime
from pydantic import BaseModel
from datetime import datetime
from db.database import Base

class AuditLogDB(Base):
    __tablename__ = "audit_logs"

    id = Column(String, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False)
    username = Column(String, index=True, nullable=False)
    action = Column(String, index=True, nullable=False)
    details = Column(String, nullable=True)

# Pydantic Schemas
class AuditLogOut(BaseModel):
    id: str
    timestamp: datetime
    username: str
    action: str
    details: str

    class Config:
        from_attributes = True

class AuditLogCreate(BaseModel):
    username: str
    action: str
    details: str
