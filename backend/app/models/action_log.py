from sqlalchemy import Column, String, DateTime
from pydantic import BaseModel
from datetime import datetime
from db.database import Base

class ActionLogDB(Base):
    __tablename__ = "action_logs"

    id = Column(String, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False)
    username = Column(String, index=True, nullable=False)
    action_type = Column(String, index=True, nullable=False)
    target = Column(String, index=True, nullable=False)
    status = Column(String, index=True, nullable=False)
    details = Column(String, nullable=True)

# Pydantic Schemas
class ActionLogOut(BaseModel):
    id: str
    timestamp: datetime
    username: str
    action_type: str
    target: str
    status: str
    details: str

    class Config:
        from_attributes = True

class ActionLogCreate(BaseModel):
    action_type: str
    target: str
    status: str
    details: str = None
