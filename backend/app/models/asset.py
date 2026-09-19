from sqlalchemy import Column, String, Integer
from pydantic import BaseModel
from db.database import Base

class AssetDB(Base):
    __tablename__ = "assets"

    id = Column(String, primary_key=True, index=True)
    hostname = Column(String, nullable=False, unique=True)
    owner = Column(String, default="Unassigned")
    os = Column(String, nullable=False)
    risk_score = Column(Integer, default=0)
    status = Column(String, default="Online") # Online, Offline, Isolated

# Pydantic schemas for serialization
class AssetBase(BaseModel):
    hostname: str
    owner: str = "Unassigned"
    os: str
    risk_score: int = 0
    status: str = "Online"

class AssetCreate(AssetBase):
    id: str

class AssetOut(AssetBase):
    id: str

    class Config:
        from_attributes = True
