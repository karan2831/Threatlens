from sqlalchemy import Column, String, Float, DateTime, Integer, JSON, ForeignKey
from sqlalchemy.orm import relationship
from pydantic import BaseModel
from datetime import datetime
from typing import List, Optional, Dict, Any
from db.database import Base

class SimulationRunDB(Base):
    __tablename__ = "simulation_runs"

    id = Column(String, primary_key=True, index=True)
    scenario_name = Column(String, index=True, nullable=False)
    status = Column(String, default="Running") # Running, Completed, Failed
    start_time = Column(DateTime, default=datetime.utcnow)
    end_time = Column(DateTime, nullable=True)
    triggered_by = Column(String, nullable=False) # Analyst username

    results = relationship("SimulationResultDB", back_populates="run", uselist=False, cascade="all, delete-orphan")

class SimulationResultDB(Base):
    __tablename__ = "simulation_results"

    id = Column(String, primary_key=True, index=True)
    run_id = Column(String, ForeignKey("simulation_runs.id"), unique=True)
    time_to_detect_ms = Column(Float, nullable=True)
    alerts_generated = Column(Integer, default=0)
    incidents_created = Column(Integer, default=0)
    false_positives = Column(Integer, default=0)
    
    # Store JSON arrays for detailed validation evidence
    triggered_rules = Column(JSON, default=list) # List of rule IDs/Names
    mitre_techniques = Column(JSON, default=list) # List of T-Codes
    playbooks_executed = Column(JSON, default=list) # Names of SOAR plays fired

    run = relationship("SimulationRunDB", back_populates="results")

# Pydantic Schemas
class SimulationResultOut(BaseModel):
    time_to_detect_ms: Optional[float]
    alerts_generated: int
    incidents_created: int
    false_positives: int
    triggered_rules: List[str]
    mitre_techniques: List[str]
    playbooks_executed: List[str]

    class Config:
        from_attributes = True

class SimulationRunOut(BaseModel):
    id: str
    scenario_name: str
    status: str
    start_time: datetime
    end_time: Optional[datetime]
    triggered_by: str
    results: Optional[SimulationResultOut] = None

    class Config:
        from_attributes = True

class SimulationStartRequest(BaseModel):
    scenario_name: str
