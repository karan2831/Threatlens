from pydantic import BaseModel, Field
from datetime import datetime
from typing import Optional, Literal

SeverityType = Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]

EventType = Literal[
    "failed_login",
    "brute_force_attempt",
    "privilege_escalation",
    "port_scan",
    "suspicious_process_execution",
    "ransomware_indicator",
    "unusual_outbound_traffic",
    "lateral_movement_attempt"
]

class TelemetryEvent(BaseModel):
    id: str = Field(..., description="Unique alphanumeric identifier for the security event")
    hostname: str = Field(..., description="Target server, container, or device host descriptor")
    source_ip: str = Field(..., description="Source IP address initiating the connection or event")
    destination_ip: Optional[str] = Field(None, description="Egress WAN or internal target IP address")
    username: Optional[str] = Field(None, description="Security principal or directory account trigger")
    event_type: EventType = Field(..., description="The classified category of SOC event")
    severity: SeverityType = Field(..., description="The computed operational alert severity")
    timestamp: str = Field(default_factory=lambda: datetime.utcnow().isoformat(), description="UTC timestamp of detection")
    status: Literal["New", "Review", "Escalated", "Resolved"] = Field("New", description="Lifecycle queue state")
    source_type: Literal["real", "simulated"] = Field(..., description="Indicates whether the event originates from real telemetry or a simulated source")
