import os
import sys
# Ensure absolute imports resolve correctly when Uvicorn is executed from the parent 'backend' directory
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import asyncio
import logging
from datetime import datetime
from typing import List, Optional
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Depends, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordRequestForm
from contextlib import asynccontextmanager
from sqlalchemy.orm import Session

from db.database import engine, Base, get_db, SessionLocal
from websocket.socket_manager import manager
from services.telemetry_generator import TelemetryGenerator

# Models
from models.alert import AlertDB, AlertOut, AlertAssignRequest, AlertResolveRequest
from models.incident import IncidentDB, IncidentOut, IncidentStatusRequest
from models.asset import AssetDB, AssetOut
from models.user import RoleDB, UserDB, UserOut, UserLogin, Token
from models.audit_log import AuditLogDB, AuditLogOut
from models.investigation import (
    InvestigationDB, EvidenceDB, EntityNodeDB, EntityRelationshipDB,
    InvestigationOut, EvidenceOut, GraphResponse, TimelineItemResponse
)
from models.action_log import ActionLogDB, ActionLogOut
from models.connector import ConnectorDB, ConnectorHealthDB, ConnectorOut
from models.simulation import SimulationRunDB, SimulationResultDB, SimulationRunOut, SimulationStartRequest
from models.metrics import SystemMetricDB, HealthSnapshotDB, SystemMetricOut, HealthSnapshotOut
from pydantic import BaseModel
import time
import uuid
import random

class StressTestRequest(BaseModel):
    events: int

# Services
from services.auth_service import AuthService, get_current_user, RoleGuard
from services.audit_service import AuditService
from services.threat_intel_service import ThreatIntelService
from services.ioc_enrichment import IocEnricher

# Initialize Logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("threatlens")

# Background streaming task reference
generator_task = None
monitor_task = None
suricata_task = None

def seed_database_if_empty(db: Session):
    """Seed baseline corporate roles, users, and network assets if database tables are empty."""
    # 1. Seed Roles
    if db.query(RoleDB).count() == 0:
        roles_to_seed = [
            RoleDB(id="role-analyst", name="SOC Analyst", description="SOC Security Analyst. Investigate alerts and resolve incidents."),
            RoleDB(id="role-lead", name="Team Lead", description="SOC Escalations Lead. Assign incidents and modify priorities."),
            RoleDB(id="role-admin", name="Admin", description="Full security operations control and system configuration access.")
        ]
        for role_data in roles_to_seed:
            db.add(role_data)
        db.commit()
        logger.info("Roles table seeded successfully.")

    # 2. Seed Users — always rehash passwords to ensure pbkdf2_sha256 compatibility
    analyst_role = db.query(RoleDB).filter(RoleDB.name == "SOC Analyst").first()
    lead_role = db.query(RoleDB).filter(RoleDB.name == "Team Lead").first()
    admin_role = db.query(RoleDB).filter(RoleDB.name == "Admin").first()

    seed_users = [
        {"id": "usr-101", "username": "petrov",  "password": "PetrovSecure2026!",    "role": admin_role},
        {"id": "usr-102", "username": "chen",    "password": "ChenLeadTriage2026!",  "role": lead_role},
        {"id": "usr-103", "username": "miller",  "password": "MillerAnalyst2026!",   "role": analyst_role},
    ]

    migrated = 0
    for u in seed_users:
        existing = db.query(UserDB).filter(UserDB.username == u["username"]).first()
        if existing is None:
            new_hash = AuthService.get_password_hash(u["password"])
            db.add(UserDB(
                id=u["id"],
                username=u["username"],
                hashed_password=new_hash,
                role_id=u["role"].id,
                is_active=True
            ))
            logger.info(f"Seeded new user: {u['username']}")
        else:
            if AuthService.needs_rehash(existing.hashed_password):
                existing.hashed_password = AuthService.get_password_hash(u["password"])
                migrated += 1

    db.commit()
    logger.info(f"Password migration completed for {migrated} users")

    # 3. Seed Assets
    if db.query(AssetDB).count() == 0:
        assets_to_seed = [
            {"id": "AST-101", "hostname": "FINANCE-SRV-01", "owner": "finance_user", "os": "Windows Server 2022", "risk_score": 12, "status": "Online"},
            {"id": "AST-102", "hostname": "HR-LAPTOP-17", "owner": "j.smith", "os": "Windows 11 Pro", "risk_score": 0, "status": "Online"},
            {"id": "AST-103", "hostname": "DB-NODE-02", "owner": "admin", "os": "Ubuntu 22.04 LTS", "risk_score": 45, "status": "Online"},
            {"id": "AST-104", "hostname": "DC-PROD-01", "owner": "root", "os": "Windows Server 2019", "risk_score": 5, "status": "Online"},
            {"id": "AST-105", "hostname": "GATEWAY-FW", "owner": "admin", "os": "pfSense Core OS", "risk_score": 0, "status": "Online"},
            {"id": "AST-106", "hostname": "API-PROXY-09", "owner": "dev_api_service", "os": "Rocky Linux 9", "risk_score": 18, "status": "Online"}
        ]
        for asset_data in assets_to_seed:
            db.add(AssetDB(**asset_data))
        db.commit()
        logger.info("Assets table seeded successfully with baseline network inventory.")

    # 4. Seed Connectors
    if db.query(ConnectorDB).count() == 0:
        from connectors.windows_event_connector import WindowsEventConnector
        from connectors.syslog_connector import SyslogConnector
        from connectors.firewall_connector import FirewallConnector
        from connectors.cloud_connector import CloudConnector
        from connectors.edr_connector import EDRConnector
        
        WindowsEventConnector.initialize(db)
        SyslogConnector.initialize(db)
        FirewallConnector.initialize(db)
        CloudConnector.initialize(db)
        EDRConnector.initialize(db)
        logger.info("Data Connectors initialized successfully.")

@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Database migrations managed through Alembic, but executing create_all for local test...")
    Base.metadata.create_all(bind=engine)
    
    db = SessionLocal()
    try:
        seed_database_if_empty(db)
    finally:
        db.close()

    global generator_task, monitor_task, worker_tasks, suricata_task
    
    from services.event_queue import worker
    logger.info("Starting 20 event queue workers...")
    worker_tasks = [asyncio.create_task(worker()) for _ in range(20)]
    
    # Initialize simulated telemetry generator based on environment flag
    if os.getenv("ENABLE_SIMULATED_TELEMETRY", "false").lower() == "true":
        logger.info("Simulated telemetry enabled")
        generator_task = asyncio.create_task(
            TelemetryGenerator.start_streaming(manager.broadcast)
        )
    else:
        logger.info("Simulated telemetry disabled")
        generator_task = None
    
    from services.system_monitor import SystemMonitor
    logger.info("Initializing SIEM Observability Monitor...")
    monitor_task = asyncio.create_task(SystemMonitor.start_monitoring())
    
    from connectors.syslog_connector import SyslogConnector
    logger.info("Starting UDP Syslog Listener...")
    await SyslogConnector.start_listener()
    
    suricata_eve_path = os.getenv("SURICATA_EVE_PATH")
    if suricata_eve_path:
        from connectors.suricata_connector import SuricataConnector
        logger.info(f"Starting Suricata EVE JSON ingestion from {suricata_eve_path}...")
        suricata_task = asyncio.create_task(
            SuricataConnector.tail_eve_file(suricata_eve_path)
        )
    else:
        logger.info("Suricata EVE ingestion disabled (SURICATA_EVE_PATH not set)")
        suricata_task = None
    
    yield
    # Shutdown actions: cancel tasks
    if generator_task:
        logger.info("Stopping telemetry stream task...")
        generator_task.cancel()
        try:
            await generator_task
        except asyncio.CancelledError:
            pass
            
    if monitor_task:
        logger.info("Stopping observability monitor...")
        monitor_task.cancel()
        try:
            await monitor_task
        except asyncio.CancelledError:
            pass
            
    if 'worker_tasks' in globals():
        logger.info("Stopping event queue workers...")
        for t in worker_tasks:
            t.cancel()

    if suricata_task:
        logger.info("Stopping Suricata EVE ingestion...")
        suricata_task.cancel()
        try:
            await suricata_task
        except asyncio.CancelledError:
            pass

    from connectors.syslog_connector import SyslogConnector
    logger.info("Stopping UDP Syslog Listener...")
    SyslogConnector.stop_listener()

app = FastAPI(
    title="ThreatLens SOC Platform Ingestion Backend",
    version="1.0.0",
    lifespan=lifespan
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://localhost:3001",
        "http://127.0.0.1:3000",
        "http://127.0.0.1:3001",
        # Network interface access (Windows host-only / LAN)
        "http://192.168.197.1:3000",
        "http://192.168.197.1:3001",
        "https://your-domain.com"
    ],
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1|192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+)(:\d+)?$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
def read_root():
    return {
        "status": "healthy",
        "service": "ThreatLens Live Telemetry Backend",
        "active_sockets": len(manager.active_connections)
    }

@app.get("/health")
def health():
    from services.event_queue import metrics
    return {
        "status":"ok",
        "queue_depth": metrics["queue_depth"],
        "processed_events": metrics["processed_events"],
        "dropped_events": metrics["dropped_events"],
        "syslog_listener":"active"
    }

# ----------------- TELEMETRY WEBSOCKET -----------------

@app.websocket("/ws/telemetry")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            # Maintain connection heartbeat, listening for incoming messages
            data = await websocket.receive_text()
            logger.info(f"Received from socket: {data}")
    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception as e:
        logger.error(f"WebSocket anomaly caught: {e}")
        manager.disconnect(websocket)

# ----------------- AUTHENTICATION ENDPOINTS -----------------

@app.post("/auth/login", response_model=Token)
def login_access_token(form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    """Authenticate user with credentials, generate a JWT, and log a Successful Login audit log."""
    user = db.query(UserDB).filter(UserDB.username == form_data.username).first()
    if not user or not AuthService.verify_password(form_data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not user.is_active:
        raise HTTPException(status_code=403, detail="Deactivated security account")

    access_token = AuthService.create_access_token(
        data={"sub": user.username, "role": user.role.name}
    )
    
    # Audit log login activity
    AuditService.log_action(
        db=db,
        username=user.username,
        action="Login Activity",
        details=f"Successful user login. Session token issued for role: {user.role.name}."
    )

    return {
        "access_token": access_token,
        "token_type": "bearer",
        "role": user.role.name,
        "username": user.username
    }

@app.post("/auth/login-json", response_model=Token)
def login_access_token_json(payload: UserLogin, db: Session = Depends(get_db)):
    """Alternate JSON login endpoint for modern client convenience."""
    user = db.query(UserDB).filter(UserDB.username == payload.username).first()
    if not user or not AuthService.verify_password(payload.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not user.is_active:
        raise HTTPException(status_code=403, detail="Deactivated security account")

    access_token = AuthService.create_access_token(
        data={"sub": user.username, "role": user.role.name}
    )
    
    # Audit log login activity
    AuditService.log_action(
        db=db,
        username=user.username,
        action="Login Activity",
        details=f"Successful JSON API user login. Session token issued for role: {user.role.name}."
    )

    return {
        "access_token": access_token,
        "token_type": "bearer",
        "role": user.role.name,
        "username": user.username
    }

@app.get("/auth/me", response_model=UserOut)
def read_users_me(current_user: UserDB = Depends(get_current_user)):
    """Fetch profile data for the currently authenticated security operator."""
    return UserOut(
        id=current_user.id,
        username=current_user.username,
        role_name=current_user.role.name,
        is_active=current_user.is_active
    )

# ----------------- SECURITY ALERTS APIs -----------------

@app.get("/alerts", response_model=List[AlertOut])
def get_alerts(
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["SOC Analyst", "Team Lead", "Admin"]))
):
    """Fetch security alerts (accessible to Analysts, Team Leads, and Admins)."""
    return db.query(AlertDB).order_by(AlertDB.created_at.desc()).all()

@app.post("/alerts/{id}/assign")
def assign_alert(
    id: str,
    payload: AlertAssignRequest,
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["Team Lead", "Admin"]))
):
    """Assign alert or associated incident to an analyst (restricted to Team Lead and Admin)."""
    alert = db.query(AlertDB).filter(AlertDB.id == id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    
    alert.status = "Review"
    
    # Cascade assignee to associated Incident case containing this alert
    incidents = db.query(IncidentDB).all()
    cascade_count = 0
    for inc in incidents:
        if alert.id in (inc.alert_ids or []):
            inc.owner = payload.analyst_name
            inc.status = "In Review"
            new_timeline = list(inc.timeline or [])
            new_timeline.append({
                "time": datetime.utcnow().isoformat()[:19].replace("T", " "),
                "icon": "person",
                "text": f"Incident assigned to analyst: {payload.analyst_name} via Alert assignment by {current_user.username}"
            })
            inc.timeline = new_timeline
            cascade_count += 1

    # Log to persistent audit log
    AuditService.log_action(
        db=db,
        username=current_user.username,
        action="Incident Assignment",
        details=f"Assigned alert {id} to analyst '{payload.analyst_name}'. Cascaded assignment to {cascade_count} correlated incident case(s)."
    )

    db.commit()
    return {"status": "success", "message": f"Alert {id} assigned to {payload.analyst_name} successfully"}

@app.post("/alerts/{id}/resolve")
def resolve_alert(
    id: str,
    payload: AlertResolveRequest,
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["SOC Analyst", "Team Lead", "Admin"]))
):
    """Resolve alert and associated SIEM incidents (accessible to Analysts, Team Leads, and Admins)."""
    alert = db.query(AlertDB).filter(AlertDB.id == id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    
    alert.status = "Resolved"
    
    # Cascade status resolution to associated Incidents containing this alert
    incidents = db.query(IncidentDB).all()
    cascade_count = 0
    for inc in incidents:
        if alert.id in (inc.alert_ids or []):
            inc.status = "Resolved"
            new_timeline = list(inc.timeline or [])
            new_timeline.append({
                "time": datetime.utcnow().isoformat()[:19].replace("T", " "),
                "icon": "check_circle",
                "text": f"Incident resolved via Alert resolution by {current_user.username}. Reason: {payload.resolution_details or 'Resolved via API triage workflow'}"
            })
            inc.timeline = new_timeline
            cascade_count += 1

    # Log to persistent audit log
    AuditService.log_action(
        db=db,
        username=current_user.username,
        action="Alert Resolution",
        details=f"Resolved alert {id}. Details: {payload.resolution_details or 'None provided.'} Cascaded resolution to {cascade_count} correlated incident case(s)."
    )

    db.commit()
    return {"status": "success", "message": f"Alert {id} marked as Resolved"}

# ----------------- INCIDENT CASES APIs -----------------

@app.get("/incidents", response_model=List[IncidentOut])
def get_incidents(
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["SOC Analyst", "Team Lead", "Admin"]))
):
    """Fetch incident cases generated by high-severity alerts (Analysts, Team Leads, and Admins)."""
    return db.query(IncidentDB).order_by(IncidentDB.created_at.desc()).all()

@app.post("/incidents/{id}/status")
def update_incident_status(
    id: str,
    payload: IncidentStatusRequest,
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["Team Lead", "Admin"]))
):
    """Update lifecyle status / modify priority of a security incident case ticket (Team Lead and Admin)."""
    incident = db.query(IncidentDB).filter(IncidentDB.id == id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident case not found")
    
    old_status = incident.status
    incident.status = payload.status
    
    new_timeline = list(incident.timeline or [])
    new_timeline.append({
        "time": datetime.utcnow().isoformat()[:19].replace("T", " "),
        "icon": "info",
        "text": f"Incident lifecycle status updated to: {payload.status} by {current_user.username}"
    })
    incident.timeline = new_timeline
    
    # Log to persistent audit log
    AuditService.log_action(
        db=db,
        username=current_user.username,
        action="Incident Priority/Status Edit",
        details=f"Modified status of incident case {id} from '{old_status}' to '{payload.status}'."
    )

    db.commit()
    return {"status": "success", "message": f"Incident {id} status updated to {payload.status}"}

# ----------------- INVENTORY ASSETS APIs -----------------

@app.get("/assets", response_model=List[AssetOut])
def get_assets(
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["SOC Analyst", "Team Lead", "Admin"]))
):
    """Query baseline assets database inventory (Analysts, Team Leads, and Admins)."""
    return db.query(AssetDB).order_by(AssetDB.risk_score.desc()).all()

# ----------------- SYSTEM AUDIT & SETTINGS APIs (ADMIN ONLY) -----------------

@app.get("/system/audit-logs", response_model=List[AuditLogOut])
def get_system_audit_logs(
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["Admin"]))
):
    """Retrieve persistent operational audit traces (restricted to Admin role)."""
    return db.query(AuditLogDB).order_by(AuditLogDB.timestamp.desc()).all()

@app.post("/system/config-logs")
def add_config_log(
    setting_name: str,
    setting_value: str,
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["Admin"]))
):
    """Log manual configuration parameters changes (restricted to Admin role)."""
    # Save settings change to persistent audit log
    AuditService.log_action(
        db=db,
        username=current_user.username,
        action="Settings Modification",
        details=f"Updated system parameter '{setting_name}' to '{setting_value}'."
    )
    return {"status": "success", "message": f"Config parameter change recorded."}

# ----------------- THREAT INTELLIGENCE ENRICHMENT APIs -----------------

@app.get("/threat-intelligence/iocs")
def get_threat_intelligence_iocs(
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["SOC Analyst", "Team Lead", "Admin"]))
):
    """Retrieve database-driven IOC indicator records (Analysts, Team Leads, and Admins)."""
    return IocEnricher.get_all_iocs()

@app.get("/threat-intelligence/cves")
def get_threat_intelligence_cves(
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["SOC Analyst", "Team Lead", "Admin"]))
):
    """Fetch structured high-profile CVE records (Analysts, Team Leads, and Admins)."""
    return ThreatIntelService.get_cves()

@app.get("/threat-intelligence/reputation/{ip}")
def get_threat_reputation_ip(
    ip: str,
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["SOC Analyst", "Team Lead", "Admin"]))
):
    """Resolve specific IP threat reputation context (Analysts, Team Leads, and Admins)."""
    return ThreatIntelService.get_ip_reputation(ip)

# ----------------- INVESTIGATION WORKSPACE APIs -----------------

@app.get("/investigations", response_model=List[InvestigationOut])
def get_investigations(
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["SOC Analyst", "Team Lead", "Admin"]))
):
    """Retrieve list of persistent SOC investigations (Analysts, Team Leads, and Admins)."""
    from services.investigation_service import InvestigationService
    return InvestigationService.list_investigations(db)

@app.get("/investigations/{id}/graph", response_model=GraphResponse)
def get_investigation_graph_endpoint(
    id: str,
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["SOC Analyst", "Team Lead", "Admin"]))
):
    """Get node-link relationship graph mapped for a specific investigation."""
    from services.investigation_service import InvestigationService
    return InvestigationService.get_investigation_graph(db, id)

@app.get("/investigations/{id}/timeline", response_model=List[TimelineItemResponse])
def get_investigation_timeline_endpoint(
    id: str,
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["SOC Analyst", "Team Lead", "Admin"]))
):
    """Get the chronologically compiled attack chain timeline for an investigation."""
    from services.investigation_service import InvestigationService
    return InvestigationService.get_investigation_timeline(db, id)

@app.get("/investigations/{id}/evidence", response_model=List[EvidenceOut])
def get_investigation_evidence_endpoint(
    id: str,
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["SOC Analyst", "Team Lead", "Admin"]))
):
    """Get the list of forensically indexed evidence files, logins, or network traces."""
    from services.investigation_service import InvestigationService
    return InvestigationService.get_investigation_evidence(db, id)

# ----------------- RESPONSE AUTOMATION & SOAR APIs -----------------

class ActionRequest(BaseModel):
    target: str

class PlaybookRequest(BaseModel):
    playbook_name: str
    target_host: Optional[str] = None
    target_ip: Optional[str] = None
    target_user: Optional[str] = None
    incident_id: str

@app.post("/response/isolate")
def response_isolate(
    payload: ActionRequest,
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["SOC Analyst", "Team Lead", "Admin"]))
):
    """Execute host physical network isolation workflow via EDR integration."""
    from services.response_engine import ResponseEngine
    success = ResponseEngine.isolate_endpoint(db, payload.target, current_user.username)
    if not success:
        raise HTTPException(status_code=500, detail="Failed to isolate endpoint")
    return {"status": "success", "message": f"Endpoint {payload.target} isolated successfully."}

@app.post("/response/block-ip")
def response_block_ip(
    payload: ActionRequest,
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["SOC Analyst", "Team Lead", "Admin"]))
):
    """Execute malicious IP blacklisting workflow on global firewalls."""
    from services.response_engine import ResponseEngine
    success = ResponseEngine.block_ip(db, payload.target, current_user.username)
    if not success:
        raise HTTPException(status_code=500, detail="Failed to block IP")
    return {"status": "success", "message": f"IP {payload.target} blocked successfully."}

@app.post("/response/quarantine")
def response_quarantine(
    payload: ActionRequest,
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["SOC Analyst", "Team Lead", "Admin"]))
):
    """Quarantine asset network routing (similar alias to endpoint isolation)."""
    from services.response_engine import ResponseEngine
    success = ResponseEngine.isolate_endpoint(db, payload.target, current_user.username)
    if not success:
        raise HTTPException(status_code=500, detail="Failed to quarantine asset")
    return {"status": "success", "message": f"Asset {payload.target} quarantined successfully."}

@app.post("/response/playbook/run")
def response_playbook_run(
    payload: PlaybookRequest,
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["SOC Analyst", "Team Lead", "Admin"]))
):
    """Trigger multi-stage automated SOAR playbooks (Brute Force, Ransomware, C2 Beacon)."""
    from services.playbook_engine import PlaybookEngine
    name = payload.playbook_name.lower()
    success = False
    
    if "brute force" in name:
        success = PlaybookEngine.execute_brute_force_playbook(db, payload.target_user or "unknown", payload.incident_id, current_user.username)
    elif "ransomware" in name:
        success = PlaybookEngine.execute_ransomware_playbook(db, payload.target_host or "unknown", payload.incident_id, current_user.username)
    elif "beacon" in name or "c2" in name:
        success = PlaybookEngine.execute_c2_beacon_playbook(db, payload.target_ip or "0.0.0.0", payload.target_host or "unknown", payload.incident_id, current_user.username)
    else:
        raise HTTPException(status_code=400, detail="Unknown playbook template format.")
        
    if not success:
        raise HTTPException(status_code=500, detail="Playbook execution engine reported failures during dispatch.")
    return {"status": "success", "message": f"Playbook '{payload.playbook_name}' executed successfully."}

@app.get("/response/history", response_model=List[ActionLogOut])
def response_history(
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["SOC Analyst", "Team Lead", "Admin"]))
):
    """Fetch structured SOAR automation workflow history logs."""
    return db.query(ActionLogDB).order_by(ActionLogDB.timestamp.desc()).all()

# ----------------- TELEMETRY CONNECTORS APIs -----------------

@app.get("/connectors", response_model=List[ConnectorOut])
def get_connectors(
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["SOC Analyst", "Team Lead", "Admin"]))
):
    """Fetch registered data ingestion connectors and health metadata."""
    return db.query(ConnectorDB).all()

@app.post("/connectors/{connector_id}/enable")
def enable_connector(
    connector_id: str,
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["Admin"]))
):
    from connectors.collector_manager import CollectorManager
    success = CollectorManager.set_connector_state(db, connector_id, True)
    if not success:
        raise HTTPException(status_code=404, detail="Connector not found")
    return {"status": "success", "message": f"Connector {connector_id} enabled."}

@app.post("/connectors/{connector_id}/disable")
def disable_connector(
    connector_id: str,
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["Admin"]))
):
    from connectors.collector_manager import CollectorManager
    success = CollectorManager.set_connector_state(db, connector_id, False)
    if not success:
        raise HTTPException(status_code=404, detail="Connector not found")
    return {"status": "success", "message": f"Connector {connector_id} disabled."}

@app.get("/connectors/health")
def get_connectors_health(
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["SOC Analyst", "Team Lead", "Admin"]))
):
    """Aggregate high-level health parameters across all active connectors."""
    healths = db.query(ConnectorHealthDB).all()
    total_eps = sum(h.events_per_second for h in healths)
    total_ingested = sum(h.total_events_ingested for h in healths)
    return {
        "status": "healthy" if total_eps > 0 else "degraded",
        "total_eps": total_eps,
        "total_ingested": total_ingested
    }

@app.get("/connectors/metrics")
def get_connectors_metrics(
    current_user: UserDB = Depends(RoleGuard(["SOC Analyst", "Team Lead", "Admin"]))
):
    """Retrieve realtime queue processing metrics."""
    from services.event_queue import metrics
    return metrics

@app.get("/connectors/syslog/status")
def get_syslog_status(
    current_user: UserDB = Depends(RoleGuard(["SOC Analyst", "Team Lead", "Admin"]))
):
    """Retrieve realtime health and queue stats for the Syslog listener."""
    from connectors.syslog_connector import SyslogConnector
    return SyslogConnector.get_status()

# ----------------- ATTACK SIMULATION LAB APIs -----------------

@app.post("/simulations/run")
async def run_simulation(
    req: SimulationStartRequest,
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["SOC Analyst", "Team Lead", "Admin"]))
):
    import uuid
    import asyncio
    from services.scenario_runner import ScenarioRunner
    
    run_id = f"sim-{uuid.uuid4().hex[:8]}"
    run_record = SimulationRunDB(
        id=run_id,
        scenario_name=req.scenario_name,
        triggered_by=current_user.username
    )
    db.add(run_record)
    db.commit()
    
    # Run simulation in the background so API responds immediately
    asyncio.create_task(ScenarioRunner.execute_scenario_async(run_id, req.scenario_name))
    
    return {"status": "started", "run_id": run_id, "scenario": req.scenario_name}

@app.post("/simulations/stress-test")
async def run_stress_test(
    req: StressTestRequest,
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["SOC Analyst", "Team Lead", "Admin"]))
):
    from connectors.collector_manager import CollectorManager
    
    logger.info(f"[STRESS] Starting {req.events} event injection")
    start_time = time.time()
    
    for _ in range(req.events):
        raw_event = {
            "id": f"evt-{uuid.uuid4().hex[:8]}",
            "hostname": "stress-node",
            "source_ip": f"10.99.0.{random.randint(1, 254)}",
            "destination_ip": "127.0.0.1",
            "username": "stress-test",
            "event_type": "failed_login",
            "severity": "LOW",
            "status": "New",
            "source_type": "simulated"
        }
        CollectorManager.ingest_event("stress_tester", raw_event)
        
    end_time = time.time()
    duration_ms = int((end_time - start_time) * 1000)
    
    logger.info("[STRESS] Completed")
    
    return {
        "events_sent": req.events,
        "duration_ms": duration_ms,
        "alerts_created": 0
    }

@app.get("/simulations/history", response_model=List[SimulationRunOut])
def get_simulation_history(
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["SOC Analyst", "Team Lead", "Admin"]))
):
    return db.query(SimulationRunDB).order_by(SimulationRunDB.start_time.desc()).all()

@app.get("/simulations/{run_id}/results", response_model=SimulationRunOut)
def get_simulation_result(
    run_id: str,
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["SOC Analyst", "Team Lead", "Admin"]))
):
    run = db.query(SimulationRunDB).filter(SimulationRunDB.id == run_id).first()
    if not run:
        raise HTTPException(status_code=404, detail="Simulation run not found")
    return run

# ----------------- PLATFORM OBSERVABILITY APIs -----------------

@app.get("/system/metrics", response_model=List[SystemMetricOut])
def get_system_metrics(
    limit: int = 100,
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["Admin", "Team Lead"]))
):
    from services.metrics_service import MetricsService
    return MetricsService.get_recent_metrics(db, limit)

@app.get("/system/health", response_model=List[HealthSnapshotOut])
def get_system_health(
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["Admin", "Team Lead"]))
):
    from services.health_service import HealthService
    return HealthService.get_latest_health(db)

@app.get("/system/performance")
def get_system_performance(
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(RoleGuard(["Admin", "Team Lead"]))
):
    # Aggregated endpoint combining health and top-line metrics
    from services.health_service import HealthService
    from services.metrics_service import MetricsService
    
    latest_health = HealthService.get_latest_health(db)
    recent_metrics = MetricsService.get_recent_metrics(db, limit=20)
    
    return {
        "status": "healthy" if all(h.status == "healthy" for h in latest_health) else "degraded",
        "health_components": [
            {
                "service": h.service_name,
                "status": h.status,
                "latency_ms": h.latency_ms,
                "connections": h.active_connections,
                "queue": h.queue_size
            } for h in latest_health
        ],
        "metrics_feed": [
            {
                "metric": m.metric_name,
                "value": m.metric_value,
                "timestamp": m.timestamp.isoformat()
            } for m in recent_metrics
        ]
    }

if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("PORT", 8000))
    reload = os.getenv("ENV", "development").lower() == "development"
    uvicorn.run("main:app", host="0.0.0.0", port=port, reload=reload)
