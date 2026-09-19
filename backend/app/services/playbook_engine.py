import logging
from sqlalchemy.orm import Session
from datetime import datetime

from models.incident import IncidentDB
from services.response_engine import ResponseEngine
from services.integration_service import IntegrationService

logger = logging.getLogger("threatlens")

class PlaybookEngine:
    @staticmethod
    def execute_brute_force_playbook(db: Session, target_username: str, incident_id: str, triggered_by: str) -> bool:
        """
        Playbook: Brute Force Mitigation
        1. Lock Account
        2. Force MFA
        3. Notify Analyst (add timeline event)
        """
        logger.info(f"[PLAYBOOK] Executing Brute Force Playbook for {target_username}")
        
        success_lock = ResponseEngine.disable_account(db, target_username, triggered_by)
        success_mfa = ResponseEngine.force_mfa(db, target_username, triggered_by)
        
        # Elevate and Update Incident
        PlaybookEngine._append_incident_timeline(
            db, incident_id, triggered_by,
            f"SOAR Playbook Executed: Brute Force. Account locked and MFA forced for {target_username}."
        )
        return success_lock and success_mfa

    @staticmethod
    def execute_ransomware_playbook(db: Session, target_hostname: str, incident_id: str, triggered_by: str) -> bool:
        """
        Playbook: Ransomware Containment
        1. Isolate endpoint
        2. Quarantine host
        3. Elevate incident priority to CRITICAL
        """
        logger.info(f"[PLAYBOOK] Executing Ransomware Playbook for {target_hostname}")
        
        success_isolate = ResponseEngine.isolate_endpoint(db, target_hostname, triggered_by)
        
        # Elevate incident priority
        incident = db.query(IncidentDB).filter(IncidentDB.id == incident_id).first()
        if incident:
            incident.priority = "CRITICAL"
            db.commit()
            
        PlaybookEngine._append_incident_timeline(
            db, incident_id, triggered_by,
            f"SOAR Playbook Executed: Ransomware Containment. Endpoint {target_hostname} isolated. Priority elevated to CRITICAL."
        )
        return success_isolate

    @staticmethod
    def execute_c2_beacon_playbook(db: Session, target_ip: str, target_hostname: str, incident_id: str, triggered_by: str) -> bool:
        """
        Playbook: C2 Beacon Termination
        1. Block IP
        2. Isolate Host
        3. Generate external response ticket
        """
        logger.info(f"[PLAYBOOK] Executing C2 Beacon Playbook for Host {target_hostname} / IP {target_ip}")
        
        success_block = ResponseEngine.block_ip(db, target_ip, triggered_by)
        success_isolate = ResponseEngine.isolate_endpoint(db, target_hostname, triggered_by)
        
        ticket_id = IntegrationService.create_response_ticket(incident_id, "HIGH")
        
        PlaybookEngine._append_incident_timeline(
            db, incident_id, triggered_by,
            f"SOAR Playbook Executed: C2 Beacon. IP {target_ip} blocked. Host {target_hostname} isolated. ITSM Ticket: {ticket_id}."
        )
        return success_block and success_isolate

    @staticmethod
    def _append_incident_timeline(db: Session, incident_id: str, triggered_by: str, message: str):
        if not incident_id:
            return
        incident = db.query(IncidentDB).filter(IncidentDB.id == incident_id).first()
        if incident:
            new_timeline = list(incident.timeline or [])
            new_timeline.append({
                "time": datetime.utcnow().isoformat()[:19].replace("T", " "),
                "icon": "smart_toy",
                "text": message
            })
            incident.timeline = new_timeline
            db.commit()
