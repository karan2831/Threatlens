import logging
import random
import uuid
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from models.alert import AlertDB
from models.incident import IncidentDB
from models.investigation import InvestigationDB, EvidenceDB, EntityNodeDB, EntityRelationshipDB
from services.entity_graph import EntityGraphBuilder
from services.attack_chain_builder import AttackChainBuilder

logger = logging.getLogger("threatlens")

class InvestigationService:
    @staticmethod
    def create_investigation_from_alert(db: Session, alert_db: AlertDB, incident_id: Optional[str] = None) -> InvestigationDB:
        """
        Creates, seeds, and maps an investigation case record dynamically from a SIEM alert event.
        """
        try:
            investigation_id = None
            investigation_db = None
            for attempt in range(3):
                try:
                    investigation_id = f"INV-{uuid.uuid4().hex[:12]}"
                    # 1. Instantiate Investigation
                    investigation_db = InvestigationDB(
                        id=investigation_id,
                        title=f"Incident Scope Investigation: {alert_db.title}",
                        severity=alert_db.severity,
                        status="Active"
                    )
                    db.add(investigation_db)
                    db.commit()
                    db.refresh(investigation_db)
                    logger.info(f"Created new core SOC investigation model: {investigation_id}")
                    break
                except IntegrityError:
                    db.rollback()
                    if attempt == 2:
                        raise

            # 2. Seed Related Forensic Evidence
            AttackChainBuilder.seed_evidence_for_investigation(db, investigation_id, alert_db)

            # 3. Map Graph Nodes and Relationship Links
            EntityGraphBuilder.build_graph_for_investigation(db, investigation_id, alert_db, incident_id)

            return investigation_db
        except Exception as e:
            db.rollback()
            logger.error(f"Failed to create investigation workflow: {e}")
            raise e

    @staticmethod
    def list_investigations(db: Session) -> List[InvestigationDB]:
        """
        Retrieves all persistent investigations in the corporate database catalog.
        """
        return db.query(InvestigationDB).order_by(InvestigationDB.created_at.desc()).all()

    @staticmethod
    def get_investigation_graph(db: Session, investigation_id: str) -> Dict[str, Any]:
        """
        Retrieves the node-link graph mapping user, host, process, IP, and alert nodes.
        """
        nodes = db.query(EntityNodeDB).filter(EntityNodeDB.investigation_id == investigation_id).all()
        relationships = db.query(EntityRelationshipDB).filter(EntityRelationshipDB.investigation_id == investigation_id).all()

        return {
            "nodes": [
                {
                    "id": node.id,
                    "type": node.type,
                    "label": node.label,
                    "details": node.details
                }
                for node in nodes
            ],
            "relationships": [
                {
                    "id": rel.id,
                    "source_id": rel.source_id,
                    "target_id": rel.target_id,
                    "type": rel.type
                }
                for rel in relationships
            ]
        }

    @staticmethod
    def get_investigation_timeline(db: Session, investigation_id: str) -> List[Dict[str, Any]]:
        """
        Generates/fetches the attack chain sequential timeline leading up to the target incident alert.
        """
        # Find corresponding alert node in investigation graph to derive parameters
        alert_node = db.query(EntityNodeDB).filter(
            EntityNodeDB.investigation_id == investigation_id,
            EntityNodeDB.type == "Alert"
        ).first()

        if not alert_node:
            # Baseline placeholder timeline if no alert node exists
            return [
                {
                    "time": "2026-05-19 00:00:00",
                    "icon": "search",
                    "text": "Intrusion Scope Initial Scan probe discovered.",
                    "type": "network"
                }
            ]

        # Retrieve alert DB record
        alert_id = alert_node.label
        alert_db = db.query(AlertDB).filter(AlertDB.id == alert_id).first()

        if not alert_db:
            return [
                {
                    "time": "2026-05-19 00:00:00",
                    "icon": "alert-triangle",
                    "text": f"Telemetry mismatch: Related alert {alert_id} not found.",
                    "type": "alert"
                }
            ]

        return AttackChainBuilder.generate_timeline(db, alert_db)

    @staticmethod
    def get_investigation_evidence(db: Session, investigation_id: str) -> List[EvidenceDB]:
        """
        Retrieves the forensically indexed evidence files, packets, and credentials.
        """
        return db.query(EvidenceDB).filter(EvidenceDB.investigation_id == investigation_id).order_by(EvidenceDB.timestamp.asc()).all()
