import uuid
import logging
from typing import Optional, Dict, Any
from sqlalchemy.orm import Session

from models.alert import AlertDB
from models.incident import IncidentDB
from models.investigation import EntityNodeDB, EntityRelationshipDB

logger = logging.getLogger("threatlens")

class EntityGraphBuilder:
    @staticmethod
    def build_graph_for_investigation(db: Session, investigation_id: str, alert_db: AlertDB, incident_id: Optional[str] = None):
        """
        Parses alert info to build nodes and directed relationship edges for an investigation.
        Saves user, host, process, IP, alert, and incident relationships to the DB.
        """
        try:
            # 1. Determine realistic User, Process, and Domain names based on threat scenario
            username = "miller"
            process_name = "cmd.exe"
            domain_name = "network-gateway.local"

            title_lower = alert_db.title.lower()
            if "mimikatz" in title_lower or "credential" in title_lower:
                username = "chen"
                process_name = "mimikatz.exe"
                domain_name = "lsass.internal"
            elif "ransomware" in title_lower or "encrypt" in title_lower:
                username = "miller"
                process_name = "encryptor.exe"
                domain_name = "cryptoshield.net"
            elif "privilege" in title_lower or "active directory" in title_lower:
                username = "petrov"
                process_name = "powershell.exe"
                domain_name = "ad-dc-prod.local"
            elif "beacon" in title_lower or "outbound" in title_lower:
                username = "miller"
                process_name = "winlogon.exe"
                domain_name = "evil-control.com"
            elif "lateral" in title_lower or "psexec" in title_lower:
                username = "chen"
                process_name = "psexec.exe"
                domain_name = "admin-share.internal"
            elif "brute force" in title_lower or "failed_login" in title_lower:
                username = "miller"
                process_name = "sshd"
                domain_name = "ssh-access.auth"

            # Node Identifiers
            user_node_id = f"node-usr-{username}-{investigation_id}"
            host_node_id = f"node-hst-{alert_db.hostname.lower()}-{investigation_id}"
            process_node_id = f"node-prc-{process_name.replace('.', '-')}-{investigation_id}"
            ip_node_id = f"node-ip-{alert_db.source_ip.replace('.', '-')}-{investigation_id}"
            alert_node_id = f"node-alt-{alert_db.id.lower()}-{investigation_id}"
            incident_node_id = f"node-inc-{incident_id.lower()}-{investigation_id}" if incident_id else None

            # Create Node DB Records
            nodes = [
                EntityNodeDB(
                    id=user_node_id,
                    investigation_id=investigation_id,
                    type="User",
                    label=username,
                    details={"role": "SOC Analyst" if username == "miller" else "Team Lead" if username == "chen" else "Admin"}
                ),
                EntityNodeDB(
                    id=host_node_id,
                    investigation_id=investigation_id,
                    type="Host",
                    label=alert_db.hostname,
                    details={"os": "Windows Server 2022" if "srv" in alert_db.hostname.lower() else "Windows 11 Enterprise", "domain": domain_name}
                ),
                EntityNodeDB(
                    id=process_node_id,
                    investigation_id=investigation_id,
                    type="Process",
                    label=process_name,
                    details={"path": f"C:\\Windows\\System32\\{process_name}" if process_name != "sshd" else "/usr/sbin/sshd"}
                ),
                EntityNodeDB(
                    id=ip_node_id,
                    investigation_id=investigation_id,
                    type="IP",
                    label=alert_db.source_ip,
                    details={"reputation": alert_db.reputation or "Clean", "country": alert_db.country or "US"}
                ),
                EntityNodeDB(
                    id=alert_node_id,
                    investigation_id=investigation_id,
                    type="Alert",
                    label=alert_db.id,
                    details={"title": alert_db.title, "severity": alert_db.severity}
                )
            ]

            if incident_id:
                nodes.append(
                    EntityNodeDB(
                        id=incident_node_id,
                        investigation_id=investigation_id,
                        type="Incident",
                        label=incident_id,
                        details={"status": "New", "priority": alert_db.severity}
                    )
                )

            # Persist Nodes
            for node in nodes:
                # Avoid duplicate insertion
                exists = db.query(EntityNodeDB).filter(EntityNodeDB.id == node.id).first()
                if not exists:
                    db.add(node)
            db.commit()

            # Create Directed Relationship Edges (Directed Graph Topology)
            # USER -> HOST
            # HOST -> PROCESS
            # PROCESS -> IP
            # IP -> ALERT
            # ALERT -> INCIDENT (if exists)
            relationships = [
                EntityRelationshipDB(
                    id=f"rel-usr-hst-{investigation_id}",
                    investigation_id=investigation_id,
                    source_id=user_node_id,
                    target_id=host_node_id,
                    type="USER_TO_HOST"
                ),
                EntityRelationshipDB(
                    id=f"rel-hst-prc-{investigation_id}",
                    investigation_id=investigation_id,
                    source_id=host_node_id,
                    target_id=process_node_id,
                    type="HOST_TO_PROCESS"
                ),
                EntityRelationshipDB(
                    id=f"rel-prc-ip-{investigation_id}",
                    investigation_id=investigation_id,
                    source_id=process_node_id,
                    target_id=ip_node_id,
                    type="PROCESS_TO_IP"
                ),
                EntityRelationshipDB(
                    id=f"rel-ip-alt-{investigation_id}",
                    investigation_id=investigation_id,
                    source_id=ip_node_id,
                    target_id=alert_node_id,
                    type="IP_TO_ALERT"
                )
            ]

            if incident_node_id:
                relationships.append(
                    EntityRelationshipDB(
                        id=f"rel-alt-inc-{investigation_id}",
                        investigation_id=investigation_id,
                        source_id=alert_node_id,
                        target_id=incident_node_id,
                        type="ALERT_TO_INCIDENT"
                    )
                )

            # Persist Relationships
            for rel in relationships:
                exists = db.query(EntityRelationshipDB).filter(EntityRelationshipDB.id == rel.id).first()
                if not exists:
                    db.add(rel)
            db.commit()

            logger.info(f"Graph nodes and relationships successfully linked for investigation {investigation_id}")
        except Exception as e:
            db.rollback()
            logger.error(f"Failed to build graph nodes for investigation: {e}")
