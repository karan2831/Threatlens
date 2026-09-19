import logging
from sqlalchemy.orm import Session
from datetime import datetime

from models.action_log import ActionLogDB
from models.asset import AssetDB
from models.user import UserDB
from services.integration_service import IntegrationService

logger = logging.getLogger("threatlens")

class ResponseEngine:
    @staticmethod
    def _log_action(db: Session, username: str, action_type: str, target: str, status: str, details: str = None) -> ActionLogDB:
        import uuid
        log_id = f"ACT-{str(uuid.uuid4())[:8]}"
        log_entry = ActionLogDB(
            id=log_id,
            username=username,
            action_type=action_type,
            target=target,
            status=status,
            details=details,
            timestamp=datetime.utcnow()
        )
        db.add(log_entry)
        db.commit()
        db.refresh(log_entry)
        return log_entry

    @staticmethod
    def isolate_endpoint(db: Session, hostname: str, triggered_by: str) -> bool:
        """Isolates a host via EDR and updates asset database status."""
        try:
            # 1. Execute external integration
            IntegrationService.isolate_endpoint_in_edr(hostname)
            
            # 2. Update internal database state
            asset = db.query(AssetDB).filter(AssetDB.hostname == hostname).first()
            if asset:
                asset.status = "Isolated"
                db.commit()
                
            # 3. Log Action
            ResponseEngine._log_action(db, triggered_by, "ISOLATE_ENDPOINT", hostname, "Success", "EDR agent initiated strict subnet containment.")
            return True
        except Exception as e:
            logger.error(f"Failed to isolate endpoint {hostname}: {e}")
            ResponseEngine._log_action(db, triggered_by, "ISOLATE_ENDPOINT", hostname, "Failed", str(e))
            return False

    @staticmethod
    def block_ip(db: Session, ip_address: str, triggered_by: str) -> bool:
        """Blocks a malicious IP on the perimeter firewall."""
        try:
            IntegrationService.block_ip_in_firewall(ip_address)
            ResponseEngine._log_action(db, triggered_by, "BLOCK_IP", ip_address, "Success", "IP blacklisted in global firewall policies.")
            return True
        except Exception as e:
            logger.error(f"Failed to block IP {ip_address}: {e}")
            ResponseEngine._log_action(db, triggered_by, "BLOCK_IP", ip_address, "Failed", str(e))
            return False

    @staticmethod
    def disable_account(db: Session, target_username: str, triggered_by: str) -> bool:
        """Locks an Active Directory principal account."""
        try:
            IntegrationService.disable_ad_account(target_username)
            # Update internal DB if user exists locally
            user = db.query(UserDB).filter(UserDB.username == target_username).first()
            if user:
                user.is_active = False
                db.commit()
                
            ResponseEngine._log_action(db, triggered_by, "DISABLE_ACCOUNT", target_username, "Success", "User account locked via Directory Services.")
            return True
        except Exception as e:
            logger.error(f"Failed to disable account {target_username}: {e}")
            ResponseEngine._log_action(db, triggered_by, "DISABLE_ACCOUNT", target_username, "Failed", str(e))
            return False

    @staticmethod
    def force_mfa(db: Session, target_username: str, triggered_by: str) -> bool:
        """Forces an MFA challenge for an account."""
        try:
            IntegrationService.force_mfa(target_username)
            ResponseEngine._log_action(db, triggered_by, "FORCE_MFA", target_username, "Success", "Active sessions revoked; MFA required.")
            return True
        except Exception as e:
            logger.error(f"Failed to force MFA for {target_username}: {e}")
            ResponseEngine._log_action(db, triggered_by, "FORCE_MFA", target_username, "Failed", str(e))
            return False
            
    @staticmethod
    def create_containment_action(db: Session, target: str, action_details: str, triggered_by: str) -> bool:
        """Generic manual containment workflow tracking."""
        ResponseEngine._log_action(db, triggered_by, "MANUAL_CONTAINMENT", target, "Success", action_details)
        return True
