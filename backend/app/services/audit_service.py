import uuid
from datetime import datetime
from sqlalchemy.orm import Session
from models.audit_log import AuditLogDB

class AuditService:
    @staticmethod
    def log_action(db: Session, username: str, action: str, details: str) -> AuditLogDB:
        """Create and persist a new action trace inside the audit_logs table."""
        audit_id = f"AUD-{uuid.uuid4().hex[:8].upper()}"
        log_entry = AuditLogDB(
            id=audit_id,
            timestamp=datetime.utcnow(),
            username=username,
            action=action,
            details=details
        )
        db.add(log_entry)
        db.commit()
        db.refresh(log_entry)
        return log_entry
