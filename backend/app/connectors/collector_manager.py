import logging
import asyncio
from datetime import datetime
from sqlalchemy.orm import Session
from models.connector import ConnectorDB, ConnectorHealthDB
from models.telemetry import TelemetryEvent
from services.detection_engine import process_telemetry_packet
from db.database import SessionLocal

logger = logging.getLogger("threatlens")

class CollectorManager:
    """
    Manages all telemetry ingest connectors.
    Provides normalization pipelines, health tracking, and mock ingestion fallbacks.
    """
    _connectors_cache = {}

    @staticmethod
    def register_connector(db: Session, connector_id: str, name: str, c_type: str, desc: str):
        connector = db.query(ConnectorDB).filter(ConnectorDB.id == connector_id).first()
        if not connector:
            connector = ConnectorDB(id=connector_id, name=name, type=c_type, description=desc, is_enabled=True)
            db.add(connector)
            db.commit()
            
            # Setup health
            health = ConnectorHealthDB(id=f"hlt-{connector_id}", connector_id=connector_id)
            db.add(health)
            db.commit()
        
        logger.info(f"Registered {c_type} connector: {name}")
        CollectorManager._connectors_cache[connector_id] = True
        return connector

    @staticmethod
    def set_connector_state(db: Session, connector_id: str, is_enabled: bool) -> bool:
        connector = db.query(ConnectorDB).filter(ConnectorDB.id == connector_id).first()
        if connector:
            connector.is_enabled = is_enabled
            connector.status = "Active" if is_enabled else "Disabled"
            db.commit()
            CollectorManager._connectors_cache[connector_id] = is_enabled
            return True
        return False

    @staticmethod
    def heartbeat(db: Session, connector_id: str, new_events: int, eps: float):
        if not CollectorManager._connectors_cache.get(connector_id, True):
            return # Disabled

        health = db.query(ConnectorHealthDB).filter(ConnectorHealthDB.connector_id == connector_id).first()
        if health:
            health.last_heartbeat = datetime.utcnow()
            health.events_per_second = eps
            health.total_events_ingested += new_events
            db.commit()

    @staticmethod
    def ingest_event(connector_id: str, raw_event: dict):
        """
        Enqueues an event from a connector into the SIEM pipeline queue.
        """
        from services.event_queue import enqueue_event
        import asyncio
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(enqueue_event(connector_id, raw_event))
            return {"status": "enqueued"}
        except RuntimeError:
            import logging
            logging.getLogger("threatlens").error("Failed to enqueue event: No running event loop.")
            return None

    @staticmethod
    def process_event(connector_id: str, raw_event: dict):
        """
        Normalizes and routes an event from a connector into the SIEM pipeline.
        """
        if connector_id != "stress_tester":
            logger.info(f"[STAGE 3: COLLECTOR INGEST] CollectorManager ingesting connector={connector_id}: {raw_event}")
        if not CollectorManager._connectors_cache.get(connector_id, True):
            logger.warning(f"[STAGE 3: COLLECTOR INGEST] Event dropped by disabled connector: {connector_id}")
            return None  # Dropped by disabled connector
        try:
            if connector_id != "stress_tester":
                logger.info("[STAGE 3.5: ROUTE READY] Validating telemetry payload")
            event = TelemetryEvent(**raw_event)
            if connector_id != "stress_tester":
                logger.info(f"[STAGE 4 ROUTE] Telemetry validated: {event.event_type}")
            db = SessionLocal()
            result = process_telemetry_packet(event, db, connector_id=connector_id)
            if connector_id != "stress_tester":
                logger.info(f"[PIPELINE COMPLETE] {result}")
            db.close()
            return result
        except Exception as e:
            logger.error("Collector pipeline failure: %s", e, exc_info=True)
            return None
