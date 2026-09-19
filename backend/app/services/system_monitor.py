import asyncio
import logging
from db.database import SessionLocal
from services.metrics_service import MetricsService
from services.health_service import HealthService

logger = logging.getLogger("threatlens")

class SystemMonitor:
    """
    Asynchronous background worker that periodically wakes up to profile
    the system and persist metrics to PostgreSQL.
    """
    @staticmethod
    async def start_monitoring():
        logger.info("Initializing ThreatLens Observability Monitor...")
        while True:
            await asyncio.sleep(15) # Poll every 15 seconds
            
            db = SessionLocal()
            try:
                # Capture physical and logical metrics
                # Note: In a real system we would calculate EPS dynamically
                MetricsService.capture_system_metrics(db, eps=14.5) 
                
                # Capture sub-system boundaries
                HealthService.capture_health_snapshots(db)
            except Exception as e:
                logger.error(f"Error in SystemMonitor loop: {e}")
            finally:
                db.close()
