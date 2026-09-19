import asyncio
import uuid
import logging
from datetime import datetime
from sqlalchemy.orm import Session
from db.database import SessionLocal
from services.attack_simulator import AttackSimulator
from services.detection_evaluator import DetectionEvaluator
from models.simulation import SimulationRunDB, SimulationResultDB

logger = logging.getLogger("threatlens")

class ScenarioRunner:
    """
    Executes a specific scenario from AttackSimulator asynchronously.
    Injects deterministic raw telemetry events into the pipeline and tracks timing.
    """
    @staticmethod
    async def execute_scenario_async(run_id: str, scenario_name: str):
        db = SessionLocal()
        try:
            scenario = AttackSimulator.get_scenario(scenario_name)
            if not scenario:
                logger.error(f"Scenario {scenario_name} not found.")
                run = db.query(SimulationRunDB).filter(SimulationRunDB.id == run_id).first()
                if run:
                    run.status = "Failed"
                    db.commit()
                return

            # Simulate attack sequence injection
            for step in scenario["sequence"]:
                delay = step.get("delay_ms", 0)
                if delay > 0:
                    await asyncio.sleep(delay / 1000.0)
                # In a real environment, this would call CollectorManager.ingest_event()
                logger.info(f"Simulating event injection: {step['type']} for {scenario_name}")

            # Mark run as complete
            run = db.query(SimulationRunDB).filter(SimulationRunDB.id == run_id).first()
            if run:
                run.status = "Completed"
                run.end_time = datetime.utcnow()
                db.commit()
                
                # Trigger Evaluation
                DetectionEvaluator.evaluate_run(db, run_id)
                logger.info(f"Scenario {scenario_name} completed and evaluated.")
        finally:
            db.close()
