import os
import json
import uuid
import asyncio
import logging
from datetime import datetime

logger = logging.getLogger("threatlens")


class SuricataConnector:
    """
    Live Suricata EVE JSON file tailer.
    Continuously monitors eve.json for new events and routes them
    into the ThreatLens SIEM pipeline via CollectorManager.
    """

    CONNECTOR_ID = "conn-suricata-01"

    @staticmethod
    def normalize_event(raw_event: dict) -> dict:
        """
        Map Suricata EVE JSON fields into ThreatLens TelemetryEvent schema.
        """
        return {
            "id": str(uuid.uuid4()),
            "hostname": raw_event.get("host", "suricata-sensor"),
            "source_ip": raw_event.get("src_ip", "0.0.0.0"),
            "destination_ip": raw_event.get("dest_ip", "0.0.0.0"),
            "username": "network_activity",
            "event_type": raw_event.get("event_type", "suricata_event"),
            "severity": "HIGH" if raw_event.get("alert") else "LOW",
            "timestamp": datetime.utcnow().isoformat(),
            "status": "New",
            "source_type": "real"
        }

    @staticmethod
    async def tail_eve_file(path: str):
        """
        Continuously tail the Suricata eve.json file (like tail -f).
        Parses one JSON event per line and routes into SIEM pipeline.
        """
        from connectors.collector_manager import CollectorManager

        logger.info("[SURICATA] Live EVE ingestion started")
        logger.info(f"[SURICATA] Monitoring: {path}")

        # Wait for the file to exist
        while not os.path.exists(path):
            logger.info("[SURICATA] Waiting for eve.json to appear...")
            await asyncio.sleep(2.0)

        with open(path, "r", encoding="utf-8") as f:
            # Seek to end of file on startup — only process new events
            f.seek(0, 2)

            while True:
                line = f.readline()
                if not line:
                    await asyncio.sleep(0.5)
                    continue

                line = line.strip()
                if not line:
                    continue

                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    logger.warning("[SURICATA] Skipping malformed JSON line")
                    continue

                event_type = event.get("event_type", "unknown")
                logger.info(f"[SURICATA] Parsed {event_type} event")

                try:
                    normalized = SuricataConnector.normalize_event(event)
                    CollectorManager.ingest_event(
                        SuricataConnector.CONNECTOR_ID,
                        normalized
                    )
                except Exception as e:
                    logger.error(f"[SURICATA] Pipeline routing error: {e}")
