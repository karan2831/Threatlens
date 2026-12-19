import uuid
import re
import asyncio
import logging
from datetime import datetime
from collections import deque
from connectors.collector_manager import CollectorManager
from models.telemetry import TelemetryEvent
from services.detection_engine import process_telemetry_packet
from db.database import SessionLocal

logger = logging.getLogger("threatlens")

class SyslogProtocol(asyncio.DatagramProtocol):
    def __init__(self, connector):
        self.connector = connector

    def connection_made(self, transport):
        self.transport = transport
        logger.info("Syslog UDP listener connected")

    def datagram_received(self, data, addr):
        source_ip, _ = addr
        message = data.decode('utf-8', errors='replace')
        logger.info(f"[STAGE 1: PACKET RECEIVED] Raw syslog packet from {source_ip}: {message}")
        self.connector.process_message(message, source_ip)

class SyslogConnector:
    CONNECTOR_ID = "conn-sys-01"
    HOST = "0.0.0.0"
    PORT = 5140
    
    _listener_task = None
    _events_queue = deque(maxlen=1000)
    _events_processed = 0
    _last_heartbeat = None
    _start_time = None

    @staticmethod
    def initialize(db):
        CollectorManager.register_connector(
            db, 
            connector_id=SyslogConnector.CONNECTOR_ID,
            name="Syslog Aggregator",
            c_type="Syslog",
            desc="Collects standard Linux auth.log and daemon syslogs over UDP/5140."
        )

    @classmethod
    async def start_listener(cls):
        loop = asyncio.get_running_loop()
        try:
            transport, protocol = await loop.create_datagram_endpoint(
                lambda: SyslogProtocol(cls),
                local_addr=(cls.HOST, cls.PORT)
            )
            cls._start_time = datetime.utcnow()
            cls._listener_task = transport
            logger.info(f"Syslog listener started on {cls.HOST}:{cls.PORT}")
        except OSError as e:
            cls._listener_task = None
            logger.warning(
                f"Syslog UDP listener could not bind to {cls.HOST}:{cls.PORT} ({e}). "
                "Continuing without UDP syslog ingestion."
            )

    @classmethod
    def stop_listener(cls):
        if cls._listener_task:
            cls._listener_task.close()

    @classmethod
    def process_message(cls, message: str, source_ip: str):
        cls._events_processed += 1
        cls._last_heartbeat = datetime.utcnow()
        
        parsed = cls.parse_syslog(message, source_ip)
        if not parsed:
            return

        try:
            normalized = cls.normalize_event(parsed)
            cls._events_queue.append(normalized)
            event = TelemetryEvent(**normalized)
        except Exception as e:
            logger.error(f"Syslog validation error: {e}")
            return

        routed = CollectorManager.ingest_event(
            cls.CONNECTOR_ID,
            normalized
        )

        logger.info(
            "[SYSLOG] Routed to CollectorManager successfully"
        )

        if routed:
            db = SessionLocal()
            try:
                CollectorManager.heartbeat(
                    db,
                    cls.CONNECTOR_ID,
                    1,
                    cls.get_eps()
                )
            finally:
                db.close()

    @classmethod
    def parse_syslog(cls, message: str, source_ip: str) -> dict:
        """Parses RFC3164 and RFC5424"""
        rfc3164_pattern = re.compile(r'^<(\d+)>(?:([a-zA-Z]{3}\s+\d+\s+\d+:\d+:\d+)|(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})))?\s*([\w\.\-]+)?\s*(.*?)(?:\[(\d+)\])?:\s*(.*)$')
        
        match = rfc3164_pattern.match(message.strip())
        
        if match:
            pri, ts1, ts2, host, app, pid, msg = match.groups()
            severity = "default"
            if pri:
                try:
                    sev_val = int(pri) % 8
                    if sev_val <= 3:
                        severity = "critical"
                    elif sev_val == 4:
                        severity = "warning"
                except:
                    pass
            
            return {
                "timestamp": datetime.utcnow().isoformat(),
                "hostname": host or "unknown_host",
                "process": app or "unknown",
                "message": msg or message,
                "severity": severity,
                "source_ip": source_ip
            }
        
        return {
            "timestamp": datetime.utcnow().isoformat(),
            "hostname": "unknown_host",
            "process": "unknown",
            "message": message,
            "severity": "default",
            "source_ip": source_ip
        }

    @staticmethod
    def normalize_event(parsed: dict) -> dict:
        message = parsed.get("message", "")
        msg = message.lower()
        
        if "failed" in msg and "login" in msg:
            event_type = "failed_login"
        elif "brute" in msg:
            event_type = "brute_force_attempt"
        elif "scan" in msg:
            event_type = "port_scan"
        elif "ransom" in msg:
            event_type = "ransomware_indicator"
        elif "lateral" in msg:
            event_type = "lateral_movement_attempt"
        else:
            event_type = "unusual_outbound_traffic"

        # Severity mapping: critical -> CRITICAL, warning -> MEDIUM, default -> LOW
        raw_sev = parsed.get("severity", "default").lower()
        if raw_sev == "critical":
            sev = "CRITICAL"
        elif raw_sev == "warning":
            sev = "MEDIUM"
        else:
            sev = "LOW"

        # Extract IP from message if present
        ip_match = re.search(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', message)
        extracted_ip = ip_match.group(0) if ip_match else parsed.get("source_ip", "0.0.0.0")

        normalized = {
            "id": str(uuid.uuid4()),
            "hostname": parsed.get("hostname", "unknown_host"),
            "source_ip": extracted_ip,
            "destination_ip": "127.0.0.1",
            "username": "unknown",
            "event_type": event_type,
            "severity": sev,
            "timestamp": parsed.get("timestamp", datetime.utcnow().isoformat()),
            "status": "New",
            "source_type": "real",
        }

        logger.info(f"[STAGE 2: NORMALIZED EVENT] Normalized event: {normalized}")
        logger.info(
            f"Syslog normalized -> {event_type}"
        )
            
        return normalized

    @classmethod
    def get_eps(cls) -> float:
        if not cls._start_time:
            return 0.0
        elapsed = (datetime.utcnow() - cls._start_time).total_seconds()
        if elapsed <= 0:
            return 0.0
        return cls._events_processed / elapsed

    @classmethod
    def get_status(cls) -> dict:
        return {
            "listener_state": "running" if cls._listener_task else "stopped",
            "port": cls.PORT,
            "eps": round(cls.get_eps(), 2),
            "health": "healthy" if cls._listener_task else "degraded",
            "queue_depth": len(cls._events_queue)
        }
