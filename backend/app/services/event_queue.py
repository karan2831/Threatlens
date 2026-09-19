import asyncio
import logging

logger = logging.getLogger("threatlens")

queue = asyncio.Queue(maxsize=10000)

metrics = {
    "processed_events": 0,
    "queue_depth": 0,
    "dropped_events": 0
}

async def enqueue_event(connector_id: str, raw_event: dict):
    await queue.put((connector_id, raw_event))
    metrics["queue_depth"] = queue.qsize()
    if queue.qsize() % 100 == 0:
        logger.info(f"[QUEUE] Current size: {queue.qsize()}")

async def worker():
    from connectors.collector_manager import CollectorManager
    while True:
        batch = [await queue.get()]

        while len(batch) < 50 and not queue.empty():
            batch.append(queue.get_nowait())

        try:
            for connector_id, raw_event in batch:
                CollectorManager.process_event(connector_id, raw_event)
                
            metrics["processed_events"] += len(batch)
            metrics["queue_depth"] = queue.qsize()
            
            # Log every 100 events approximately
            if metrics["processed_events"] % 100 < len(batch):
                logger.info(f"[QUEUE] Processed {metrics['processed_events']} events")
        except Exception as e:
            logger.error(f"Worker error processing batch: {e}", exc_info=True)
            metrics["dropped_events"] += len(batch)
        finally:
            for _ in batch:
                queue.task_done()
