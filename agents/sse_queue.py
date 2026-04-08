# server/sse_queue.py
import asyncio
from typing import Optional
import logging
 
logger = logging.getLogger(__name__)
 
class SSEEventQueue:
    def __init__(self):
        self._queue: asyncio.Queue[Optional[dict]] = asyncio.Queue()
        self._closed = False
 
    # Producer API (executor)
    async def enqueue_event(self, event: dict):
        if not self._closed:
            await self._queue.put(event)
 
    # Consumer API (A2A internals)
    async def dequeue_event(self) -> Optional[dict]:
        return await self._queue.get()
 
    def task_done(self):
        try:
            self._queue.task_done()
        except ValueError:
            pass
 
    # FIXED: Added *args and **kwargs to handle the 'True' (flush) argument from SDK
    async def close(self, *args, **kwargs):
        """
        Closes the queue. Accepts arbitrary arguments to satisfy A2A SDK internal calls.
        """
        if not self._closed:
            self._closed = True
            # Signal the consumer that the stream is finished
            await self._queue.put(None)
            logger.info("SSEEventQueue closed successfully.")
 
 
class SSEQueueManager:
    def __init__(self):
        self._queues: dict[str, SSEEventQueue] = {}
 
    async def create_or_tap(self, task_id: str) -> SSEEventQueue:
        if task_id not in self._queues:
            self._queues[task_id] = SSEEventQueue()
        return self._queues[task_id]
 
    async def close(self, task_id: str):
        queue = self._queues.pop(task_id, None)
        if queue:
            # This call is now safe regardless of how many arguments are passed
            await queue.close()