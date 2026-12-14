"""A background job that runs while the gateway does."""

import asyncio
import logging
from typing import Optional

logger = logging.getLogger(__name__)


class PeriodicTask:
    """Start and stop one background loop.

    A subclass sets ``name`` and implements ``_loop``, which runs while
    ``_running`` is true.
    """

    name = "Background task"

    def __init__(self) -> None:
        self._running = False
        self._task: Optional[asyncio.Task] = None

    async def _loop(self) -> None:
        raise NotImplementedError

    def _schedule(self) -> str:
        """What to say about the timing when starting."""
        return ""

    def start(self) -> None:
        """Start the background loop."""
        if self._running:
            logger.warning(f"{self.name} already running")
            return
        self._running = True
        self._task = asyncio.create_task(self._loop())
        logger.info(f"{self.name} started ({self._schedule()})")

    async def stop(self) -> None:
        """Stop the background loop and wait for it to end."""
        if not self._running:
            return
        self._running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        logger.info(f"{self.name} stopped")
