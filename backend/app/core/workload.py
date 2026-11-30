"""Per-worker bounded inference admission. Timed-out work retains its permit."""

import asyncio
from functools import partial

from fastapi import HTTPException
from starlette.concurrency import run_in_threadpool


class Workload:
    def __init__(self, capacity=4, timeout=10.0):
        if type(capacity) is not int or not 1 <= capacity <= 32 or not 0 < timeout <= 60:
            raise ValueError("Invalid workload limits")
        self.capacity = capacity
        self.timeout = timeout
        self.tasks = set()
        self.closed = False

    async def run(self, function, **kwargs):
        # No waiters/queue: no await between admission check and reservation.
        if self.closed or len(self.tasks) >= self.capacity:
            raise HTTPException(503, "Analysis capacity unavailable")
        task = asyncio.create_task(run_in_threadpool(partial(function, **kwargs)))
        self.tasks.add(task)

        def completed(done):
            self.tasks.discard(done)
            if not done.cancelled():
                done.exception()  # Consume failures after an abandoned HTTP request.

        task.add_done_callback(completed)
        try:
            async with asyncio.timeout(self.timeout):
                return await asyncio.shield(task)
        except TimeoutError:
            raise HTTPException(503, "Analysis deadline exceeded") from None

    async def close(self, timeout=5.0):
        self.closed = True
        if self.tasks:
            _, pending = await asyncio.wait(self.tasks, timeout=timeout)
            return not pending
        return True
