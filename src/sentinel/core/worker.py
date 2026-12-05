"""Reliable In-Process Worker System for Sentinel (Stage 4)."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import TYPE_CHECKING, Any

from src.sentinel.core.engine import execute_audit
from src.sentinel.models import Policy, Speaker, SpeakerType, TranscriptEvent

if TYPE_CHECKING:
    from src.sentinel.core.persistence import DatabaseManager

logger = logging.getLogger("sentinel.worker")


class AuditWorkerPool:
    """Bounded in-process worker pool for background audit processing."""

    def __init__(self, db: DatabaseManager, num_workers: int = 2, poll_interval: float = 0.5):
        self.db = db
        self.num_workers = num_workers
        self.poll_interval = poll_interval
        self._workers: list[asyncio.Task[Any]] = []
        self._running = False

    async def start(self) -> None:
        """Start worker pool and recover any stale jobs."""
        recovered = self.db.recover_stale_jobs()
        if recovered > 0:
            logger.info("Recovered %d stale audit jobs to PENDING", recovered)

        self._running = True
        self._workers = [asyncio.create_task(self._worker_loop(i)) for i in range(self.num_workers)]
        logger.info("Started %d audit worker(s)", self.num_workers)

    async def stop(self) -> None:
        """Stop worker pool gracefully."""
        self._running = False
        for worker in self._workers:
            worker.cancel()
        await asyncio.gather(*self._workers, return_exceptions=True)
        self._workers.clear()
        logger.info("Stopped audit worker pool")

    async def _worker_loop(self, worker_id: int) -> None:
        """Main processing loop for an individual worker."""
        while self._running:
            try:
                job = self.db.claim_pending_job()
                if not job:
                    await asyncio.sleep(self.poll_interval)
                    continue

                logger.debug("Worker %d processing audit job %s", worker_id, job["audit_id"])
                await self._process_job(job)
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.exception("Unexpected error in worker %d: %s", worker_id, e)
                await asyncio.sleep(self.poll_interval)

    async def _process_job(self, job: dict[str, Any]) -> None:
        """Process a single claimed audit job safely."""
        audit_id = job["audit_id"]
        try:
            policy_data = job["policy_snapshot"]
            policy = Policy.model_validate_json(policy_data)

            events_data = job["transcript_payload"]
            events_raw = json.loads(events_data)
            events = [TranscriptEvent.model_validate(e) for e in events_raw]

            # Construct audit request
            from src.sentinel.models import AuditRequest

            request = AuditRequest(
                call_id=job["call_id"],
                transcript_events=events,
                policy_version=job["policy_version"],
            )

            # Extract unique speakers from events for validation
            unique_speaker_ids = {e.speaker_id for e in events}
            speakers = [Speaker(id=sid, role=SpeakerType.USER) for sid in unique_speaker_ids]

            # Execute audit synchronously (cpu-bound / deterministic)
            response = execute_audit(request, policy, speakers=speakers)

            # Persist completion
            self.db.complete_audit_job(audit_id, response)
            logger.info(
                "Completed audit job %s with decision %s", audit_id, response.decision.value
            )

        except Exception as e:
            logger.exception("Failed processing audit job %s: %s", audit_id, e)
            self.db.fail_audit_job(audit_id, str(e))
