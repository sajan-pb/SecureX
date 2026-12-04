"""Serve signed witness evidence with an independent persistent receipt timer.

The monitor never fetches log evidence. Coverage requests fetch outside write
transactions, so network failures cannot stop silence/stall observation.
"""

import asyncio
from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import PlainTextResponse

from securetrace.witness.store import Refusal, Witness


logger = logging.getLogger(__name__)


def create_witness_app(settings):
    witness = Witness(settings)

    async def monitor():
        while True:
            try:
                await asyncio.to_thread(witness.tick)
            except Exception:
                logger.exception("Witness monitor failed")
            await asyncio.sleep(settings.monitor_interval_s)

    @asynccontextmanager
    async def lifespan(app):
        task = asyncio.create_task(monitor())
        try:
            yield
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            witness.close()

    app = FastAPI(title="SecureTrace independent witness", lifespan=lifespan)
    app.state.witness = witness

    @app.get("/health")
    def health():
        return {"phase": 2, "role": "witness", "coverage_checks": True}

    @app.post("/heartbeat")
    def heartbeat(message: dict):
        try:
            return witness.heartbeat(message)
        except Refusal as exc:
            raise HTTPException(exc.status, {"code": exc.code, **exc.details}) from exc

    @app.post("/add-checkpoint")
    def checkpoint(request: dict):
        try:
            return witness.add_checkpoint(request["note"], request["consistency_proof"])
        except KeyError as exc:
            raise HTTPException(422, "missing_checkpoint_fields") from exc
        except Refusal as exc:
            raise HTTPException(exc.status, {"code": exc.code, **exc.details}) from exc

    @app.get("/checkpoint", response_class=PlainTextResponse)
    def latest():
        note = witness.latest_checkpoint()
        if note is None:
            raise HTTPException(404, "no_cosigned_checkpoint")
        return note

    @app.get("/records")
    def records(start: int = Query(0, alias="from", ge=0)):
        return witness.records(start)

    @app.get("/coverage")
    def coverage():
        return witness.state()

    return app
