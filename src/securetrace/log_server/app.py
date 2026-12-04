"""Serve checkpoint-bound log evidence without waiting on witness delivery.

Collector expiry/checkpoint creation and network publication are separate
background jobs. Witness errors are retained in delivery status and retried;
they cannot hold the collector's write transaction or crash ingestion.
"""

import asyncio
from contextlib import asynccontextmanager
import logging
import time

from fastapi import FastAPI, HTTPException
from fastapi.responses import PlainTextResponse
import httpx

from securetrace.checkpoint.note import verify_checkpoint, verify_cosignature
from securetrace.collector.store import Collector
from securetrace.crypto import load_public
from securetrace.database import database


logger = logging.getLogger(__name__)


def publish_checkpoint(collector, settings):
    note = collector.latest_checkpoint()
    if note is None:
        return
    error = None
    try:
        with httpx.Client(timeout=settings.request_timeout_s, trust_env=False) as client:
            response = client.get(settings.witness_url.rstrip("/") + "/checkpoint")
            first = 0
            if response.status_code != 404:
                response.raise_for_status()
                cp = verify_checkpoint(response.text, settings.log_name, load_public(settings.log_public_key_path))
                verify_cosignature(response.text, settings.witness_name, load_public(settings.witness_public_key_path))
                first = cp.size
            cp = verify_checkpoint(note, settings.log_name, load_public(settings.log_public_key_path))
            proof = collector.consistency(first, cp.size)["proof"]
            result = client.post(settings.witness_url.rstrip("/") + "/add-checkpoint",
                                 json={"note": note, "consistency_proof": proof})
            result.raise_for_status()
            combined = result.json()["note"]
            verified = verify_checkpoint(combined, settings.log_name, load_public(settings.log_public_key_path))
            verify_cosignature(combined, settings.witness_name, load_public(settings.witness_public_key_path))
            if verified != cp:
                raise ValueError("Witness response bound to a different checkpoint")
    except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
        error = f"{type(exc).__name__}: {exc}"[:1000]
    with database(collector.path) as db:
        db.execute("INSERT OR REPLACE INTO delivery_status VALUES (1, ?, ?)", (time.time(), error))
    return error


def create_log_app(settings):
    collector = Collector(settings)

    async def maintain():
        deadline = time.monotonic() + settings.checkpoint_interval_s
        while True:
            try:
                await asyncio.to_thread(collector.expire)
                if settings.automatic_checkpoints and time.monotonic() >= deadline:
                    await asyncio.to_thread(collector.checkpoint)
                    deadline = time.monotonic() + settings.checkpoint_interval_s
            except Exception:
                logger.exception("Collector background maintenance failed")
            await asyncio.sleep(settings.monitor_interval_s)

    async def publish():
        while True:
            try:
                await asyncio.to_thread(publish_checkpoint, collector, settings)
            except Exception:
                logger.exception("Checkpoint delivery job failed; ingestion remains available")
            await asyncio.sleep(settings.delivery_retry_s)

    @asynccontextmanager
    async def lifespan(app):
        tasks = [asyncio.create_task(maintain())]
        if settings.automatic_checkpoints:
            tasks.append(asyncio.create_task(publish()))
        try:
            yield
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    app = FastAPI(title="SecureTrace collector", lifespan=lifespan)
    app.state.collector = collector

    @app.get("/health")
    def health():
        return {"phase": 2, "role": "log", "coverage_checks": False}

    @app.post("/ingest")
    def ingest(message: dict):
        result = collector.ingest(message)
        if result["status"] == "rejected":
            raise HTTPException(409 if result.get("reason") != "invalid_source_message" else 422, result)
        return result

    @app.get("/checkpoint", response_class=PlainTextResponse)
    def checkpoint():
        try:
            return collector.checkpoint()
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.get("/lookup")
    def lookup(src: str, seq: int, size: int | None = None):
        try:
            return collector.lookup(src, seq, size)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc

    @app.get("/proof/inclusion")
    def inclusion(index: int, size: int):
        try:
            return collector.inclusion(index, size)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc

    @app.get("/proof/consistency")
    def consistency(first: int, second: int):
        try:
            return collector.consistency(first, second)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc

    return app
