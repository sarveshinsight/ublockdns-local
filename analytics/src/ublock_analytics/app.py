"""FastAPI application serving real-time DNS ML & anomaly endpoints + SSE."""

from __future__ import annotations

import asyncio
import json
import os
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

from fastapi import Body, FastAPI, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse

from ublock_analytics.config import AnalyticsConfig
from ublock_analytics.duckdb_store import DuckDBStore
from ublock_analytics.models import DomainAnomalyDetector, OnlineChangePointEngine
from ublock_analytics.pipeline import AnalyticsPipeline
from ublock_analytics.schemas import IngestBatchRequest, LogEntry
from ublock_analytics.stream_ingestor import StreamIngestor


def create_app(config: AnalyticsConfig | None = None) -> FastAPI:
    """Application factory creating wired DuckDB, ML models, pipeline, and stream ingestor."""
    cfg = config or AnalyticsConfig.from_env()

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        store = DuckDBStore(cfg.duckdb_path)
        detector = DomainAnomalyDetector()
        changepoints = OnlineChangePointEngine()
        pipeline = AnalyticsPipeline(
            config=cfg,
            store=store,
            detector=detector,
            changepoints=changepoints,
        )
        pipeline.bind_loop(asyncio.get_running_loop())
        ingestor = StreamIngestor(config=cfg, pipeline=pipeline)

        application.state.config = cfg
        application.state.store = store
        application.state.pipeline = pipeline
        application.state.ingestor = ingestor

        await ingestor.start()
        try:
            yield
        finally:
            await ingestor.stop()
            store.close()

    application = FastAPI(
        title="UblockDNS Real-Time Anomaly & Threat Detection API",
        version="0.2.0",
        lifespan=lifespan,
    )

    cors_origins = [
        origin.strip()
        for origin in os.getenv(
            "ANALYTICS_CORS_ORIGINS",
            "http://localhost:8080,http://127.0.0.1:8080,http://localhost:5173,http://127.0.0.1:5173",
        ).split(",")
        if origin.strip()
    ]
    application.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Accept", "Content-Type"],
    )

    @application.middleware("http")
    async def add_security_headers(request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    @application.get("/health")
    def health() -> dict[str, Any]:
        store: DuckDBStore = application.state.store
        pipeline: AnalyticsPipeline = application.state.pipeline
        ingestor: StreamIngestor = application.state.ingestor
        return {
            "status": "ok",
            "duckdb_connected": True,
            "ingestor_running": ingestor.running,
            "stream_connected": ingestor.connected,
            "hydrated_sqlite_rows": ingestor.hydrated_sqlite_rows,
            "streamed_events": ingestor.streamed_events,
            "last_ingestor_error": ingestor.last_error,
            "total_events": store.total_event_count(),
            "model_ready": True,
            "model_status": pipeline.detector.status(),
        }

    @application.get("/api/ml/summary")
    def get_summary(hours: int = Query(default=24, ge=1, le=720)) -> dict[str, Any]:
        store: DuckDBStore = application.state.store
        pipeline: AnalyticsPipeline = application.state.pipeline
        summary = store.get_summary_metrics(hours=hours)
        summary["model_status"] = pipeline.detector.status()
        return summary

    @application.get("/api/ml/anomalies")
    def get_anomalies(
        limit: int = Query(default=100, ge=1, le=1000),
        min_score: float = Query(default=0.5, ge=0.0, le=1.0),
    ) -> dict[str, Any]:
        store: DuckDBStore = application.state.store
        items = store.get_anomalies(limit=limit, min_score=min_score)
        return {"count": len(items), "anomalies": items}

    @application.get("/api/ml/beacons")
    def get_beacons(limit: int = Query(default=50, ge=1, le=500)) -> dict[str, Any]:
        store: DuckDBStore = application.state.store
        items = store.get_beacons(limit=limit)
        return {"count": len(items), "beacons": items}

    @application.get("/api/ml/changepoints")
    def get_changepoints(
        hours: int = Query(default=24, ge=1, le=720),
        limit: int = Query(default=50, ge=1, le=500),
    ) -> dict[str, Any]:
        store: DuckDBStore = application.state.store
        items = store.get_changepoints(hours=hours, limit=limit)
        return {"count": len(items), "changepoints": items}

    @application.get("/api/ml/clients")
    def get_clients(limit: int = Query(default=50, ge=1, le=500)) -> dict[str, Any]:
        store: DuckDBStore = application.state.store
        items = store.get_clients(limit=limit)
        return {"count": len(items), "clients": items}

    @application.get("/api/ml/taxonomy")
    def get_taxonomy(hours: int = Query(default=24, ge=1, le=720)) -> dict[str, Any]:
        store: DuckDBStore = application.state.store
        items = store.get_taxonomy_breakdown(hours=hours)
        return {"window_hours": hours, "categories": items}

    @application.get("/api/ml/latency")
    def get_latency(hours: int = Query(default=24, ge=1, le=720)) -> dict[str, Any]:
        store: DuckDBStore = application.state.store
        stats = store.get_latency_quantiles(hours=hours)
        stats["window_hours"] = hours
        return stats

    @application.get("/api/ml/timeseries")
    def get_timeseries(hours: int = Query(default=24, ge=1, le=720)) -> dict[str, Any]:
        store: DuckDBStore = application.state.store
        buckets = store.get_timeseries(hours=hours)
        return {"window_hours": hours, "buckets": buckets}

    @application.get("/api/ml/tunneling")
    def get_tunneling(limit: int = Query(default=30, ge=1, le=300)) -> dict[str, Any]:
        store: DuckDBStore = application.state.store
        items = store.top_tunneling_apex(limit=limit)
        return {"count": len(items), "domains": items}

    @application.get("/api/ml/features/domain/{domain}")
    def get_domain_features(domain: str) -> dict[str, Any]:
        pipeline: AnalyticsPipeline = application.state.pipeline
        return pipeline.analyze_domain(domain)

    @application.post("/api/ml/ingest")
    def ingest_events(
        payload: list[LogEntry] | IngestBatchRequest = Body(...),
    ) -> dict[str, Any]:
        pipeline: AnalyticsPipeline = application.state.pipeline
        if isinstance(payload, list):
            entries = payload
        else:
            entries = payload.events or payload.queries
        return pipeline.ingest_batch(entries)

    @application.post("/api/ml/retrain")
    def retrain_model() -> dict[str, Any]:
        pipeline: AnalyticsPipeline = application.state.pipeline
        return pipeline.retrain_model()

    @application.get("/api/ml/stream")
    async def stream_ml_events() -> StreamingResponse:
        pipeline: AnalyticsPipeline = application.state.pipeline
        queue = pipeline.subscribe_sse()

        async def _event_generator() -> AsyncIterator[str]:
            try:
                yield "event: connected\ndata: {\"status\": \"ok\"}\n\n"
                while True:
                    try:
                        msg = await asyncio.wait_for(queue.get(), timeout=15.0)
                        ev_name = msg.get("event", "message")
                        data_json = json.dumps(msg.get("data", {}))
                        yield f"event: {ev_name}\ndata: {data_json}\n\n"
                    except asyncio.TimeoutError:
                        yield ": keepalive\n\n"
            finally:
                pipeline.unsubscribe_sse(queue)

        return StreamingResponse(
            _event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    return application


app = create_app()
