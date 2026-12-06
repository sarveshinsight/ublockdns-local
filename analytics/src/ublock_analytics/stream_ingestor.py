"""Async Go SSE + cursor stream ingestor with optional read-only SQLite WAL hydration."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sqlite3
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

from ublock_analytics.config import AnalyticsConfig
from ublock_analytics.pipeline import AnalyticsPipeline

logger = logging.getLogger("ublock_analytics.ingestor")


class StreamIngestor:
    """Consumes Go /api/stream/queries SSE + /api/stream/since catchup + SQLite WAL hydration."""

    SQLITE_STATE_KEY = "last_sqlite_id"
    GO_STATE_KEY = "last_go_id"

    def __init__(
        self,
        config: AnalyticsConfig,
        pipeline: AnalyticsPipeline,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.config = config
        self.pipeline = pipeline
        self._external_client = http_client
        self._stop_event = asyncio.Event()
        self._tasks: list[asyncio.Task[Any]] = []
        self.running = False
        self.connected = False
        self.last_error: str | None = None
        self.hydrated_sqlite_rows = 0
        self.streamed_events = 0

    def _auth_headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.config.stream_token:
            headers["Authorization"] = f"Bearer {self.config.stream_token}"
        return headers

    def hydrate_from_sqlite(self) -> int:
        """Read-only SQLite WAL hydration from existing ublockdns.db if configured & present."""
        db_path = self.config.sqlite_path
        if not db_path or not os.path.exists(db_path):
            return 0

        resolved = Path(db_path).resolve().as_posix()
        # Preserve drive letter colon on Windows while encoding spaces/reserved chars
        if len(resolved) >= 2 and resolved[1] == ":":
            uri_path = resolved[:2] + quote(resolved[2:], safe="/")
        else:
            uri_path = quote(resolved, safe="/")
        uri = f"file:{uri_path}?mode=ro"

        total_loaded = 0
        conn = sqlite3.connect(uri, uri=True, timeout=5.0)
        conn.row_factory = sqlite3.Row
        try:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            if "query_logs" not in tables:
                return 0

            col_rows = conn.execute("PRAGMA table_info(query_logs)").fetchall()
            cols = {row[1] for row in col_rows}

            select_cols = [
                "id",
                "domain",
                "type",
                "action",
                "speed",
                "rule",
                "list_id",
                "time",
            ]
            optional_cols = (
                "timestamp_ms",
                "client_ip",
                "rcode",
                "latency_ms",
                "cached",
                "answer_count",
                "seen",
            )
            active_cols = [c for c in select_cols if c in cols] + [
                c for c in optional_cols if c in cols
            ]
            if "id" not in active_cols or "domain" not in active_cols:
                return 0

            cursor_str = self.pipeline.store.get_state(self.SQLITE_STATE_KEY)
            last_id = int(cursor_str) if cursor_str and cursor_str.isdigit() else 0

            col_sql = ", ".join(active_cols)
            while True:
                rows = conn.execute(
                    f"SELECT {col_sql} FROM query_logs WHERE id > ? ORDER BY id ASC LIMIT 2000",
                    (last_id,),
                ).fetchall()
                if not rows:
                    break

                batch: list[dict[str, Any]] = []
                max_row_id = last_id
                for row in rows:
                    d = dict(row)
                    row_id = int(d.get("id") or 0)
                    if row_id > max_row_id:
                        max_row_id = row_id
                    if not d.get("seen") and d.get("time"):
                        d["seen"] = str(d["time"])
                    batch.append(d)

                if batch:
                    self.pipeline.ingest_batch(batch)
                    total_loaded += len(batch)
                    last_id = max_row_id
                    self.pipeline.store.set_state(self.SQLITE_STATE_KEY, str(last_id))

                if len(rows) < 2000:
                    break
        finally:
            conn.close()

        if last_id > 0:
            cur_go_str = self.pipeline.store.get_state(self.GO_STATE_KEY)
            cur_go_id = int(cur_go_str) if cur_go_str and cur_go_str.isdigit() else 0
            if last_id > cur_go_id:
                self.pipeline.store.set_state(self.GO_STATE_KEY, str(last_id))

        self.hydrated_sqlite_rows += total_loaded
        return total_loaded

    async def catchup_since(self, client: httpx.AsyncClient) -> int:
        """Fetch missed LogEntry records from Go /api/stream/since cursor endpoint."""
        cursor_str = self.pipeline.store.get_state(self.GO_STATE_KEY)
        after_id = int(cursor_str) if cursor_str and cursor_str.isdigit() else 0
        total_caught_up = 0

        while not self._stop_event.is_set():
            url = f"{self.config.go_api_url}/api/stream/since"
            resp = await client.get(
                url,
                params={"after_id": after_id, "limit": 2000},
                headers=self._auth_headers(),
                timeout=10.0,
            )
            resp.raise_for_status()
            payload = resp.json()
            if isinstance(payload, dict):
                items = payload.get("events") or payload.get("queries") or []
            elif isinstance(payload, list):
                items = payload
            else:
                items = []

            if not items:
                break

            await asyncio.to_thread(self.pipeline.ingest_batch, items)
            total_caught_up += len(items)
            self.streamed_events += len(items)

            max_id = max(int(item.get("id") or 0) for item in items)
            if max_id > after_id:
                after_id = max_id
                self.pipeline.store.set_state(self.GO_STATE_KEY, str(after_id))

            if len(items) < 2000:
                break

        return total_caught_up

    async def _consume_sse_once(self, client: httpx.AsyncClient) -> None:
        url = f"{self.config.go_api_url}/api/stream/queries"
        headers = self._auth_headers()
        headers["Accept"] = "text/event-stream"

        buffer: list[dict[str, Any]] = []
        last_flush = asyncio.get_running_loop().time()

        async def _flush_buffer() -> None:
            nonlocal buffer, last_flush
            if not buffer:
                return
            batch = buffer
            buffer = []
            last_flush = asyncio.get_running_loop().time()
            await asyncio.to_thread(self.pipeline.ingest_batch, batch)
            self.streamed_events += len(batch)
            max_id = max(int(item.get("id") or 0) for item in batch)
            if max_id > 0:
                cur_str = self.pipeline.store.get_state(self.GO_STATE_KEY)
                cur_id = int(cur_str) if cur_str and cur_str.isdigit() else 0
                if max_id > cur_id:
                    self.pipeline.store.set_state(self.GO_STATE_KEY, str(max_id))

        async with client.stream(
            "GET", url, headers=headers, timeout=httpx.Timeout(None, connect=10.0)
        ) as resp:
            resp.raise_for_status()
            self.connected = True
            self.last_error = None

            event_name = ""
            data_lines: list[str] = []
            sse_id: str | None = None

            async for line in resp.aiter_lines():
                if self._stop_event.is_set():
                    break

                if line == "":
                    if data_lines:
                        raw_data = "\n".join(data_lines)
                        data_lines.clear()
                        if event_name in {"", "query", "message"}:
                            try:
                                parsed = json.loads(raw_data)
                                if isinstance(parsed, dict):
                                    if (
                                        sse_id
                                        and sse_id.isdigit()
                                        and not parsed.get("id")
                                    ):
                                        parsed["id"] = int(sse_id)
                                    buffer.append(parsed)
                            except json.JSONDecodeError:
                                logger.debug("Skipping non-JSON SSE data frame")
                        event_name = ""
                        sse_id = None
                elif line.startswith(":"):
                    pass
                elif line.startswith("event:"):
                    event_name = line[6:].strip()
                elif line.startswith("data:"):
                    data_lines.append(line[5:].lstrip())
                elif line.startswith("id:"):
                    sse_id = line[3:].strip()

                now = asyncio.get_running_loop().time()
                if len(buffer) >= 64 or (buffer and (now - last_flush) >= 0.25):
                    await _flush_buffer()

            await _flush_buffer()

    async def _run_stream_loop(self) -> None:
        backoff = 1.0
        owns_client = self._external_client is None
        client = self._external_client or httpx.AsyncClient()
        try:
            try:
                loaded = await asyncio.to_thread(self.hydrate_from_sqlite)
                if loaded:
                    logger.info("Hydrated %d historical rows from SQLite WAL", loaded)
            except Exception as exc:
                self.last_error = f"sqlite_hydration: {exc}"
                logger.warning("SQLite WAL hydration failed: %s", exc)

            while not self._stop_event.is_set():
                try:
                    await self.catchup_since(client)
                    await self._consume_sse_once(client)
                    backoff = 1.0
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self.connected = False
                    self.last_error = str(exc)
                    logger.debug(
                        "Go stream unavailable (%s); reconnecting in %.1fs",
                        exc,
                        backoff,
                    )
                    try:
                        await asyncio.wait_for(self._stop_event.wait(), timeout=backoff)
                    except asyncio.TimeoutError:
                        pass
                    backoff = min(30.0, backoff * 2.0)
        finally:
            self.connected = False
            if owns_client:
                await client.aclose()

    async def _run_maintenance_loop(self) -> None:
        last_prune = asyncio.get_running_loop().time()
        while not self._stop_event.is_set():
            try:
                await asyncio.wait_for(
                    self._stop_event.wait(), timeout=self.config.summary_tick_s
                )
                break
            except asyncio.TimeoutError:
                pass

            try:
                summary = await asyncio.to_thread(
                    self.pipeline.store.get_summary_metrics, 24
                )
                summary["model_status"] = self.pipeline.detector.status()
                self.pipeline.broadcast_sse("summary", summary)
            except Exception as exc:
                logger.debug("Summary tick broadcast failed: %s", exc)

            now = asyncio.get_running_loop().time()
            if (now - last_prune) >= 3600.0:
                last_prune = now
                try:
                    await asyncio.to_thread(
                        self.pipeline.store.prune_older_than,
                        self.config.retention_hours,
                    )
                    await asyncio.to_thread(self.pipeline.prune_memory)
                except Exception as exc:
                    logger.warning("Retention prune error: %s", exc)

    async def start(self) -> None:
        """Start background stream ingestion and maintenance tasks."""
        if self.running:
            return
        self._stop_event.clear()
        self.running = True
        if not self.config.disable_ingestor:
            self._tasks.append(asyncio.create_task(self._run_stream_loop()))
        self._tasks.append(asyncio.create_task(self._run_maintenance_loop()))

    async def stop(self) -> None:
        """Signal background tasks to exit cleanly."""
        self._stop_event.set()
        self.running = False
        for task in self._tasks:
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
