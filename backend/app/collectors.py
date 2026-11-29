"""Alert collectors: pull alerts from real systems on a schedule and feed them through the normal pipeline.

Each collector returns AlertIn-shaped dicts plus a new cursor. Events are idempotent: the pipeline skips anything
already stored with the same (source, external_id), so overlapping windows and restarts never import twice.
Failures are recorded and retried with backoff; they never crash the app.
"""
import asyncio
import hashlib
import json
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from sqlalchemy import select

from app.adapters import ADAPTERS
from app.config import settings
from app.db import SessionLocal
from app.ingest import store_alerts
from app.models import CollectorState, aware, utcnow
from app.schemas import AlertIn

log = logging.getLogger("uvicorn.error")
MAX_PAGES = 5
READ_ONLY_PREFIXES = ("Describe", "List", "Get", "Head", "Lookup", "BatchGet")  # noisy CloudTrail reads


def make_client(verify: bool = True) -> httpx.AsyncClient:  # tests replace this to inject a mock transport
    return httpx.AsyncClient(timeout=20, verify=verify)


def _dig(obj: Any, path: str) -> Any:
    for part in filter(None, path.split(".")):
        obj = obj.get(part) if isinstance(obj, dict) else None
    return obj


def _iso(ms: float) -> str:
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).isoformat()


def _normalise(adapter: str, records: list[dict], id_of: Callable[[dict], Any] | None = None) -> list[dict]:
    out = []
    for rec in records:
        alert = ADAPTERS[adapter](rec) if adapter in ADAPTERS else dict(rec)
        if not alert.get("external_id"):  # always idempotent, even for sources without ids
            ident = id_of(rec) if id_of else None
            alert["external_id"] = str(ident)[:128] if ident else hashlib.sha256(json.dumps(rec, sort_keys=True, default=str).encode()).hexdigest()[:32]
        out.append(alert)
    return out


# ---------------- Elasticsearch / OpenSearch / Wazuh indexer ----------------
async def _elastic(client: httpx.AsyncClient, cursor: dict) -> tuple[list[dict], dict]:
    since = cursor.get("since") or (utcnow() - timedelta(minutes=settings.elastic_lookback_minutes)).isoformat()
    field, batch = settings.elastic_time_field, settings.elastic_batch
    headers = {"Authorization": f"ApiKey {settings.elastic_api_key}"} if settings.elastic_api_key else {}
    auth = (settings.elastic_username, settings.elastic_password) if settings.elastic_username and not settings.elastic_api_key else None
    records: list[dict] = []
    for _ in range(MAX_PAGES):
        body = {"size": batch, "sort": [{field: {"order": "asc"}}],
                "query": {"bool": {"filter": [{"range": {field: {"gte": since}}}, {"query_string": {"query": settings.elastic_query}}]}}}
        resp = await client.post(f"{settings.elastic_url.rstrip('/')}/{settings.elastic_index}/_search", json=body, headers=headers, auth=auth)
        resp.raise_for_status()
        hits = resp.json()["hits"]["hits"]
        for hit in hits:
            src = dict(hit.get("_source") or {})
            src.setdefault("id", hit["_id"])
            records.append(src)
        if hits and hits[-1].get("sort"):
            last = _iso(hits[-1]["sort"][0])
            since = (datetime.fromisoformat(last) + timedelta(milliseconds=1)).isoformat() if len(hits) >= batch and last == since else last
        if len(hits) < batch:
            break
    return _normalise(settings.elastic_adapter, records, lambda r: r.get("id")), {"since": since}


# ---------------- generic REST/JSON ----------------
async def _http(client: httpx.AsyncClient, cursor: dict) -> tuple[list[dict], dict]:
    started = utcnow().isoformat()
    headers = json.loads(settings.http_collector_headers or "{}")
    params = {settings.http_collector_since_param: cursor["since"]} if settings.http_collector_since_param and cursor.get("since") else {}
    resp = await client.get(settings.http_collector_url, headers=headers, params=params)
    resp.raise_for_status()
    records = _dig(resp.json(), settings.http_collector_records_path) if settings.http_collector_records_path else resp.json()
    if not isinstance(records, list):
        raise ValueError("records path did not resolve to a JSON list")
    records = [r for r in records if isinstance(r, dict)]
    return _normalise(settings.http_collector_adapter, records, lambda r: _dig(r, settings.http_collector_id_field)), {"since": started}


# ---------------- AWS CloudTrail ----------------
def _boto_client() -> Any:  # tests replace this; boto3 is an optional dependency (pip install ".[aws]")
    import boto3

    kw = {"region_name": settings.aws_region}
    if settings.aws_access_key_id and settings.aws_secret_access_key:
        kw |= {"aws_access_key_id": settings.aws_access_key_id, "aws_secret_access_key": settings.aws_secret_access_key}
        if settings.aws_session_token:
            kw["aws_session_token"] = settings.aws_session_token
    return boto3.client("cloudtrail", **kw)


async def _aws(_client: httpx.AsyncClient, cursor: dict) -> tuple[list[dict], dict]:
    end = utcnow()
    start = aware(datetime.fromisoformat(cursor["since"])) if cursor.get("since") else end - timedelta(minutes=settings.aws_lookback_minutes)

    def work() -> list[dict]:
        trail, token, events = _boto_client(), None, []
        for _ in range(MAX_PAGES):
            kw: dict[str, Any] = {"StartTime": start, "EndTime": end, "MaxResults": 50}
            if token:
                kw["NextToken"] = token
            resp = trail.lookup_events(**kw)
            events += resp.get("Events", [])
            token = resp.get("NextToken")
            if not token:
                break
        return events

    records = []
    for event in await asyncio.to_thread(work):
        rec = json.loads(event["CloudTrailEvent"]) if isinstance(event.get("CloudTrailEvent"), str) else dict(event.get("CloudTrailEvent") or {})
        if rec.get("eventName") and not str(rec["eventName"]).startswith(READ_ONLY_PREFIXES):
            records.append(rec)
    records.sort(key=lambda r: r.get("eventTime", ""))
    return _normalise("cloudtrail", records), {"since": end.isoformat()}


@dataclass(frozen=True)
class Collector:
    name: str
    label: str
    configured: Callable[[], bool]
    interval: Callable[[], int]
    fetch: Callable[[httpx.AsyncClient, dict], Awaitable[tuple[list[dict], dict]]]
    verify: Callable[[], bool] = lambda: True
    hint: str = ""


COLLECTORS: dict[str, Collector] = {c.name: c for c in (
    Collector("elastic", "Elasticsearch / OpenSearch / Wazuh indexer", lambda: bool(settings.elastic_url), lambda: settings.elastic_poll_seconds,
              _elastic, lambda: settings.elastic_verify_tls, "Set ELASTIC_URL (+ ELASTIC_API_KEY or ELASTIC_USERNAME/ELASTIC_PASSWORD)"),
    Collector("http", "Generic REST/JSON API", lambda: bool(settings.http_collector_url), lambda: settings.http_collector_poll_seconds,
              _http, hint="Set HTTP_COLLECTOR_URL (+ HTTP_COLLECTOR_HEADERS for the API key)"),
    Collector("aws_cloudtrail", "AWS CloudTrail", lambda: settings.aws_cloudtrail_enabled, lambda: settings.aws_poll_seconds,
              _aws, hint="Set AWS_CLOUDTRAIL_ENABLED=true and AWS credentials; needs `pip install .[aws]`"),
)}


def due(state: CollectorState | None, interval: int, now: datetime | None = None) -> bool:
    """Failures back off: the wait grows with each consecutive failure (capped at 6x)."""
    if state is None or state.last_run_at is None:
        return True
    wait = timedelta(seconds=interval * (1 + min(state.failures, 5)))
    return (now or utcnow()) - aware(state.last_run_at) >= wait


async def run_collector(name: str) -> dict[str, Any]:
    spec = COLLECTORS[name]
    async with SessionLocal() as session:
        state = await session.get(CollectorState, name) or CollectorState(name=name, cursor={}, failures=0, runs=0, alerts_ingested=0)
        session.add(state)
        state.last_run_at, state.runs = utcnow(), state.runs + 1
        summary: dict[str, Any] = {"collector": name, "fetched": 0, "new": 0, "duplicates": 0, "invalid": 0, "error": None}
        try:
            async with make_client(spec.verify()) as client:
                records, cursor = await spec.fetch(client, dict(state.cursor or {}))
            alerts, invalid = [], 0
            for rec in records:
                try:
                    alerts.append(AlertIn.model_validate(rec))
                except ValueError:
                    invalid += 1
            _, folded, skipped = await store_alerts(session, alerts, f"alert.collect.{name}", f"collector:{name}")
            new = len(alerts) - folded - skipped
            state.cursor, state.last_ok_at, state.last_error, state.failures = cursor, utcnow(), None, 0
            state.alerts_ingested += new
            summary |= {"fetched": len(records), "new": new, "duplicates": folded + skipped, "invalid": invalid}
        except Exception as exc:  # recorded and retried with backoff; one broken source must not stop the others
            await session.rollback()
            summary["error"] = f"{type(exc).__name__}: {exc}"[:300]
            state = await session.get(CollectorState, name) or CollectorState(name=name, cursor={}, runs=0, alerts_ingested=0)
            session.add(state)
            state.last_run_at, state.last_error, state.failures = utcnow(), summary["error"], (state.failures or 0) + 1
            state.runs = (state.runs or 0) + 1
            log.warning("collector %s failed: %s", name, summary["error"])
        await session.commit()
    return summary


async def run_due() -> list[str]:
    ran = []
    for name, spec in COLLECTORS.items():
        if not spec.configured():
            continue
        async with SessionLocal() as session:
            state = await session.scalar(select(CollectorState).where(CollectorState.name == name))
        if due(state, spec.interval()):
            await run_collector(name)
            ran.append(name)
    return ran


async def loop() -> None:
    """Background task started with the API. Run a single API process per database, or duplicate polls will occur."""
    while True:
        try:
            await run_due()
        except Exception:  # never let the scheduler die
            log.exception("collector scheduler error")
        await asyncio.sleep(5)


async def status() -> list[dict[str, Any]]:
    async with SessionLocal() as session:
        states = {s.name: s for s in await session.scalars(select(CollectorState))}
    out = []
    for name, spec in COLLECTORS.items():
        s = states.get(name)
        out.append({"name": name, "label": spec.label, "configured": spec.configured(), "interval_seconds": spec.interval(), "hint": spec.hint,
                    "last_run_at": s.last_run_at if s else None, "last_ok_at": s.last_ok_at if s else None, "last_error": s.last_error if s else None,
                    "failures": s.failures if s else 0, "runs": s.runs if s else 0, "alerts_ingested": s.alerts_ingested if s else 0})
    return out
