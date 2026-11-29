"""Alert persistence shared by the HTTP API and the background collectors."""
import hashlib
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app import feedback
from app.config import settings
from app.models import Alert, AuditLog, aware, utcnow
from app.pipeline import dispatch
from app.schemas import AlertIn


def raw_of(alert: AlertIn) -> dict[str, Any]:
    extra = dict(alert.model_extra or {})
    extra.pop("alerts", None)
    merged = {**extra, **alert.raw}
    return merged


def fingerprint(alert: AlertIn) -> str:
    parts = [alert.source, alert.title, alert.severity, alert.src_ip, alert.dst_ip, alert.user, alert.host, alert.domain, alert.file_hash]
    return hashlib.sha256("|".join((p or "").strip().lower() for p in parts).encode()).hexdigest()


def alert_row(alert: AlertIn) -> Alert:
    when = aware(alert.event_time).astimezone(timezone.utc) if alert.event_time else datetime.now(timezone.utc)
    return Alert(
        fingerprint=fingerprint(alert),
        rule_key=feedback.rule_key(alert.source, alert.title),
        last_seen=when,
        external_id=alert.external_id,
        source=alert.source,
        title=alert.title,
        description=alert.description,
        severity=alert.severity,
        status=alert.status or "new",
        event_time=when,
        src_ip=alert.src_ip,
        dst_ip=alert.dst_ip,
        user_name=alert.user,
        host=alert.host,
        domain=alert.domain,
        file_hash=alert.file_hash,
        raw=raw_of(alert),
    )


async def store_alerts(session: AsyncSession, alerts: list[AlertIn], action: str, actor: str, dedup: bool = True) -> tuple[list[Alert], int, int]:
    """Persist alerts and run the pipeline. Returns (rows, folded, skipped).

    Alerts already stored with the same (source, external_id) are skipped, so collectors can re-read overlapping
    windows safely; repeats with the same fingerprint inside the dedup window are folded into dup_count."""
    window = timedelta(minutes=settings.dedup_window_minutes)
    rows: dict[uuid.UUID, Alert] = {}
    fresh: list[Alert] = []
    folded = skipped = 0
    for alert in alerts:
        if dedup and alert.external_id and await session.scalar(
            select(Alert.id).where(Alert.source == alert.source, Alert.external_id == alert.external_id).limit(1)
        ):
            skipped += 1
            continue
        row = alert_row(alert)
        existing = None
        if dedup:
            existing = await session.scalar(
                select(Alert)
                .where(Alert.fingerprint == row.fingerprint, Alert.last_seen >= row.event_time - window,
                       Alert.last_seen <= row.event_time + window)
                .order_by(Alert.last_seen.desc())
                .limit(1)
            )
        if existing:
            existing.dup_count += 1
            existing.last_seen = max(aware(existing.last_seen), row.event_time)
            rows[existing.id] = existing
            folded += 1
        else:
            session.add(row)
            await session.flush()
            rows[row.id] = row
            fresh.append(row)
    if fresh or folded:  # collectors re-reading old events should not spam the audit log
        session.add(
            AuditLog(
                actor=actor, action=action, target_type="alert", target_id=None,
                note=f"Stored {len(fresh)} new alert(s), folded {folded} duplicate(s)",
                detail={"ids": [str(r.id) for r in fresh]}, created_at=utcnow(),
            )
        )
    await session.commit()
    if fresh:
        await dispatch(session, [r.id for r in fresh])
    for row in rows.values():
        await session.refresh(row)
    return list(rows.values()), folded, skipped
