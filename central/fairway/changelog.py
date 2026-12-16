"""Append-only Decision Changelog helpers for incremental standalone enforcer streaming."""

from __future__ import annotations

import time
from typing import Any

from sqlalchemy import delete, func, select, text

from .models import Decision, DecisionChangelog

CHANGELOG_RETENTION_SEC = 7 * 86400  # 7 days


def _attr(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def record_decision_upsert(
    session,
    decision: Decision | dict[str, Any],
    *,
    now: int | None = None,
) -> None:
    """Append an 'upsert' changelog row for a newly created or updated active Decision."""
    ts = int(time.time()) if now is None else int(now)
    session.add(
        DecisionChangelog(
            decision_id=_attr(decision, "id"),
            op="upsert",
            target=str(_attr(decision, "target", "") or ""),
            scope=str(_attr(decision, "scope", "ip") or "ip"),
            action=str(_attr(decision, "action", "ban") or "ban"),
            challenge_difficulty=int(_attr(decision, "challenge_difficulty", 0) or 0),
            target_engines_json=str(_attr(decision, "target_engines_json", "[]") or "[]"),
            source=str(_attr(decision, "source", "") or ""),
            scenario=str(_attr(decision, "scenario", "") or ""),
            reason=str(_attr(decision, "reason", "") or ""),
            expires_at=int(_attr(decision, "expires_at", 0) or 0),
            created_at=ts,
        )
    )


def record_decision_delete(
    session,
    decision: Decision | dict[str, Any],
    *,
    now: int | None = None,
) -> None:
    """Append a 'delete' tombstone row when a Decision is revoked or expires."""
    ts = int(time.time()) if now is None else int(now)
    session.add(
        DecisionChangelog(
            decision_id=_attr(decision, "id"),
            op="delete",
            target=str(_attr(decision, "target", "") or ""),
            scope=str(_attr(decision, "scope", "ip") or "ip"),
            action=str(_attr(decision, "action", "ban") or "ban"),
            challenge_difficulty=int(_attr(decision, "challenge_difficulty", 0) or 0),
            target_engines_json=str(_attr(decision, "target_engines_json", "[]") or "[]"),
            source=str(_attr(decision, "source", "") or ""),
            scenario=str(_attr(decision, "scenario", "") or ""),
            reason=str(_attr(decision, "reason", "") or ""),
            expires_at=int(_attr(decision, "expires_at", 0) or 0),
            created_at=ts,
        )
    )


def get_changelog_bounds(session) -> tuple[int, int, int]:
    """Return (min_id, max_id, high_water) for DecisionChangelog.

    When the table is empty (e.g. after 7-day pruning), queries the PostgreSQL
    sequence's last allocated value so startup cursors never lag behind the next
    assigned ID and never falsely trigger a full_sync on the next poll.
    """
    min_cl_id, max_cl_id = session.execute(
        select(func.min(DecisionChangelog.id), func.max(DecisionChangelog.id))
    ).one()
    min_id = int(min_cl_id) if min_cl_id is not None else 0
    max_id = int(max_cl_id) if max_cl_id is not None else 0
    high_water = max_id
    if high_water == 0:
        try:
            with session.begin_nested():
                row = session.execute(
                    text("SELECT last_value, is_called FROM decision_changelog_id_seq")
                ).one_or_none()
                if row is not None and bool(row[1]):
                    high_water = int(row[0] or 0)
        except Exception:
            pass
    return min_id, max_id, high_water


def prune_decision_changelog(session, *, now: int | None = None) -> int:
    """Delete changelog entries older than CHANGELOG_RETENTION_SEC."""
    ts = int(time.time()) if now is None else int(now)
    cutoff = ts - CHANGELOG_RETENTION_SEC
    res = session.execute(
        delete(DecisionChangelog).where(DecisionChangelog.created_at < cutoff)
    )
    return int(res.rowcount or 0)
