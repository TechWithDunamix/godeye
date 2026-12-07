"""Pages and time ranges, the same on every list endpoint: ``?page=&per_page=`` and ``?since=&until=`` (ISO 8601)."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from sillo import Query

from godeye.core.clock import now, parse
from godeye.core.errors import ApiError

MAX_PER_PAGE = 500


def page_params(page=Query(1, type=int, ge=1), per_page=Query(50, type=int, ge=1, le=MAX_PER_PAGE)) -> dict[str, int]:
    return {"page": page, "per_page": per_page}


def range_params(since=Query(None, type=str), until=Query(None, type=str)) -> tuple[datetime, datetime]:
    """The window asked for; by default the last 24 hours. At most 400 days."""
    try:
        end = parse(until) or now()
        start = parse(since) or end - timedelta(hours=24)
    except ValueError as exc:
        raise ApiError(
            422, "invalid_request", "since and until are ISO 8601 times, like 2026-12-01T10:00:00Z."
        ) from exc
    if start > end:
        raise ApiError(422, "invalid_request", "since is after until.")
    if end - start > timedelta(days=400):
        raise ApiError(422, "invalid_request", "A range covers at most 400 days.")
    return start, end


async def paged(queryset, paging: dict[str, int], render) -> dict[str, Any]:
    total = await queryset.count()
    rows = await queryset.offset((paging["page"] - 1) * paging["per_page"]).limit(paging["per_page"])
    return {
        "data": [render(r) for r in rows],
        "page": paging["page"],
        "per_page": paging["per_page"],
        "total": total,
        "pages": (total + paging["per_page"] - 1) // paging["per_page"],
    }
