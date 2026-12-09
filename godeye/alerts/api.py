"""Alerts for Nobus: /api/v1/alerts."""

from __future__ import annotations

from sillo import Depend, HttpContext, Query, Router

from godeye.core.auth import reader_of, require_reader
from godeye.core.clock import iso
from godeye.core.errors import ApiError
from godeye.core.paging import page_params, paged
from godeye.models import Alert

router = Router(prefix="/api/v1/alerts", tags=["alerts"], dependencies=[Depend(require_reader, get_context=True)])


def view(a: Alert) -> dict:
    return {
        "id": a.id,
        "agent_id": a.agent_id,
        "rule": a.rule,
        "severity": a.severity,
        "status": a.status,
        "title": a.title,
        "details": a.details,
        "opened_at": iso(a.opened_at),
        "last_seen_at": iso(a.last_seen_at),
        "resolved_at": iso(a.resolved_at),
    }


@router.get("/", summary="Alerts, newest first: open by default")
async def alerts(
    ctx: HttpContext,
    status=Query("open", type=str, pattern="^(open|resolved|all)$"),
    agent_id=Query(None, type=str, max_length=32),
    severity=Query(None, type=str, pattern="^(info|warning|critical)$"),
    rule=Query(None, type=str, max_length=64),
    paging=Depend(page_params),
):
    reader = reader_of(ctx)
    if reader is not None:
        if agent_id and agent_id != reader.id:
            raise ApiError(403, "forbidden", "A read token only reads its own agent's data.")
        agent_id = reader.id
    rows = Alert.all().order_by("-opened_at")
    if status != "all":
        rows = rows.filter(status=status)
    for column, value in (("agent_id", agent_id), ("severity", severity), ("rule", rule)):
        if value:
            rows = rows.filter(**{column: value})
    return await paged(rows, paging, view)
