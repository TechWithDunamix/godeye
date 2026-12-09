"""Analytics: /api/v1/analytics/…, over every agent or ``?agent_id=`` / ``?external_reference=``. A read token gets its own agent."""

from __future__ import annotations

from sillo import Depend, HttpContext, Query, Router
from sillo.cache import cache

from godeye.analytics import service
from godeye.core.auth import reader_of, require_reader, settings_of
from godeye.core.errors import ApiError
from godeye.core.paging import range_params

router = Router(prefix="/api/v1/analytics", tags=["analytics"], dependencies=[Depend(require_reader, get_context=True)])

CACHE_SECONDS = 30


def scope_params(
    agent_id=Query(None, type=str, max_length=32), external_reference=Query(None, type=str, max_length=200)
):
    return agent_id, external_reference


def window_minute(window):
    """The window with seconds dropped, so calls within the same minute share a cached answer."""
    start, end = window
    return start.replace(second=0, microsecond=0), end.replace(second=0, microsecond=0)


@cache(ttl=CACHE_SECONDS, namespace="godeye.analytics")
async def compute(report: str, start, end, agent_id, external_reference, offline_after: int, limit: int):
    agents = await service.scope(agent_id, external_reference)
    if report == "overview":
        return await service.overview(start, end, agents, offline_after)
    if report == "top_source_ips":
        return await service.top_source_ips(start, end, agents, limit)
    if report == "dashboard":
        return await service.dashboard(start, end, agents, limit)
    return await getattr(service, report)(start, end, agents)


def limit_to_reader(ctx, scoped):
    """A read token sees only its own agent: asking for another one is refused, not quietly answered for its own."""
    agent = reader_of(ctx)
    if agent is None:
        return scoped
    agent_id, external_reference = scoped
    if (agent_id and agent_id != agent.id) or (external_reference and external_reference != agent.external_reference):
        raise ApiError(403, "forbidden", "A read token only reads its own agent's data.")
    return agent.id, None


async def run(ctx, report, window, scoped, limit: int = 20):
    scoped = limit_to_reader(ctx, scoped)
    if report == "dashboard" and scoped[0]:
        # One agent's dashboard is cheap and is read next to its live event list: always current, never cached.
        agents = await service.scope(*scoped)
        return await service.dashboard(*window, agents, limit)
    start, end = window_minute(window)
    return await compute(report, start, end, scoped[0], scoped[1], settings_of(ctx).offline_after_seconds, limit)


@router.get("/overview/", summary="Agents by status and connection, requests, blocks, events and open alerts")
async def overview(ctx: HttpContext, window=Depend(range_params), scoped=Depend(scope_params)):
    return await run(ctx, "overview", window, scoped)


@router.get("/traffic/", summary="Requests, blocks and response classes per hour (from open-appsec's counters)")
async def traffic(ctx: HttpContext, window=Depend(range_params), scoped=Depend(scope_params)):
    return await run(ctx, "traffic", window, scoped)


@router.get("/attacks/", summary="Security events per hour, and attacks by type from the counters")
async def attacks(ctx: HttpContext, window=Depend(range_params), scoped=Depend(scope_params)):
    return await run(ctx, "attacks", window, scoped)


@router.get("/attack-categories/", summary="Security events by incident type")
async def attack_categories(ctx: HttpContext, window=Depend(range_params), scoped=Depend(scope_params)):
    return await run(ctx, "attack_categories", window, scoped)


@router.get("/top-source-ips/", summary="The source addresses behind the most security events")
async def top_source_ips(
    ctx: HttpContext, window=Depend(range_params), scoped=Depend(scope_params), limit=Query(20, type=int, ge=1, le=500)
):
    return await run(ctx, "top_source_ips", window, scoped, limit)


@router.get("/blocked-requests/", summary="Blocked requests per hour and by protection")
async def blocked_requests(ctx: HttpContext, window=Depend(range_params), scoped=Depend(scope_params)):
    return await run(ctx, "blocked_requests", window, scoped)


@router.get("/threat-levels/", summary="Requests by threat level (counters) and events by severity")
async def threat_levels(ctx: HttpContext, window=Depend(range_params), scoped=Depend(scope_params)):
    return await run(ctx, "threat_levels", window, scoped)


@router.get(
    "/dashboard/",
    summary="An AppSec dashboard: traffic, malicious activity, actions, top sources, timeline, levels, assets",
)
async def dashboard(
    ctx: HttpContext, window=Depend(range_params), scoped=Depend(scope_params), limit=Query(10, type=int, ge=1, le=100)
):
    return await run(ctx, "dashboard", window, scoped, limit)
