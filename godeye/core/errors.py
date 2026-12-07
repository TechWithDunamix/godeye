"""One error shape for every failure: ``{"error": <code>, "message": <words>, "details": <anything>}``."""

from __future__ import annotations

import logging

from sillo import HttpContext, RequestValidationError, json
from sillo.exceptions import HTTPException

logger = logging.getLogger("godeye")

CODES = {
    400: "bad_request",
    401: "unauthorized",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    409: "conflict",
    413: "payload_too_large",
    422: "invalid_request",
    429: "rate_limited",
    503: "unavailable",
}


class ApiError(HTTPException):
    """An error with a machine-readable code: ``raise ApiError(404, "agent_not_found", "No agent agt_…")``."""

    def __init__(self, status: int, code: str, message: str, details=None, headers: dict | None = None) -> None:
        super().__init__(status_code=status, detail=message, headers=headers or {})
        self.code = code
        self.details = details


def body(status: int, code: str, message: str, details=None):
    return {"error": code, "message": message, "details": details}


def install(app) -> None:
    @app.add_exception_handler(ApiError)
    async def api_error(ctx: HttpContext, exc: ApiError):
        return json(
            body(exc.status_code, exc.code, str(exc.detail), exc.details),
            status_code=exc.status_code,
            headers=exc.headers or None,
        )

    @app.add_exception_handler(HTTPException)
    async def http_error(ctx: HttpContext, exc: HTTPException):
        message = exc.detail if isinstance(exc.detail, str) else CODES.get(exc.status_code, "error").replace("_", " ")
        details = None if isinstance(exc.detail, str) else exc.detail
        return json(
            body(exc.status_code, CODES.get(exc.status_code, "error"), message, details),
            status_code=exc.status_code,
            headers=exc.headers or None,
        )

    @app.add_exception_handler(RequestValidationError)
    async def invalid(ctx: HttpContext, exc: RequestValidationError):
        details = [
            {"loc": list(e.get("loc", [])), "message": e.get("msg", ""), "type": e.get("type", "")} for e in exc.errors
        ]
        return json(body(422, "invalid_request", "The request didn't validate.", details), status_code=422)

    @app.add_exception_handler(404)
    async def missing(ctx: HttpContext, exc):
        if isinstance(exc, ApiError):  # a 404 of our own (agent_not_found…) keeps its code
            return await api_error(ctx, exc)
        return json(body(404, "not_found", "No such endpoint."), status_code=404)

    @app.add_exception_handler(Exception)
    async def crashed(ctx: HttpContext, exc: Exception):
        logger.exception("unhandled error on %s %s", ctx.method, ctx.url.path)
        return json(body(500, "internal_error", "Something went wrong on GodEye's side."), status_code=500)
