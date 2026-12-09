"""GodEye's settings, from the environment (or .env, which Sillo loads itself). Every name starts with GODEYE_ except DATABASE_URL."""

from __future__ import annotations

import os

from sillo.config import Config

#: Where the database is when neither DATABASE_URL nor GODEYE_DATABASE_URL is set: a local file, for development.
DEFAULT_DATABASE_URL = "sqlite://storage/godeye.db"


class Settings(Config):
    #: DATABASE_URL (the usual name, and what docker-compose sets) or GODEYE_DATABASE_URL. The env prefix alone would only read
    #: the second, so the first is picked up below.
    database_url: str = DEFAULT_DATABASE_URL
    #: Create tables at start-up instead of through migrations: tests and throwaway setups only.
    generate_schemas: bool = False
    #: Bearer tokens Nobus uses for the management API, comma separated (several allow rotating them). Never an agent key.
    management_tokens: str = ""
    #: Secret mixed into every agent-key hash, so a leaked database alone can't verify guesses. Keep it out of the database.
    key_pepper: str = "change-me"
    #: Shown in the key: gde_<environment>_…
    key_environment: str = "live"
    #: How long a read token from signing in with an agent's username and password lasts.
    access_token_minutes: int = 60
    #: Wrong passwords in a row before sign-in for that username is locked, and for how long.
    login_max_failures: int = 10
    login_lock_minutes: int = 15
    #: Redis for the analytics cache; empty uses an in-process cache.
    redis_url: str = ""
    #: An agent is offline after this many seconds without a heartbeat.
    offline_after_seconds: int = 120
    #: How long rotate-key keeps the old key working, when the caller doesn't say.
    rotation_grace_seconds: int = 0
    #: Days each kind of data is kept.
    retention_raw_metrics_days: int = 7
    retention_rollups_days: int = 400
    retention_events_days: int = 90
    retention_logs_days: int = 30
    retention_health_days: int = 30
    retention_batches_days: int = 14
    #: Limits on one ingest request.
    max_batch_items: int = 5000
    max_body_bytes: int = 8 * 1024 * 1024
    #: Run the scheduler inside the web process. Off in production with several workers: run `sillo schedule:run` once instead.
    run_scheduler: bool = False
    debug: bool = False

    class Env:
        env_prefix = "GODEYE_"

    def model_post_init(self, context: object, /) -> None:
        super().model_post_init(context)
        # Only when nothing else chose the database: GODEYE_DATABASE_URL and a value passed in directly both win.
        plain = os.environ.get("DATABASE_URL")
        if plain and self.database_url == DEFAULT_DATABASE_URL:
            object.__setattr__(self, "database_url", plain)

    def tokens(self) -> list[str]:
        return [t.strip() for t in self.management_tokens.split(",") if t.strip()]
