"""GodEye's settings, from the environment (or .env, which Sillo loads itself). Every name starts with GODEYE_ except DATABASE_URL."""

from __future__ import annotations

from sillo.config import Config, Field


class Settings(Config):
    database_url: str = Field("sqlite://storage/godeye.db", alias="DATABASE_URL")
    #: Create tables at start-up instead of through migrations: tests and throwaway setups only.
    generate_schemas: bool = False
    #: Bearer tokens Nobus uses for the management API, comma separated (several allow rotating them). Never an agent key.
    management_tokens: str = ""
    #: Secret mixed into every agent-key hash, so a leaked database alone can't verify guesses. Keep it out of the database.
    key_pepper: str = "change-me"
    #: Shown in the key: gde_<environment>_…
    key_environment: str = "live"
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

    def tokens(self) -> list[str]:
        return [t.strip() for t in self.management_tokens.split(",") if t.strip()]
