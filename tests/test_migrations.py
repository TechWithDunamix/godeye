"""The shipped migrations build exactly the schema the models describe (what production runs, unlike generate_schemas)."""

import sqlite3

import asyncpg
from sillo.record import DatabaseConfig, DatabaseManager, commands

from godeye.models import __models__


async def tables_in(url: str) -> set:
    if url.startswith("sqlite"):
        return {
            r[0]
            for r in sqlite3.connect(url.removeprefix("sqlite://")).execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
    connection = await asyncpg.connect(url)
    try:
        return {
            r["tablename"] for r in await connection.fetch("SELECT tablename FROM pg_tables WHERE schemaname='public'")
        }
    finally:
        await connection.close()


async def test_migrations_build_every_table_and_leave_nothing_to_make(database_url):
    db = DatabaseManager(DatabaseConfig(url=database_url, generate_schemas=False))
    db.register_models("godeye.models").set_migrations("godeye.migrations")
    await commands.migrate(db)
    assert {m._meta.db_table for m in __models__} <= await tables_in(database_url)
    plan = await commands.plan(db)
    assert not [line for line in plan if "+" in str(line)], plan  # nothing left unapplied
