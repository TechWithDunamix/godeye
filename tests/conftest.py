import asyncio
import os
import uuid

import asyncpg
import pytest
from sillo.testclient import TestClient

from godeye.config import Settings
from godeye.main import create_app

MANAGEMENT = "gdm_test_management_token_0123456789"


#: Set to a PostgreSQL server (postgres://user:pass@host:port/postgres) to run every test on its own fresh PostgreSQL database.
POSTGRES = os.environ.get("GODEYE_TEST_POSTGRES")


async def _admin(sql: str) -> None:
    connection = await asyncpg.connect(POSTGRES)
    try:
        await connection.execute(sql)
    finally:
        await connection.close()


@pytest.fixture
def database_url(tmp_path):
    if not POSTGRES:
        yield f"sqlite://{tmp_path / 'godeye.db'}"
        return
    name = "godeye_test_" + uuid.uuid4().hex[:12]
    asyncio.run(_admin(f'CREATE DATABASE "{name}"'))
    yield POSTGRES.rsplit("/", 1)[0] + "/" + name
    asyncio.run(_admin(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))


@pytest.fixture
def settings(database_url, monkeypatch):
    monkeypatch.setenv("SILLO_ENV_FILE", "")
    return Settings(
        database_url=database_url,
        management_tokens=MANAGEMENT,
        key_pepper="test-pepper",
        generate_schemas=True,
        offline_after_seconds=120,
    )


@pytest.fixture
def app(settings):
    return create_app(settings)


@pytest.fixture
def client(app):
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def manage():
    return {"Authorization": f"Bearer {MANAGEMENT}"}
