"""Shared pytest fixtures using a fast session-scoped template SQLite DB copy."""

from __future__ import annotations

import re
import shutil
from pathlib import Path
from typing import Any

import pytest

from securelab import create_app
from securelab.config import TestConfig
from securelab.db import init_db


@pytest.fixture(scope="session")
def template_db(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Seed one SQLite template database (with real scrypt hashes) per test session."""
    db_path = tmp_path_factory.mktemp("seed_template") / "template_securelab.db"
    init_db(db_path)
    return db_path


@pytest.fixture()
def app(tmp_path: Path, template_db: Path):
    db_file = tmp_path / "test_securelab.db"
    shutil.copy2(template_db, db_file)

    class LocalTestConfig(TestConfig):
        DATABASE_PATH = db_file

    application = create_app(LocalTestConfig)
    yield application


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def csrf_token(client) -> str:
    resp = client.get("/")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    match = re.search(r'<meta name="csrf-token" content="([^"]+)">', html)
    assert match is not None, "Expected CSRF meta token on dashboard page"
    return match.group(1)


def post_json(client, url: str, payload: dict[str, Any], csrf_token: str):
    return client.post(
        url,
        json=payload,
        headers={"X-CSRF-Token": csrf_token},
    )
