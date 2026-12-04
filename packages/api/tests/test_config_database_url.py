"""The API must not ship a built-in database credential."""

import pytest

from app.config import Settings


def _settings(monkeypatch, **env):
    for name in ("DATABASE_URL", "DATABASE_URL_SYNC"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    return Settings(_env_file=None, environment="development")


def test_refuses_to_start_without_database_urls(monkeypatch):
    with pytest.raises(RuntimeError, match="DATABASE_URL and DATABASE_URL_SYNC not set"):
        _settings(monkeypatch)


def test_refuses_when_only_the_sync_url_is_missing(monkeypatch):
    with pytest.raises(RuntimeError, match="DATABASE_URL_SYNC not set"):
        _settings(monkeypatch, DATABASE_URL="postgresql+asyncpg://localhost/x")


def test_accepts_urls_from_the_environment(monkeypatch):
    s = _settings(
        monkeypatch,
        DATABASE_URL="postgresql+asyncpg://localhost/x",
        DATABASE_URL_SYNC="postgresql://localhost/x",
    )
    assert s.database_url.endswith("/x")
