# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
"""The web app's catalogues as the report renderer reads them: the same text
the UI shows, from the repository or from the copy in the API image."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.utils import web_messages

LANGUAGES = ("en", "it", "fr", "de", "es")
WEB_MESSAGES = Path(__file__).resolve().parents[2] / "web" / "messages"


@pytest.fixture
def no_catalogue(monkeypatch, tmp_path):
    monkeypatch.setattr(web_messages, "_MESSAGE_DIRS", (tmp_path,))
    web_messages.catalogue.cache_clear()
    yield tmp_path
    web_messages.catalogue.cache_clear()


@pytest.mark.parametrize("lang", LANGUAGES)
def test_governance_titles_come_from_the_web_catalogue(lang):
    expected = json.loads((WEB_MESSAGES / f"{lang}.json").read_text())["governance"]["items"]
    titles = web_messages.governance_titles(lang)
    assert titles["G-34"] == expected["G-34"]["title"]
    assert len(titles) == len(expected)


def test_a_missing_catalogue_falls_back_to_nothing(no_catalogue):
    assert web_messages.catalogue("it") == {}
    assert web_messages.section("it", "boardDecisions") == {}
    assert web_messages.governance_titles("it") == {}


def test_an_unreadable_catalogue_falls_back_to_nothing(no_catalogue):
    (no_catalogue / "it.json").write_text("{not json", encoding="utf-8")
    assert web_messages.governance_titles("it") == {}


def test_the_image_copies_the_catalogues():
    dockerfile = (Path(__file__).resolve().parents[1] / "Dockerfile").read_text()
    assert "COPY packages/web/messages /app/packages/web/messages" in dockerfile
    assert Path("/app/packages/web/messages") in web_messages._MESSAGE_DIRS
