# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
"""The web app's message catalogues, read by the report renderer.

Where the dossier shows text the UI already translates (governance item
titles, the board decisions register), it takes it from the same catalogue,
so the UI and the dossier cannot drift apart. The report's own labels stay
in `app/utils/report_i18n.py` and in the section modules.

A catalogue that cannot be read yields {}: the caller falls back to English
or to the text stored with the row. A missing file degrades the language of
a label, it never drops a row.
"""

from __future__ import annotations

import json
import logging
from functools import lru_cache
from pathlib import Path

logger = logging.getLogger(__name__)

# packages/web/messages in the repository, copied to /app/packages/web/messages
# in the API image (packages/api/Dockerfile). Inside the image this module is
# imported from site-packages, so the first path does not exist there.
_MESSAGE_DIRS = (
    Path(__file__).resolve().parents[3] / "web" / "messages",
    Path("/app/packages/web/messages"),
)


@lru_cache(maxsize=8)
def catalogue(locale: str) -> dict:
    """The whole catalogue for a locale, or {} when it cannot be read."""
    for directory in _MESSAGE_DIRS:
        path = directory / f"{locale}.json"
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            logger.warning("message catalogue unreadable in %s: %s", path, exc)
            return {}
        return data if isinstance(data, dict) else {}
    logger.warning("no message catalogue for locale %s", locale)
    return {}


def section(locale: str, name: str) -> dict:
    """One top-level section of a catalogue, or {}."""
    value = catalogue(locale).get(name)
    return value if isinstance(value, dict) else {}


def governance_titles(locale: str) -> dict[str, str]:
    """item_id -> translated title of the governance checklist items."""
    items = section(locale, "governance").get("items")
    if not isinstance(items, dict):
        return {}
    return {
        item_id: entry["title"]
        for item_id, entry in items.items()
        if isinstance(entry, dict) and entry.get("title")
    }
