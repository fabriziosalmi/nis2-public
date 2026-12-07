# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
"""The dossier's register of decisions of the management bodies
(D.Lgs 138/2024, art. 23).

Two parts, the same two the board decisions page shows:

* coverage: for each measure of Determinazione ACN 379907/2025 that requires
  approval by the management bodies, the date of the latest decision in
  force, or "not recorded";
* the register itself, newest first, every row with its status. The register
  is append-only: a superseded decision stays listed, marked as superseded,
  next to the correction that replaced it.

The labels come from the web app's catalogue (`boardDecisions`), the text
the UI shows. The two column headers the UI does not have are kept here in
the five report locales. English built into this module covers a catalogue
that cannot be read.
"""

from __future__ import annotations

import html
from typing import Any

from app.routers.board_decisions import ACN_APPROVAL_MEASURES, KINDS, coverage
from app.utils import web_messages

# Used only when no catalogue can be read; the catalogue has the same keys.
_FALLBACK = {
    "title": "Board Decisions",
    "subtitle": "Decisions of the management bodies on cybersecurity, with their date (D.Lgs 138/2024, art. 23).",
    "decidedOn": "Date of decision",
    "kind": "Type",
    "body": "Body",
    "decisionTitle": "Title",
    "minutesRef": "Minutes reference",
    "status": "Status",
    "statusSuperseded": "Superseded",
    "statusCorrection": "Correction",
    "statusInForce": "In force",
    "coverageTitle": "ACN measures approved: {approved} of {total}",
    "coverageDescription": (
        "Measures of Determinazione ACN 379907/2025 that require approval by the management bodies, "
        "with the date of the latest decision in force."
    ),
    "notRecorded": "Not recorded",
    "empty": "No decisions recorded",
}

# The coverage table's headers: the UI lists the measures without a header row.
_HEADERS = {
    "en": {"h_measure": "ACN measure", "h_last": "Latest approval in force"},
    "it": {"h_measure": "Misura ACN", "h_last": "Ultima approvazione in vigore"},
    "fr": {"h_measure": "Mesure ACN", "h_last": "Dernière approbation en vigueur"},
    "de": {"h_measure": "ACN-Maßnahme", "h_last": "Letzte gültige Genehmigung"},
    "es": {"h_measure": "Medida ACN", "h_last": "Última aprobación en vigor"},
}

STATUSES = ("in_force", "superseded", "correction")


def board_context(rows: list) -> dict:
    """Plain dicts for the renderer, built while the session is open."""
    superseded = {r.supersedes_id for r in rows if r.supersedes_id}
    ordered = sorted(rows, key=lambda r: (r.decided_on, r.created_at), reverse=True)
    decisions = []
    for r in ordered:
        if r.id in superseded:
            status = "superseded"
        elif r.supersedes_id:
            status = "correction"
        else:
            status = "in_force"
        decisions.append(
            {
                "decided_on": r.decided_on,
                "body": r.body,
                "kind": r.kind,
                "title": r.title,
                "minutes_ref": r.minutes_ref,
                "acn_measures": list(r.acn_measures or []),
                "status": status,
            }
        )
    return {"decisions": decisions, "coverage": coverage(rows)}


def _labels(locale: str) -> dict:
    labels = dict(_FALLBACK)
    labels["kinds"] = dict(KINDS)
    labels["measures"] = {code.replace(".", "_").replace("-", "_"): text for code, text in ACN_APPROVAL_MEASURES.items()}
    for loc in ("en", locale):
        cat = web_messages.section(loc, "boardDecisions")
        for key, value in cat.items():
            if key in ("kinds", "measures") and isinstance(value, dict):
                labels[key].update({k: v for k, v in value.items() if isinstance(v, str) and v})
            elif isinstance(value, str) and value:
                labels[key] = value
    labels.update(_HEADERS.get(locale, _HEADERS["en"]))
    return labels


def _h(value: object) -> str:
    return "" if value is None else html.escape(str(value))


def _date(value: Any) -> str:
    return value.isoformat() if hasattr(value, "isoformat") else ("" if value is None else str(value))


_NOTE = 'style="color:#64748b;margin:0 0 8px;font-size:10.5px"'
_SUB = 'style="font-weight:600;margin:14px 0 4px"'
_STATUS_KEY = {"in_force": "statusInForce", "superseded": "statusSuperseded", "correction": "statusCorrection"}
# A superseded decision needs no action: grey text, not a coloured pill.
_STATUS_PILL = {"in_force": "ok", "correction": "partial"}


def section_html(ctx: dict | None, locale: str) -> str:
    """The section, or "" when the dossier carries no register."""
    board = (ctx or {}).get("board")
    if not board:
        return ""
    lab = _labels(locale)
    out = f'<h2>{_h(lab["title"])}</h2><p {_NOTE}>{_h(lab["subtitle"])}</p>'

    cov = board.get("coverage") or []
    approved = sum(1 for m in cov if m.get("last_approved_on"))
    title = lab["coverageTitle"].replace("{approved}", str(approved)).replace("{total}", str(len(cov)))
    out += f'<p {_SUB}>{_h(title)}</p><p {_NOTE}>{_h(lab["coverageDescription"])}</p>'
    rows = ""
    for m in cov:
        name = lab["measures"].get(m["measure"].replace(".", "_").replace("-", "_"), m.get("label") or "")
        when = (
            _h(m["last_approved_on"]) if m.get("last_approved_on")
            else f'<span class="pill gap">{_h(lab["notRecorded"])}</span>'
        )
        rows += f"<tr><td><code>{_h(m['measure'])}</code> {_h(name)}</td><td>{when}</td></tr>\n"
    out += (
        f'<table><thead><tr><th>{_h(lab["h_measure"])}</th><th>{_h(lab["h_last"])}</th></tr></thead>'
        f"<tbody>{rows}</tbody></table>"
    )

    decisions = board.get("decisions") or []
    if not decisions:
        out += f'<p {_NOTE}>{_h(lab["empty"])}.</p>'
        return out
    rows = ""
    for d in decisions:
        status = d["status"] if d["status"] in _STATUS_KEY else "in_force"
        kind = lab["kinds"].get(d["kind"], d["kind"])
        measures = ", ".join(d.get("acn_measures") or [])
        title = _h(d["title"]) + (f"<br><small>{_h(measures)}</small>" if measures else "")
        label = _h(lab[_STATUS_KEY[status]])
        badge = (
            f'<span class="pill {_STATUS_PILL[status]}">{label}</span>' if status in _STATUS_PILL
            else f'<span style="color:#64748b">{label}</span>'
        )
        rows += (
            f"<tr><td>{_h(_date(d['decided_on']))}</td><td>{_h(d['body'])}</td><td>{title}</td>"
            f"<td>{_h(kind)}</td><td>{_h(d.get('minutes_ref') or '')}</td><td>{badge}</td></tr>\n"
        )
    out += (
        f'<table><thead><tr><th>{_h(lab["decidedOn"])}</th><th>{_h(lab["body"])}</th>'
        f'<th>{_h(lab["decisionTitle"])}</th><th>{_h(lab["kind"])}</th>'
        f'<th>{_h(lab["minutesRef"])}</th><th>{_h(lab["status"])}</th></tr></thead>'
        f"<tbody>{rows}</tbody></table>"
    )
    return out
