# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
"""The dossier's "Cryptographic readiness" section, and the translated
governance item titles.

The section brings together three sources the platform already holds:

* the TLS endpoints of the scan: the key exchange group a default client
  negotiated, whether the server accepts the hybrid post-quantum group
  X25519MLKEM768 (RFC 10024), and the public keys of the certificate chain.
  These are read from the stored `tls_info` JSON, field by field: a scan
  made before a field existed shows "not assessed" for it, never "no";
* the suppliers: post-quantum roadmap, contract clause, committed migration
  date and cost bearer (governance item G-34);
* the BIA processes: how long their data must stay confidential. The EU PQC
  Coordinated Implementation Roadmap v1.1 (2025) counts 10 years or more as
  high quantum risk (sec. 4.2 and 5).

Labels are kept here in the five report locales; organization data is
rendered as entered, escaped.
"""

from __future__ import annotations

import html
import json
import logging
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

# Same threshold as the BIA matrix, defined once there.
from app.routers.bia import HIGH_QUANTUM_RISK_YEARS

logger = logging.getLogger(__name__)

HYBRID_GROUP = "X25519MLKEM768"

# The web app's catalogues: packages/web/messages in the repository, copied to
# /app/packages/web/messages in the API image (packages/api/Dockerfile).
_MESSAGE_DIRS = (
    Path(__file__).resolve().parents[3] / "web" / "messages",
    Path("/app/packages/web/messages"),
)


@lru_cache(maxsize=8)
def governance_titles(locale: str) -> dict[str, str]:
    """item_id -> translated title, from the web app's message catalogue.

    Empty when the catalogue cannot be read, so the caller falls back to the
    title stored with the item: a missing file degrades the language of a
    title, it never drops the row.
    """
    for directory in _MESSAGE_DIRS:
        path = directory / f"{locale}.json"
        if not path.is_file():
            continue
        try:
            items = json.loads(path.read_text(encoding="utf-8"))["governance"]["items"]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            logger.warning("governance titles unreadable in %s: %s", path, exc)
            return {}
        return {
            item_id: entry["title"]
            for item_id, entry in items.items()
            if isinstance(entry, dict) and entry.get("title")
        }
    logger.warning("no message catalogue for locale %s; governance titles stay as stored", locale)
    return {}


def _chain_text(entries: Any) -> str:
    """'leaf EC secp256r1, intermediate RSA 2048' from the scanner's chain_keys."""
    if not isinstance(entries, list) or not entries:
        return ""
    parts = []
    for e in entries:
        if not isinstance(e, dict):
            continue
        key = str(e.get("algorithm") or "?")
        if e.get("curve"):
            key += f" {e['curve']}"
        elif e.get("bits"):
            key += f" {e['bits']}"
        parts.append(f"{e.get('position') or '?'} {key}")
    return ", ".join(parts)


def tls_endpoints(results: Iterable[Any]) -> list[dict]:
    """One row per TLS endpoint that completed a handshake in this scan."""
    rows = []
    for r in results:
        tls = getattr(r, "tls_info", None) or {}
        if not isinstance(tls, dict):
            continue
        for port, info in tls.items():
            if not isinstance(info, dict) or not info.get("handshake_ok"):
                continue
            pq = info.get("pq_hybrid")
            rows.append({
                "endpoint": f"{getattr(r, 'target', None) or getattr(r, 'ip', '?')}:{port}",
                "version": info.get("version"),
                "group": info.get("group"),
                # True / False, or None when not assessed (or not recorded).
                "pq_hybrid": pq if isinstance(pq, bool) else None,
                "chain": _chain_text(info.get("chain_keys")),
            })
    rows.sort(key=lambda row: row["endpoint"])
    return rows


_LABELS: dict[str, dict[str, str]] = {
    "en": {
        "sec": "Cryptographic Readiness",
        "intro": "Post-quantum readiness from three sources: the TLS endpoints this scan reached, "
                 "the suppliers on record and the BIA processes.",
        "sub_tls": "TLS endpoints",
        "tls_summary": "Assessed endpoints that accept the hybrid post-quantum key exchange X25519MLKEM768 (RFC 10024): {yes} of {assessed}. Not assessed: {na}.",
        "no_tls": "No TLS endpoint completed a handshake in this scan.",
        "h_endpoint": "Endpoint", "h_tls": "TLS", "h_group": "Key exchange group",
        "h_hybrid": "Hybrid post-quantum", "h_chain": "Certificate chain keys",
        "yes": "Yes", "no": "No", "na": "Not assessed",
        "sub_ven": "Suppliers",
        "ven_summary": "Suppliers without a post-quantum migration roadmap: {without} of {total}.",
        "h_supplier": "Supplier", "h_roadmap": "Roadmap received", "h_clause": "Contract clause",
        "h_deadline": "Migration committed by", "h_cost": "Cost borne by",
        "cost_supplier": "Supplier", "cost_customer": "Our organization", "cost_shared": "Shared",
        "sub_bia": "Business processes",
        "bia_summary": "Processes whose data must stay confidential for {years} years or more: {high} of {total}. The EU PQC roadmap treats them as high quantum risk, to be protected by the end of 2030. Not assessed: {na}.",
        "h_process": "Process", "h_years": "Confidentiality (years)",
    },
    "it": {
        "sec": "Prontezza crittografica",
        "intro": "La prontezza post-quantum da tre fonti: gli endpoint TLS raggiunti da questa "
                 "scansione, i fornitori registrati e i processi della BIA.",
        "sub_tls": "Endpoint TLS",
        "tls_summary": "Endpoint valutati che accettano lo scambio di chiavi ibrido post-quantum X25519MLKEM768 (RFC 10024): {yes} su {assessed}. Non valutati: {na}.",
        "no_tls": "Nessun endpoint TLS ha completato un handshake in questa scansione.",
        "h_endpoint": "Endpoint", "h_tls": "TLS", "h_group": "Gruppo di scambio chiavi",
        "h_hybrid": "Ibrido post-quantum", "h_chain": "Chiavi della catena di certificati",
        "yes": "Sì", "no": "No", "na": "Non valutato",
        "sub_ven": "Fornitori",
        "ven_summary": "Fornitori senza una roadmap di migrazione post-quantum: {without} su {total}.",
        "h_supplier": "Fornitore", "h_roadmap": "Roadmap ricevuta", "h_clause": "Clausola contrattuale",
        "h_deadline": "Migrazione garantita entro", "h_cost": "Costo a carico di",
        "cost_supplier": "Fornitore", "cost_customer": "La nostra organizzazione", "cost_shared": "Condiviso",
        "sub_bia": "Processi aziendali",
        "bia_summary": "Processi i cui dati devono restare riservati per {years} anni o più: {high} su {total}. La roadmap UE PQC li considera ad alto rischio quantistico, da proteggere entro la fine del 2030. Non valutati: {na}.",
        "h_process": "Processo", "h_years": "Riservatezza (anni)",
    },
    "fr": {
        "sec": "Préparation cryptographique",
        "intro": "La préparation post-quantique à partir de trois sources : les points de terminaison "
                 "TLS atteints par cette analyse, les fournisseurs enregistrés et les processus de la BIA.",
        "sub_tls": "Points de terminaison TLS",
        "tls_summary": "Points de terminaison évalués qui acceptent l'échange de clés hybride post-quantique X25519MLKEM768 (RFC 10024) : {yes} sur {assessed}. Non évalués : {na}.",
        "no_tls": "Aucun point de terminaison TLS n'a terminé une négociation dans cette analyse.",
        "h_endpoint": "Point de terminaison", "h_tls": "TLS", "h_group": "Groupe d'échange de clés",
        "h_hybrid": "Hybride post-quantique", "h_chain": "Clés de la chaîne de certificats",
        "yes": "Oui", "no": "Non", "na": "Non évalué",
        "sub_ven": "Fournisseurs",
        "ven_summary": "Fournisseurs sans feuille de route de migration post-quantique : {without} sur {total}.",
        "h_supplier": "Fournisseur", "h_roadmap": "Feuille de route reçue", "h_clause": "Clause contractuelle",
        "h_deadline": "Migration promise d'ici le", "h_cost": "Coût à la charge de",
        "cost_supplier": "Fournisseur", "cost_customer": "Notre organisation", "cost_shared": "Partagé",
        "sub_bia": "Processus métier",
        "bia_summary": "Processus dont les données doivent rester confidentielles {years} ans ou plus : {high} sur {total}. La feuille de route PQC de l'UE les classe à risque quantique élevé, à protéger d'ici fin 2030. Non évalués : {na}.",
        "h_process": "Processus", "h_years": "Confidentialité (années)",
    },
    "de": {
        "sec": "Kryptografische Bereitschaft",
        "intro": "Post-Quanten-Bereitschaft aus drei Quellen: die von diesem Scan erreichten "
                 "TLS-Endpunkte, die erfassten Lieferanten und die BIA-Prozesse.",
        "sub_tls": "TLS-Endpunkte",
        "tls_summary": "Bewertete Endpunkte, die den hybriden Post-Quanten-Schlüsselaustausch X25519MLKEM768 (RFC 10024) akzeptieren: {yes} von {assessed}. Nicht bewertet: {na}.",
        "no_tls": "Kein TLS-Endpunkt hat in diesem Scan einen Handshake abgeschlossen.",
        "h_endpoint": "Endpunkt", "h_tls": "TLS", "h_group": "Schlüsselaustauschgruppe",
        "h_hybrid": "Hybrid Post-Quanten", "h_chain": "Schlüssel der Zertifikatskette",
        "yes": "Ja", "no": "Nein", "na": "Nicht bewertet",
        "sub_ven": "Lieferanten",
        "ven_summary": "Lieferanten ohne Post-Quanten-Migrations-Roadmap: {without} von {total}.",
        "h_supplier": "Lieferant", "h_roadmap": "Roadmap erhalten", "h_clause": "Vertragsklausel",
        "h_deadline": "Migration zugesagt bis", "h_cost": "Kosten trägt",
        "cost_supplier": "Lieferant", "cost_customer": "Unsere Organisation", "cost_shared": "Geteilt",
        "sub_bia": "Geschäftsprozesse",
        "bia_summary": "Prozesse, deren Daten {years} Jahre oder länger vertraulich bleiben müssen: {high} von {total}. Die PQC-Roadmap der EU stuft sie als hohes Quantenrisiko ein, zu schützen bis Ende 2030. Nicht bewertet: {na}.",
        "h_process": "Prozess", "h_years": "Vertraulichkeit (Jahre)",
    },
    "es": {
        "sec": "Preparación criptográfica",
        "intro": "La preparación poscuántica a partir de tres fuentes: los endpoints TLS alcanzados "
                 "por este escaneo, los proveedores registrados y los procesos de la BIA.",
        "sub_tls": "Endpoints TLS",
        "tls_summary": "Endpoints evaluados que aceptan el intercambio de claves híbrido poscuántico X25519MLKEM768 (RFC 10024): {yes} de {assessed}. Sin evaluar: {na}.",
        "no_tls": "Ningún endpoint TLS completó un handshake en este escaneo.",
        "h_endpoint": "Endpoint", "h_tls": "TLS", "h_group": "Grupo de intercambio de claves",
        "h_hybrid": "Híbrido poscuántico", "h_chain": "Claves de la cadena de certificados",
        "yes": "Sí", "no": "No", "na": "Sin evaluar",
        "sub_ven": "Proveedores",
        "ven_summary": "Proveedores sin hoja de ruta de migración poscuántica: {without} de {total}.",
        "h_supplier": "Proveedor", "h_roadmap": "Hoja de ruta recibida", "h_clause": "Cláusula contractual",
        "h_deadline": "Migración comprometida para el", "h_cost": "Coste a cargo de",
        "cost_supplier": "Proveedor", "cost_customer": "Nuestra organización", "cost_shared": "Compartido",
        "sub_bia": "Procesos de negocio",
        "bia_summary": "Procesos cuyos datos deben seguir siendo confidenciales {years} años o más: {high} de {total}. La hoja de ruta PQC de la UE los considera de alto riesgo cuántico, a proteger antes de finales de 2030. Sin evaluar: {na}.",
        "h_process": "Proceso", "h_years": "Confidencialidad (años)",
    },
}


def _l(locale: str, key: str) -> str:
    return _LABELS.get(locale, _LABELS["en"]).get(key) or _LABELS["en"][key]


def _h(value: object) -> str:
    return "" if value is None else html.escape(str(value))


_NOTE = 'style="color:#64748b;margin:0 0 8px;font-size:10.5px"'
_SUB = 'style="font-weight:600;margin:14px 0 4px"'


def _pill(value: bool | None, locale: str) -> str:
    if value is True:
        return f'<span class="pill ok">{_h(_l(locale, "yes"))}</span>'
    if value is False:
        return f'<span class="pill gap">{_h(_l(locale, "no"))}</span>'
    return f'<span class="pill manual">{_h(_l(locale, "na"))}</span>'


def _date(value: Any) -> str:
    return value.isoformat() if hasattr(value, "isoformat") else ("" if value is None else str(value))


def section_html(ctx: dict | None, locale: str) -> str:
    """The section, or "" when there is no dossier context."""
    if not ctx:
        return ""
    out = f'<h2>{_h(_l(locale, "sec"))}</h2><p {_NOTE}>{_h(_l(locale, "intro"))}</p>'

    endpoints = ctx.get("tls_endpoints") or []
    out += f'<p {_SUB}>{_h(_l(locale, "sub_tls"))}</p>'
    if endpoints:
        yes = sum(1 for e in endpoints if e["pq_hybrid"] is True)
        assessed = sum(1 for e in endpoints if e["pq_hybrid"] is not None)
        na = len(endpoints) - assessed
        out += f'<p {_NOTE}>{_h(_l(locale, "tls_summary").format(yes=yes, assessed=assessed, na=na))}</p>'
        rows = "".join(
            f"<tr><td>{_h(e['endpoint'])}</td><td>{_h(e['version'] or '')}</td>"
            f"<td>{_h(e['group'] or _l(locale, 'na'))}</td><td>{_pill(e['pq_hybrid'], locale)}</td>"
            f"<td>{_h(e['chain'] or _l(locale, 'na'))}</td></tr>\n"
            for e in endpoints
        )
        out += (
            f'<table><thead><tr><th>{_h(_l(locale, "h_endpoint"))}</th><th>{_h(_l(locale, "h_tls"))}</th>'
            f'<th>{_h(_l(locale, "h_group"))}</th><th>{_h(_l(locale, "h_hybrid"))}</th>'
            f'<th>{_h(_l(locale, "h_chain"))}</th></tr></thead><tbody>{rows}</tbody></table>'
        )
    else:
        out += f'<p {_NOTE}>{_h(_l(locale, "no_tls"))}</p>'

    vendors = ctx.get("vendors") or []
    if vendors:
        without = sum(1 for v in vendors if not v.get("pqc_roadmap"))
        out += f'<p {_SUB}>{_h(_l(locale, "sub_ven"))}</p>'
        out += f'<p {_NOTE}>{_h(_l(locale, "ven_summary").format(without=without, total=len(vendors)))}</p>'
        rows = ""
        for v in vendors:
            cost = _l(locale, f"cost_{v['pqc_cost']}") if v.get("pqc_cost") in ("supplier", "customer", "shared") else ""
            roadmap = _date(v.get("pqc_roadmap")) or _l(locale, "no")
            rows += (
                f"<tr><td>{_h(v['name'])}</td><td>{_h(roadmap)}</td>"
                f"<td>{_pill(bool(v.get('pqc_clause')), locale)}</td>"
                f"<td>{_h(_date(v.get('pqc_deadline')))}</td><td>{_h(cost)}</td></tr>\n"
            )
        out += (
            f'<table><thead><tr><th>{_h(_l(locale, "h_supplier"))}</th><th>{_h(_l(locale, "h_roadmap"))}</th>'
            f'<th>{_h(_l(locale, "h_clause"))}</th><th>{_h(_l(locale, "h_deadline"))}</th>'
            f'<th>{_h(_l(locale, "h_cost"))}</th></tr></thead><tbody>{rows}</tbody></table>'
        )

    procs = ctx.get("bia") or []
    if procs:
        high = [p for p in procs if p.get("conf_years") is not None and p["conf_years"] >= HIGH_QUANTUM_RISK_YEARS]
        na = sum(1 for p in procs if p.get("conf_years") is None)
        out += f'<p {_SUB}>{_h(_l(locale, "sub_bia"))}</p>'
        out += (
            f'<p {_NOTE}>'
            f'{_h(_l(locale, "bia_summary").format(high=len(high), total=len(procs), years=HIGH_QUANTUM_RISK_YEARS, na=na))}'
            "</p>"
        )
        if high:
            rows = "".join(
                f"<tr><td>{_h(p['name'])}</td><td>{_h(p['conf_years'])}</td></tr>\n"
                for p in sorted(high, key=lambda p: -p["conf_years"])
            )
            out += (
                f'<table><thead><tr><th>{_h(_l(locale, "h_process"))}</th>'
                f'<th>{_h(_l(locale, "h_years"))}</th></tr></thead><tbody>{rows}</tbody></table>'
            )
    return out
