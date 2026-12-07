# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
"""
The public key of every certificate in a TLS chain.

The scanner used to look at the leaf only, and only on the certificates page.
Two questions need the whole chain:

- Chrome stops trusting CA keys on ECDSA P-256 from 2027-03-15 (Chrome Security
  Team, "Keeping HTTPS Connections Safe in Chrome", blog.google, 2026-12-03).
  The rule is about CA keys, so the leaf alone cannot answer it.
- An RSA key below 2048 bits anywhere in the chain. CA/Browser Forum Baseline
  Requirements 6.1.5 require at least 2048 bits for publicly trusted
  certificates, and NIST SP 800-131A Rev. 2 disallows RSA below 2048 bits for
  signature generation.

Reading the chain needs `SSLObject.get_verified_chain()` and
`get_unverified_chain()`, public since Python 3.13. On 3.12 (measured; the CI
runs it) the same methods exist on the private `_sslobj` and return
`_ssl.Certificate` objects instead of DER bytes. Both are handled. When neither exists the answer is None,
which the report shows as undetermined: a chain the scanner could not read is
not a chain with no weak keys.
"""
from __future__ import annotations

import ssl
from typing import Any, Dict, List, Optional

# The CVSS v3.1 vector of a certificate that does not verify, for an untrusted
# chain or for a name the certificate does not cover: the scan's findings
# and the certificates page all take their severity from it, so the same
# failure is not HIGH in one place and CRITICAL in the other. It computes 7.4,
# which is High in Table 14 of the CVSS v3.1 specification (7.0 to 8.9).
UNTRUSTED_CHAIN_VECTOR = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"

# The CVSS v3.1 vector of an expired leaf certificate, shared the same way by
# the scan and the certificate analysis. It computes 8.2, High; the analysis
# labelled the same certificate CRITICAL.
EXPIRED_LEAF_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:H"


def _to_der(cert: Any) -> Optional[bytes]:
    if isinstance(cert, (bytes, bytearray)):
        return bytes(cert)
    public_bytes = getattr(cert, "public_bytes", None)
    if public_bytes is not None:
        try:
            return public_bytes(ssl._ssl.ENCODING_DER)  # type: ignore[attr-defined]
        except Exception:
            return None
    return None


def read_chain(ssl_obj: Any, verified: bool) -> Optional[List[bytes]]:
    """DER certificates of the chain, leaf first, or None when unreadable.

    `verified=True` asks for the path OpenSSL built and verified against the
    local trust store, which includes the root. `verified=False` asks for the
    chain exactly as the server sent it, which usually omits the root.
    """
    if ssl_obj is None:
        return None
    name = "get_verified_chain" if verified else "get_unverified_chain"
    method = getattr(ssl_obj, name, None)
    if method is None:
        method = getattr(getattr(ssl_obj, "_sslobj", None), name, None)
    if method is None:
        return None
    try:
        chain = method()
    except Exception:
        return None
    if not chain:
        return None
    ders = [_to_der(c) for c in chain]
    if any(d is None for d in ders):
        return None
    return ders  # type: ignore[return-value]


def chain_supported() -> bool:
    """Can this Python read a TLS chain at all?"""
    if hasattr(ssl.SSLObject, "get_unverified_chain"):
        return True
    return hasattr(getattr(ssl, "_ssl", None), "_SSLSocket") and hasattr(
        ssl._ssl._SSLSocket, "get_unverified_chain"  # type: ignore[attr-defined]
    )


def _common_name(name: Any) -> str:
    from cryptography.x509.oid import NameOID

    try:
        attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        if attrs:
            return str(attrs[0].value)
    except Exception:
        pass
    return name.rfc4514_string()


# OpenSSL's long names, the keys ssl.getpeercert() used, for the attributes a
# server certificate carries. Anything else is keyed by its dotted OID.
_NAME_KEYS = {
    "2.5.4.3": "commonName",
    "2.5.4.5": "serialNumber",
    "2.5.4.6": "countryName",
    "2.5.4.7": "localityName",
    "2.5.4.8": "stateOrProvinceName",
    "2.5.4.10": "organizationName",
    "2.5.4.11": "organizationalUnitName",
    "1.2.840.113549.1.9.1": "emailAddress",
    "0.9.2342.19200300.100.1.25": "domainComponent",
}

# OpenSSL verify codes (include/openssl/x509_vfy.h) for a fault that has its
# own finding: when verification stops on one of them, the generic "chain does
# not validate" finding would report the same fault a second time.
VERIFY_CERT_HAS_EXPIRED = 10
VERIFY_DEPTH_ZERO_SELF_SIGNED = 18


def leaf_fields(der: Optional[bytes]) -> Optional[Dict[str, Any]]:
    """Subject, issuer, serial, validity and DNS names of one certificate.

    Read from the DER, because ssl.getpeercert() returns its dictionary only
    for a certificate that was verified: a connection that must also read an
    expired, self-signed or untrusted certificate gets an empty one. None when
    the bytes do not parse.
    """
    if not der:
        return None
    try:
        from cryptography import x509

        cert = x509.load_der_x509_certificate(der)

        def _name(name: Any) -> Dict[str, str]:
            out: Dict[str, str] = {}
            for attr in name:
                out[_NAME_KEYS.get(attr.oid.dotted_string, attr.oid.dotted_string)] = str(attr.value)
            return out

        try:
            sans = cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            sans = []
        serial = f"{cert.serial_number:X}"
        return {
            "subject": _name(cert.subject),
            "issuer": _name(cert.issuer),
            # Upper-case hex, even length, as getpeercert() printed it.
            "serial_number": serial if len(serial) % 2 == 0 else "0" + serial,
            "not_before": cert.not_valid_before_utc,
            "not_after": cert.not_valid_after_utc,
            "dns_names": list(sans),
        }
    except Exception:
        return None


def describe(ders: List[bytes]) -> List[Dict[str, Any]]:
    """One entry per certificate: position, key algorithm, size or curve, names.

    Position is "leaf" for the first certificate, "root" for a self-issued
    certificate after the first, and "intermediate" otherwise. A chain of one
    self-signed certificate is a leaf: it is the server's own certificate, and
    the CA-key rules do not apply to it.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

    entries: List[Dict[str, Any]] = []
    for index, der in enumerate(ders):
        entry: Dict[str, Any] = {
            "position": "leaf",
            "subject": "",
            "issuer": "",
            "algorithm": "unknown",
            "bits": None,
            "curve": None,
        }
        try:
            cert = x509.load_der_x509_certificate(der)
        except Exception:
            entries.append(entry)
            continue
        entry["subject"] = _common_name(cert.subject)
        entry["issuer"] = _common_name(cert.issuer)
        if index > 0:
            entry["position"] = "root" if cert.subject == cert.issuer else "intermediate"
        try:
            key = cert.public_key()
        except Exception:
            entries.append(entry)
            continue
        if isinstance(key, rsa.RSAPublicKey):
            entry["algorithm"], entry["bits"] = "RSA", key.key_size
        elif isinstance(key, ec.EllipticCurvePublicKey):
            entry["algorithm"], entry["bits"], entry["curve"] = "EC", key.curve.key_size, key.curve.name
        elif isinstance(key, ed25519.Ed25519PublicKey):
            entry["algorithm"] = "Ed25519"
        elif isinstance(key, ed448.Ed448PublicKey):
            entry["algorithm"] = "Ed448"
        elif isinstance(key, dsa.DSAPublicKey):
            entry["algorithm"], entry["bits"] = "DSA", key.key_size
        entries.append(entry)
    return entries


def p256_ca_keys(entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """CA certificates (intermediate or root) whose key is ECDSA P-256."""
    return [
        e for e in entries
        if e["position"] in ("intermediate", "root")
        and e["algorithm"] == "EC" and e["curve"] == "secp256r1"
    ]


def weak_rsa_keys(entries: List[Dict[str, Any]], minimum: int = 2048) -> List[Dict[str, Any]]:
    """Certificates in any position whose RSA modulus is below `minimum` bits."""
    return [
        e for e in entries
        if e["algorithm"] == "RSA" and e["bits"] is not None and e["bits"] < minimum
    ]


def summarise(entries: List[Dict[str, Any]]) -> str:
    """One line per certificate, for the finding's technical detail."""
    parts = []
    for e in entries:
        key = e["algorithm"]
        if e["curve"]:
            key += f" {e['curve']}"
        elif e["bits"]:
            key += f" {e['bits']}"
        parts.append(f"{e['position']} {e['subject'] or '?'}: {key}")
    return "; ".join(parts)
