# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
"""
NIS2 Deep Certificate Intelligence Module.

Goes far beyond basic TLS checks:
- Full chain validation (root → intermediate → leaf)
- Certificate Transparency Log monitoring (crt.sh)
- OCSP status verification
- Key strength analysis (RSA/ECDSA/Ed25519)
- SAN coverage analysis
- Expiry prediction with renewal timeline
- Wildcard & Let's Encrypt detection
- Certificate pinning detection
"""
import asyncio
import hashlib
import logging
import os
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import aiohttp

from . import chain as tls_chain
from . import cvss

logger = logging.getLogger("nis2scan.certificate")


def _certmate_config():
    """``(url, token)`` when a CertMate is configured, else None.

    Both halves are required. A URL with no token is not a configuration: the
    scanner would build a client that gets 401 on every probe and report
    UNKNOWN for a reason nobody can see from the outside. Separate from
    _certmate_client so the rule is testable without the SDK installed.
    """
    url = os.environ.get("CERTMATE_URL", "").strip()
    token = os.environ.get("CERTMATE_TOKEN", "").strip()
    if not url or not token:
        return None
    return url, token


def _certmate_client():
    """The CertMate this scanner asks about revocation, or None.

    Configured with CERTMATE_URL and CERTMATE_TOKEN. CertMate is where the
    verified OCSP/CRL client lives; nis2 reads certificates, it does not
    reimplement PKI. Absent configuration — or an SDK that is not installed —
    is not an error: the check reports UNKNOWN and says so.

    certmate-sdk is an optional extra (`pip install nis2scan[certmate]`) so a
    scanner run that does not use this keeps its dependency set.
    """
    config = _certmate_config()
    if config is None:
        return None
    url, token = config
    try:
        from certmate import Client
    except ImportError:
        logger.warning(
            "CERTMATE_URL is set but certmate-sdk is not installed; "
            "revocation will be reported as UNKNOWN. pip install certmate-sdk"
        )
        return None
    try:
        return Client(url, token, timeout=float(os.environ.get("CERTMATE_TIMEOUT", "15")))
    except Exception as e:
        logger.warning("CertMate client could not be built: %s", e)
        return None


@dataclass
class CertificateInfo:
    """Rich certificate analysis result."""
    domain: str
    ip: str = ""
    port: int = 443
    # IP pinned by the caller (API SSRF validation). When set, all TLS
    # connections target this IP with SNI=domain, defeating DNS rebinding.
    connect_ip: str = ""

    # Basic cert fields
    subject: Dict[str, str] = field(default_factory=dict)
    issuer: Dict[str, str] = field(default_factory=dict)
    serial_number: str = ""
    fingerprint_sha256: str = ""

    # Validity
    not_before: Optional[datetime] = None
    not_after: Optional[datetime] = None
    days_remaining: int = 0
    is_expired: bool = False
    expiry_risk: str = "OK"  # OK, WARNING_30D, CRITICAL_7D, EXPIRED

    # Key
    key_type: str = ""  # RSA, ECDSA, Ed25519, DSA
    key_size: int = 0
    key_strength: str = ""  # WEAK, ACCEPTABLE, STRONG, UNDETERMINED
    # The certificate as sent, kept so the public key can be read from it. The
    # key used to be inferred from the negotiated cipher suite instead, which
    # describes the session, not the certificate.
    der: bytes = b""

    # Chain
    chain_length: int = 0
    # Tri-state, like ct_logged. True means the chain verified, False means it
    # was checked and did not, None means the check never completed.
    #
    # As a bool defaulting to False, an unclassified failure — a timeout, a reset
    # connection, an unexpected parse error — was swallowed by the bare except
    # below and published as `valid: false`: the report asserted a defect in the
    # customer's certificate chain that the scanner had never established. The
    # direction was the safe one, but the answer was still wrong, and it was
    # wrong in a document a customer may hand to an auditor.
    chain_valid: Optional[bool] = None
    chain_details: List[Dict[str, str]] = field(default_factory=list)

    # SANs
    sans: List[str] = field(default_factory=list)
    is_wildcard: bool = False
    wildcard_domains: List[str] = field(default_factory=list)

    # TLS Protocol
    tls_version: str = ""
    cipher_suite: str = ""
    weak_protocols: List[str] = field(default_factory=list)

    # CA Info
    ca_type: str = ""  # letsencrypt, commercial, self-signed, government
    ca_organization: str = ""

    # OCSP
    ocsp_status: str = "UNKNOWN"  # GOOD, REVOKED, UNKNOWN
    # Where the answer came from (ocsp / crl / certmate), and why it is not a
    # verdict when it is not one. An unchecked "GOOD" is worse than no answer,
    # so both of these travel with the status into the report.
    revocation_source: str = ""
    revocation_detail: str = ""
    ocsp_url: str = ""

    # CT Logs
    # Tri-state. False means crt.sh answered and had nothing; None means the
    # query never completed. They were the same value, so a timeout or a rate
    # limit from crt.sh — neither rare — was reported as "this certificate is
    # not in any Certificate Transparency log", about certificates that plainly
    # are.
    ct_logged: Optional[bool] = None
    ct_log_count: int = 0
    ct_first_seen: Optional[str] = None

    # Pinning
    has_hpkp: bool = False
    has_expect_ct: bool = False

    # Overall
    score: int = 100  # 0-100
    findings: List[Dict[str, str]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


class CertificateAnalyzer:
    """Deep certificate analysis engine."""

    # Key strength thresholds
    KEY_STRENGTH = {
        "RSA": {"weak": 1024, "acceptable": 2048, "strong": 4096},
        "ECDSA": {"weak": 160, "acceptable": 256, "strong": 384},
    }

    CA_PATTERNS = {
        "letsencrypt": ["Let's Encrypt", "R3", "R4", "E1", "E2", "ISRG Root"],
        "digicert": ["DigiCert"],
        "sectigo": ["Sectigo", "Comodo", "COMODO"],
        "globalsign": ["GlobalSign"],
        "godaddy": ["Go Daddy", "Starfield"],
        "amazon": ["Amazon", "AWS"],
        "google": ["Google Trust Services", "GTS"],
        "zerossl": ["ZeroSSL"],
    }

    def __init__(self, timeout: int = 10):
        self.timeout = timeout

    async def analyze(
        self, domain: str, port: int = 443, pinned_ip: Optional[str] = None
    ) -> CertificateInfo:
        """Full certificate analysis for a domain.

        When `pinned_ip` is provided (the IP the API resolved + validated),
        every TLS connection targets that IP with SNI=domain, so a DNS rebind
        between validation and analysis cannot redirect us to an internal host.
        """
        info = CertificateInfo(domain=domain, port=port)
        info.connect_ip = pinned_ip or ""

        # 1. Get certificate via TLS handshake
        try:
            await self._get_certificate(info)
        except Exception as e:
            info.errors.append(f"TLS handshake failed: {e}")
            info.score = 0
            return info

        # 2. Analyze validity & expiry
        self._analyze_expiry(info)

        # 3. Analyze key strength
        self._analyze_key_strength(info)

        # 4. Analyze chain
        await self._analyze_chain(info)

        # 5. Detect CA type
        self._detect_ca_type(info)

        # 6. Ask whether the issuer has revoked it
        await self._check_revocation(info)

        # 7. Query CT logs
        await self._query_ct_logs(info)

        # 8. Check pinning headers
        await self._check_pinning_headers(info)

        # 9. Check weak protocols
        await self._check_weak_protocols(info)

        # 10. Calculate score
        self._calculate_score(info)

        return info

    async def _get_certificate(self, info: CertificateInfo) -> None:
        """Connect and extract certificate details.

        The certificate is read without verifying it. This used CERT_OPTIONAL,
        which in client mode means CERT_REQUIRED (Python ssl documentation),
        so an expired, self-signed or untrusted certificate aborted the
        handshake: the page showed "TLS handshake failed" and a score of 0 for
        exactly the certificates it exists to report, and its expiry,
        self-signed and chain findings could not fire. Trust is judged
        separately, in _analyze_chain.
        """
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        conn = asyncio.open_connection(
            info.connect_ip or info.domain,
            info.port,
            ssl=context,
            server_hostname=info.domain,
        )
        reader, writer = await asyncio.wait_for(conn, timeout=self.timeout)

        ssl_obj = writer.get_extra_info("ssl_object")
        cert_bin = ssl_obj.getpeercert(binary_form=True)
        info.tls_version = ssl_obj.version() or ""
        cipher = ssl_obj.cipher()
        info.cipher_suite = cipher[0] if cipher else ""

        writer.close()
        try:
            await writer.wait_closed()
        except OSError as exc:  # a reset on close does not undo what was read
            logger.debug("Closing the certificate connection to %s: %s", info.domain, exc)

        # Without verification getpeercert() returns an empty dictionary, so
        # every field is read from the DER.
        cert = tls_chain.leaf_fields(cert_bin)
        if not cert:
            raise ValueError("No certificate returned")

        # IP: prefer the pinned IP — re-resolving here would both block the
        # event loop and re-open the rebinding window we just closed.
        if info.connect_ip:
            info.ip = info.connect_ip
        else:
            try:
                info.ip = socket.gethostbyname(info.domain)
            except socket.gaierror:
                pass

        info.subject.update(cert["subject"])
        info.issuer.update(cert["issuer"])
        info.serial_number = cert["serial_number"]

        # Fingerprint
        info.fingerprint_sha256 = hashlib.sha256(cert_bin).hexdigest()
        info.der = cert_bin

        info.not_before = cert["not_before"]
        info.not_after = cert["not_after"]

        # SANs
        for value in cert["dns_names"]:
            info.sans.append(value)
            if value.startswith("*."):
                info.is_wildcard = True
                info.wildcard_domains.append(value)

        # cipher[2] is the SYMMETRIC key length of the negotiated suite. It was
        # assigned to `key_size` and then compared against RSA thresholds, so a
        # TLS 1.2 RSA session with AES-256 reported "Weak RSA key: 256 bits" —
        # a fabricated HIGH finding on a sound 2048-bit certificate. The
        # certificate's key is read from the certificate, below.

    def _analyze_expiry(self, info: CertificateInfo) -> None:
        """Analyze certificate expiry and set risk level."""
        if not info.not_after:
            return

        now = datetime.now(timezone.utc)
        delta = info.not_after - now
        info.days_remaining = max(0, delta.days)
        info.is_expired = delta.total_seconds() < 0

        # The expired certificate takes the scan's vector (8.2, HIGH); it was
        # CRITICAL here and HIGH in the scan. A certificate that still works
        # cannot rank above one that has expired, so the 7-day warning, which
        # was CRITICAL, is HIGH as well.
        if info.is_expired:
            info.expiry_risk = "EXPIRED"
            info.findings.append({
                "severity": cvss.severity_band(cvss.score_for(tls_chain.EXPIRED_LEAF_VECTOR)),
                "message": f"Certificate EXPIRED {abs(delta.days)} days ago",
                "remediation": "Renew immediately with certbot or your CA portal",
            })
        elif info.days_remaining <= 7:
            info.expiry_risk = "CRITICAL_7D"
            info.findings.append({
                "severity": "HIGH", "message": f"Certificate expires in {info.days_remaining} days",
                "remediation": "Renew immediately: certbot renew --force-renewal",
            })
        elif info.days_remaining <= 30:
            info.expiry_risk = "WARNING_30D"
            info.findings.append({
                "severity": "HIGH", "message": f"Certificate expires in {info.days_remaining} days",
                "remediation": "Schedule renewal. Run: certbot renew",
            })

    def _analyze_key_strength(self, info: CertificateInfo) -> None:
        """Read the certificate's public key and rate it.

        It used to be inferred from the negotiated cipher suite, two ways and
        both wrong. The type came from the suite NAME — but TLS 1.3 suites
        ("TLS_AES_128_GCM_SHA256") name no authentication algorithm at all, so
        every modern handshake fell through to "Unknown" and the check silently
        did nothing. And the size came from `ssl_object.cipher()[2]`, which is
        the SYMMETRIC key length of the session, then compared against RSA
        thresholds: a TLS 1.2 RSA session with AES-256 produced "Weak RSA key:
        256 bits", a HIGH finding invented about a sound 2048-bit certificate.

        The certificate's key is in the certificate. `cryptography` is imported
        lazily so a scanner installed without it degrades to UNDETERMINED
        rather than failing — but UNDETERMINED, never a guess.
        """
        if not info.der:
            info.key_type = "Unknown"
            info.key_strength = "UNDETERMINED"
            return

        try:
            from cryptography import x509
            from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
        except ImportError:
            info.key_type = "Unknown"
            info.key_strength = "UNDETERMINED"
            info.errors.append(
                "Key strength not assessed: the `cryptography` package is not installed."
            )
            return

        try:
            public_key = x509.load_der_x509_certificate(info.der).public_key()
        except Exception as exc:
            logger.debug("Certificate parse failed for %s: %s", info.domain, exc)
            info.key_type = "Unknown"
            info.key_strength = "UNDETERMINED"
            return

        if isinstance(public_key, rsa.RSAPublicKey):
            info.key_type = "RSA"
            info.key_size = public_key.key_size
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            info.key_type = "ECDSA"
            info.key_size = public_key.curve.key_size
        elif isinstance(public_key, dsa.DSAPublicKey):
            info.key_type = "DSA"
            info.key_size = public_key.key_size
        elif isinstance(public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            # Fixed-parameter curves: there is no size to compare, and both are
            # at or above the 128-bit security level.
            info.key_type = "Ed25519" if isinstance(public_key, ed25519.Ed25519PublicKey) else "Ed448"
            info.key_strength = "STRONG"
            return
        else:
            info.key_type = "Unknown"
            info.key_strength = "UNDETERMINED"
            return

        thresholds = self.KEY_STRENGTH.get(info.key_type, {})
        if not thresholds or info.key_size == 0:
            info.key_strength = "UNDETERMINED"
            return

        if info.key_size < thresholds.get("acceptable", 0):
            info.key_strength = "WEAK"
            info.findings.append({
                "severity": "HIGH",
                "message": f"Weak {info.key_type} key: {info.key_size} bits",
                "detail": (
                    f"The certificate's public key is {info.key_size} bits; "
                    f"{thresholds.get('acceptable')} is the minimum currently considered acceptable."
                ),
                "remediation": "Reissue the certificate with a stronger key.",
            })
        elif info.key_size >= thresholds.get("strong", 0):
            info.key_strength = "STRONG"
        else:
            info.key_strength = "ACCEPTABLE"

    async def _analyze_chain(self, info: CertificateInfo) -> None:
        """Analyze the certificate chain."""
        try:
            context = ssl.create_default_context()
            conn = asyncio.open_connection(
                info.connect_ip or info.domain,
                info.port,
                ssl=context,
                server_hostname=info.domain,
            )
            reader, writer = await asyncio.wait_for(conn, timeout=self.timeout)
            ssl_obj = writer.get_extra_info("ssl_object")
            cert = ssl_obj.getpeercert()
            # The handshake verified the chain, so the answer is known here. It
            # used to be recorded after the close, and a server that reset the
            # connection on close turned a verified chain into an undetermined one.
            info.chain_valid = True
            writer.close()
            try:
                await writer.wait_closed()
            except OSError as exc:  # ConnectionResetError and ssl.SSLError included
                logger.debug("Closing the chain check connection to %s: %s", info.domain, exc)

            # Build chain details from issuer
            chain = []
            if cert:
                leaf = {"type": "leaf", "subject": info.subject.get("commonName", "")}
                leaf["issuer"] = info.issuer.get("commonName", "")
                chain.append(leaf)

                # Issuer as intermediate
                if info.issuer.get("commonName") != info.subject.get("commonName"):
                    chain.append({
                        "type": "intermediate",
                        "subject": info.issuer.get("commonName", ""),
                        "issuer": info.issuer.get("organizationName", "Root CA"),
                    })

            info.chain_details = chain
            info.chain_length = len(chain)

        except ssl.SSLCertVerificationError as e:
            info.chain_valid = False
            # Verification stopped on a fault the page reports on its own: an
            # expired leaf (_analyze_expiry) or a self-signed one
            # (_detect_ca_type). A second finding would count it twice.
            code = getattr(e, "verify_code", None)
            if (code == tls_chain.VERIFY_CERT_HAS_EXPIRED and info.is_expired) or (
                code == tls_chain.VERIFY_DEPTH_ZERO_SELF_SIGNED and info.subject == info.issuer
            ):
                return
            # The scan reports the same failure; both take the severity from
            # one vector. This was CRITICAL with no vector behind it, while the
            # scan said HIGH for the same certificate.
            info.findings.append({
                "severity": cvss.severity_band(cvss.score_for(tls_chain.UNTRUSTED_CHAIN_VECTOR)),
                "message": f"Chain validation failed: {e}",
                "remediation": "Install missing intermediate certificates. Check: https://whatsmychaincert.com/",
            })
        except Exception as exc:
            # Not a verification failure — something else went wrong, so the
            # question is undetermined rather than answered. Leaving chain_valid
            # at None keeps it out of both the finding and the score bonus.
            logger.debug("Chain analysis did not complete for %s: %s", info.domain, exc)
            info.errors.append(
                f"Certificate chain validation did not complete ({type(exc).__name__}); "
                f"chain validity is undetermined."
            )

    def _detect_ca_type(self, info: CertificateInfo) -> None:
        """Detect the Certificate Authority type."""
        issuer_org = info.issuer.get("organizationName", "")
        issuer_cn = info.issuer.get("commonName", "")
        combined = f"{issuer_org} {issuer_cn}"

        # Self-signed check
        if info.subject == info.issuer:
            info.ca_type = "self-signed"
            info.ca_organization = "Self-Signed"
            info.findings.append({
                "severity": "HIGH",
                "message": "Self-signed certificate detected",
                "remediation": "Replace with a trusted CA certificate (Let's Encrypt is free)",
            })
            return

        for ca_key, patterns in self.CA_PATTERNS.items():
            if any(p.lower() in combined.lower() for p in patterns):
                info.ca_type = ca_key
                info.ca_organization = issuer_org or issuer_cn
                return

        info.ca_type = "commercial"
        info.ca_organization = issuer_org or issuer_cn

    async def _check_revocation(self, info: CertificateInfo) -> None:
        """Has the issuer revoked this certificate?

        This used to answer GOOD whenever the certificate named an OCSP
        responder — the presence of a URL was read as the answer that URL
        would have given. Nothing was asked, nothing was verified, and a
        revoked certificate was reported as good in a compliance report.

        A revocation answer is only worth having if it was checked: the
        response must be signed by the issuer (or a delegate it authorised),
        must name this certificate, and must be current. That is a small PKI
        client, and CertMate already carries one. So this asks CertMate when
        one is configured, and otherwise reports UNKNOWN and says why. It
        never infers.
        """
        info.ocsp_url = self._responder_url(info)
        client = _certmate_client()
        if client is None:
            info.revocation_detail = (
                "not checked: no CertMate configured. Set CERTMATE_URL and "
                "CERTMATE_TOKEN so revocation is verified rather than assumed."
            )
            info.ocsp_status = "UNKNOWN"
            return

        try:
            answer = await asyncio.to_thread(
                client.probe, info.domain, port=info.port, check_revocation=True
            )
        except Exception as e:                      # network, auth, anything
            info.revocation_detail = f"CertMate could not be asked: {e.__class__.__name__}"
            info.ocsp_status = "UNKNOWN"
            return

        revocation = (answer or {}).get("revocation") or {}
        status = revocation.get("status")
        info.revocation_source = revocation.get("method") or "certmate"
        info.revocation_detail = revocation.get("error") or ""
        if status == "revoked":
            info.ocsp_status = "REVOKED"
            info.revocation_detail = "revoked by the issuer" + (
                f" ({revocation['reason']})" if revocation.get("reason") else "")
        elif status == "good":
            info.ocsp_status = "GOOD"
        else:
            # unknown / unavailable / not_applicable: an answer nobody verified
            # is not an answer.
            info.ocsp_status = "UNKNOWN"

    @staticmethod
    def _responder_url(info: CertificateInfo) -> str:
        if not info.der:
            return info.ocsp_url
        try:
            from cryptography import x509
            from cryptography.x509.oid import AuthorityInformationAccessOID, ExtensionOID

            cert = x509.load_der_x509_certificate(info.der)
            aia = cert.extensions.get_extension_for_oid(
                ExtensionOID.AUTHORITY_INFORMATION_ACCESS).value
            for description in aia:
                if description.access_method == AuthorityInformationAccessOID.OCSP:
                    return str(description.access_location.value)
        except Exception:
            pass
        return info.ocsp_url

    async def _query_ct_logs(self, info: CertificateInfo) -> None:
        """Query Certificate Transparency logs via crt.sh.

        `ct_logged` stays None unless crt.sh actually answered. It used to
        default to False, so a timeout, a rate limit or an offline scanner —
        none of them rare against crt.sh — reported "not present in any
        Certificate Transparency log" about certificates that plainly are.
        Every CA-issued certificate since 2018 is logged; reading that False as
        a fact meant the report contradicted an easily checked public record,
        and the health score silently withheld its CT bonus for it.
        """
        try:
            url = f"https://crt.sh/?q={info.domain}&output=json"
            async with aiohttp.ClientSession() as session:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    if resp.status != 200:
                        info.errors.append(
                            f"Certificate Transparency lookup unavailable (crt.sh returned {resp.status})."
                        )
                        return
                    data = await resp.json(content_type=None)
                    # An answer, so the question is settled either way.
                    info.ct_logged = bool(data)
                    info.ct_log_count = len(data) if data else 0
                    dates = [e.get("entry_timestamp", "") for e in (data or []) if e.get("entry_timestamp")]
                    if dates:
                        info.ct_first_seen = min(dates)
        except Exception as e:
            logger.debug(f"CT log query failed for {info.domain}: {e}")
            info.errors.append(
                "Certificate Transparency lookup did not complete; CT presence is undetermined."
            )

    async def _check_pinning_headers(self, info: CertificateInfo) -> None:
        """Check for certificate pinning headers."""
        try:
            # Connect to the pinned IP (vhost via Host header), never follow
            # redirects — both would otherwise re-resolve an attacker host.
            host = info.connect_ip or info.domain
            url = f"https://{host}:{info.port}/"
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    url,
                    timeout=aiohttp.ClientTimeout(total=self.timeout),
                    ssl=False,
                    headers={"Host": info.domain},
                    allow_redirects=False,
                ) as resp:
                    headers = resp.headers
                    if "Public-Key-Pins" in headers or "Public-Key-Pins-Report-Only" in headers:
                        info.has_hpkp = True
                    if "Expect-CT" in headers:
                        info.has_expect_ct = True
        except Exception:
            pass

    # Cipher string for the obsolete-protocol probe. Debian (bookworm, and
    # trixie, the base image now) sets OpenSSL's default security level to 2,
    # which refuses TLS 1.0/1.1 CLIENT-side regardless of minimum_version — the
    # handshake dies locally with NO_CIPHERS_AVAILABLE before a byte reaches the
    # target. Without this the probe below could never succeed against any host
    # on earth, and its bare `except` annotated "Protocol not supported — good"
    # turned that permanent local failure into a clean bill of health. The same
    # defect was found and fixed in nis2scan/scanner.py; this copy was missed.
    #
    # Scoped to the throwaway probe context only; it never touches the
    # connection used to read the certificate.
    _WEAK_PROBE_CIPHERS = "ALL:@SECLEVEL=0"

    async def _check_weak_protocols(self, info: CertificateInfo) -> None:
        """Test for TLS 1.0 and 1.1 support.

        Distinguishes three outcomes, where there used to be two: the protocol
        is offered, the protocol is refused by the target, or the probe could
        not run here. Only the first is a finding, and only the first two are
        evidence about the target.
        """
        for version_name, version_enum in [
            ("TLSv1.0", ssl.TLSVersion.TLSv1),
            ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
        ]:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = version_enum
            ctx.maximum_version = version_enum
            try:
                ctx.set_ciphers(self._WEAK_PROBE_CIPHERS)
            except ssl.SSLError:
                # This OpenSSL build cannot offer the protocol at all, so the
                # question is undetermined rather than answered.
                info.errors.append(
                    f"{version_name} support undetermined: the local OpenSSL build "
                    f"refuses to offer it, so the target was never asked."
                )
                continue

            try:
                conn = asyncio.open_connection(
                    info.connect_ip or info.domain,
                    info.port,
                    ssl=ctx,
                    server_hostname=info.domain,
                )
                reader, writer = await asyncio.wait_for(conn, timeout=3)
                writer.close()
                await writer.wait_closed()
            except Exception:
                # The handshake was attempted and did not complete. With a
                # permissive cipher string in place this is genuine evidence
                # that the target does not offer the protocol.
                continue

            info.weak_protocols.append(version_name)
            info.findings.append({
                "severity": "HIGH",
                "message": f"Obsolete protocol {version_name} still supported",
                "remediation": f"Disable {version_name} in your web server configuration",
            })

    def _calculate_score(self, info: CertificateInfo) -> None:
        """Calculate overall certificate health score (0-100)."""
        score = 100
        deductions = {
            "CRITICAL": 40,
            "HIGH": 20,
            "MEDIUM": 10,
        }
        for finding in info.findings:
            score -= deductions.get(finding["severity"], 5)

        # Bonuses
        # `is True` on purpose: an undetermined chain must earn neither the bonus
        # nor a penalty.
        if info.chain_valid is True:
            score = min(100, score + 5)
        # `is True` on purpose: an undetermined lookup must not be scored as
        # an absence.
        if info.ct_logged is True:
            score = min(100, score + 5)
        if info.key_strength == "STRONG":
            score = min(100, score + 5)

        info.score = max(0, score)

    def to_dict(self, info: CertificateInfo) -> Dict[str, Any]:
        """Serialize to JSON-safe dict."""
        return {
            "domain": info.domain,
            "ip": info.ip,
            "port": info.port,
            "subject": info.subject,
            "issuer": info.issuer,
            "serial_number": info.serial_number,
            "fingerprint_sha256": info.fingerprint_sha256,
            "validity": {
                "not_before": info.not_before.isoformat() if info.not_before else None,
                "not_after": info.not_after.isoformat() if info.not_after else None,
                "days_remaining": info.days_remaining,
                "is_expired": info.is_expired,
                "expiry_risk": info.expiry_risk,
            },
            "key": {
                "type": info.key_type,
                "size": info.key_size,
                "strength": info.key_strength,
            },
            "chain": {
                "length": info.chain_length,
                "valid": info.chain_valid,
                "details": info.chain_details,
            },
            "sans": info.sans,
            "wildcard": {
                "is_wildcard": info.is_wildcard,
                "domains": info.wildcard_domains,
            },
            "tls": {
                "version": info.tls_version,
                "cipher_suite": info.cipher_suite,
                "weak_protocols": info.weak_protocols,
            },
            "ca": {
                "type": info.ca_type,
                "organization": info.ca_organization,
            },
            "ocsp": {
                "status": info.ocsp_status,
                "url": info.ocsp_url,
                "source": info.revocation_source,
                "detail": info.revocation_detail,
            },
            "ct": {
                "logged": info.ct_logged,
                "log_count": info.ct_log_count,
                "first_seen": info.ct_first_seen,
            },
            "pinning": {
                "hpkp": info.has_hpkp,
                "expect_ct": info.has_expect_ct,
            },
            "score": info.score,
            "findings": info.findings,
            "errors": info.errors,
        }
