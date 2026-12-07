# Scanner Checks

The scanner runs automated checks against each target. Checks are grouped by category and mapped to NIS2 Art. 21 articles.

## Severity

A finding that publishes a CVSS v3.1 vector is labelled with the band of that vector, as Table 14 of the specification defines it: Low 0.1 to 3.9, Medium 4.0 to 6.9, High 7.0 to 8.9, Critical 9.0 to 10.0. The score is computed from the vector, and a test fails when a label and its vector disagree. A finding with no attack vector, such as a domain about to expire or a CA key Chrome will stop trusting, publishes no CVSS vector or score; its label is stated with the check. Each finding lowers its host's score by 50 (CRITICAL), 20 (HIGH), 10 (MEDIUM) or 5 (LOW).

## Port Scanning

Scans for open ports on the following services:

| Port | Service |
|---|---|
| 21 | FTP |
| 22 | SSH |
| 23 | Telnet |
| 53 | DNS |
| 80 | HTTP |
| 443 | HTTPS |
| 445 | SMB |
| 3306 | MySQL |
| 3389 | RDP |
| 5432 | PostgreSQL |
| 6379 | Redis |
| 8080 | HTTP Alternate |
| 8443 | HTTPS Alternate |
| 27017 | MongoDB |

Each port is probed with an async TCP connection (2-second timeout). Findings are generated for exposed management ports (SSH, RDP, Telnet, SMB) and cleartext protocols (FTP, HTTP, Telnet), as well as exposed database ports (MySQL, PostgreSQL, Redis, MongoDB).

**NIS2 mapping**: Art. 21(e) — secure acquisition, 21(h) — cryptography and network security.

## TLS/SSL

- **Protocol version detection**: connects to port 443/8443 and reads the negotiated TLS version.
- **Weak version probing**: attempts connections forcing TLS 1.0 and TLS 1.1 individually. Flags them if the server accepts these deprecated versions.
- **Cipher detection**: reports the cipher suite negotiated on the primary connection.
- **Certificate validation**: uses Python's `ssl` module to retrieve the peer certificate. Checks chain trust and hostname match. A chain that does not validate and a certificate that does not cover the hostname are both HIGH, from one CVSS v3.1 vector (`AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N`, 7.4), on the scan and on the certificates page. The certificate is read without verifying it, so an expired, self-signed or untrusted certificate is still described and reported; trust is judged on a separate, verifying connection. An expired certificate is reported as expired and not also as a chain that does not validate, and the certificate analysis (`POST /api/v1/certificates/check`) does the same for a self-signed certificate. An expired certificate is HIGH from one CVSS v3.1 vector (`AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:H`, 8.2) in the scan and in the certificate analysis, and the analysis's warning for a certificate that expires within 7 days is HIGH as well: a certificate that still works does not rank above one that has expired.
- **Chain key inventory**: reads the public key of every certificate in the chain (algorithm, RSA size or EC curve, position). It uses the path verified against the scanner's trust store, which includes the root; when the chain does not verify, the chain as served. The source is stated in the finding, and the path a browser builds can differ when cross-signed certificates exist. When the chain cannot be read, the result is undetermined and an INFO finding says so.
- **ECDSA P-256 CA key** (HIGH): an intermediate or root certificate with a P-256 key. Chrome stops trusting CA keys on ECDSA P-256 from 2027-03-15 and shows a full-page interstitial for sites whose certificates chain to such a CA ([Chrome Security Team, 2026-12-03](https://blog.google/security/keeping-https-connections-safe-in-chrome/)). A chain that does not validate is already HIGH here. The leaf's own key is outside that rule and is not reported.
- **RSA key below 2048 bits** (HIGH), in any position: CA/Browser Forum Baseline Requirements 6.1.5 require at least 2048 bits, and NIST SP 800-131A Rev. 2 disallows RSA below 2048 bits for signature generation.
- **Hybrid post-quantum key exchange** (INFO, MEDIUM on high quantum risk assets): one more TLS 1.3 connection offers only `X25519MLKEM768`, the group that combines X25519 with ML-KEM-768 ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)). A completed handshake means the server accepts it and nothing is reported. A TLS alert, which is also what a server without TLS 1.3 sends, gives an INFO finding. Any other failure, or a scanner that cannot offer the group, gives an INFO finding that says the check was not assessed. The probe needs Python 3.15 or later and OpenSSL 3.5 or later. The finding also names the group a default client negotiated on the reading connection. The refusal is MEDIUM instead of INFO on an asset that the BIA lists as a dependency of a process whose data must stay confidential for 10 years or more: the API writes those assets into the scan configuration (`pq_high_risk_targets`) when the scan is created, and the scanner matches each host by name, by address or by address inside a range. A scan made through the MCP single-target tool carries no such list.
  - The finding is INFO because its weight depends on how long the data behind the service must stay confidential, which a scan cannot see. The [EU PQC Coordinated Implementation Roadmap](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography) v1.1 (2025) names "store now, decrypt later" attacks (sec. 2) and recommends standardised hybrid solutions (sec. 4.1). It counts data that must stay confidential for 10 years or more as high quantum risk, to be protected by the end of 2030 (sec. 4.2 and 5).

**NIS2 mapping**: Art. 21(h) — cryptography.

## HTTP Security Headers

The scanner performs an HTTP GET to the root path of each domain and inspects the response headers.

### Required headers

| Header | Purpose | Finding when absent |
|---|---|---|
| `Strict-Transport-Security` | Enforce HTTPS, prevent protocol downgrade (HSTS) | Medium |
| `Content-Security-Policy` | Restrict resource origins, mitigate XSS and injection | Medium |
| `X-Frame-Options` | Prevent clickjacking via iframe embedding | Medium |

### Information-leaking headers

The scanner captures these headers when present and includes them in the finding detail. Presence is informational — they disclose technology stack details that aid attackers.

| Header | What it leaks |
|---|---|
| `Server` | Web server name and version |
| `X-Powered-By` | Runtime or framework |
| `X-AspNet-Version` | ASP.NET version |
| `X-Generator` | CMS or generator |

**NIS2 mapping**: Art. 21(e) — secure acquisition and development.

## DNS Security

DNS checks use `dnspython` and run in a thread executor to avoid blocking the async loop.

- **DNSSEC**: queries for `DNSKEY` records on the domain. If present, DNSSEC is reported as enabled.
- **Zone transfer (AXFR)**: resolves the domain's NS records, then attempts an AXFR transfer against each nameserver. Flags the domain if any nameserver allows it.
- **SPF**: queries TXT records for the domain and looks for a record starting with `v=spf1`.
- **DMARC**: queries TXT records at `_dmarc.<domain>` and looks for a record starting with `v=DMARC1`.

DNS checks are only run when the target is a domain (not an IP address or CIDR range).

**NIS2 mapping**: Art. 21(e) — secure network configuration.

## Legal Compliance

Legal checks use `playwright` (headless browser) to render the page and analyze the DOM. They only run on root domains and `www.` subdomains, not on IP addresses or service subdomains.

- **P.IVA (VAT number)**: searches for an Italian VAT number pattern (11 digits) in the page content. Required by Italian law for commercial sites.
- **Privacy policy**: searches for keywords like "privacy policy", "informativa privacy" in the rendered page.
- **Cookie banner**: searches for cookie consent keywords ("cookie", "accetta", "accept cookies", "manage cookies", etc.) in the rendered page.

**NIS2 mapping**: Art. 21(a) — risk policies and governance.

## Secrets Detection

Scans the HTML body of HTTP responses for leaked secrets. The scanner checks for these patterns (defined in `secrets.py`):

| Pattern | Description |
|---|---|
| `AKIA[0-9A-Z]{16}` | AWS access keys |
| `aws_secret_access_key = ...` | AWS secret keys |
| `-----BEGIN (RSA\|EC\|DSA) PRIVATE KEY-----` | Private keys (RSA, EC, DSA) |
| `ghp_[a-zA-Z0-9]{36}` | GitHub personal access tokens |
| `api[_-]?key[:=] ...` | Generic API key assignments (20+ character values) |
| `eyJ...` (three Base64 segments separated by dots) | JWT tokens in page source |

**NIS2 mapping**: Art. 21(e) — secure development practices.

## WHOIS

- **Domain expiry** (HIGH, no CVSS vector): uses `python-whois` to look up the domain's expiration date. Flags domains expiring within 30 days.

WHOIS checks are only run when the target is a domain.

## WAF/CDN Detection

Detects the presence of Web Application Firewalls and CDN providers by matching response headers and cookie values against known indicators:

- Cloudflare (cf-ray header, __cfduid cookie)
- Akamai (x-akamai header)
- AWS CloudFront (x-amz-cf-id header)
- Fastly (x-fastly header)
- Incapsula/Imperva (incap_ses, visid_incap cookies)
- Sucuri (x-sucuri-id header)

## Sensitive Files

Probes for files that should not be publicly accessible:

| Path | Detection Logic |
|---|---|
| `/.git/HEAD` | Returns 200 and body contains `ref: refs/` |
| `/.env` | Returns 200 and body contains `=` |

Responses are validated to avoid false positives from custom 404 pages that return HTTP 200.

## security.txt

Checks for the presence of `/.well-known/security.txt` per RFC 9116. Falls back to `/security.txt` if the well-known path returns a non-200 status.

## Subresource Integrity

Parses the HTML body for external `<script>` tags (those with an `src` attribute pointing to a different host). Flags scripts that do not include an `integrity` attribute (SRI).

## Cookie Security

Analyzes `Set-Cookie` headers in the HTTP response:

- **Secure** flag: cookie should only be sent over HTTPS.
- **HttpOnly** flag: cookie should not be accessible via JavaScript.
- **SameSite** attribute: CSRF protection.

## Compliance Engine

After the checks finish, the compliance engine turns findings into a score.

It is computed **per host, then averaged over the hosts that answered** — not
per NIS2 article. Each host starts at 100 and every finding on it deducts:

| Severity | Deduction |
|---|---|
| CRITICAL | −50 |
| HIGH | −20 |
| MEDIUM | −10 |
| LOW | −5 |
| INFO | none — informational findings never move the score |

A host score is floored at 0, and the scan's score is the mean of the host
scores over `active_hosts` (the hosts that responded).

**A scan that assessed nothing has no score at all.** Both ways that happens —
no target resolved, or targets that never answered — used to produce 100/100,
which reads as a clean bill of health for a scan that observed nothing. The
score is now `null`, carrying the reason instead.

Alongside the score the engine stores a `compliance_matrix` snapshot on the
scan, mapping findings to the Art. 21(2) sub-paragraphs.

Read the number conservatively: 70 means there are material open findings, not
that the organisation is 70% compliant with the directive.
