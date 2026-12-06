# Security Policy

hostwall is security software, so we treat reports against it as top priority.

## Supported versions

The latest minor release gets security fixes. When a new minor release comes out (for example 1.1), the previous one (1.0) still gets fixes for critical issues for 3 months, so you have time to upgrade.

| Version | Supported |
| --- | --- |
| latest 1.x | ✅ |
| previous 1.x minor | critical fixes for 3 months |
| 0.x (development builds) | ❌ |

## Reporting a vulnerability

**Please do not open a public issue.** Report privately through [GitHub private vulnerability reporting](https://github.com/hostwall/hostwall/security/advisories/new).

Include what you found, how to reproduce it, and the impact you expect. You can expect:

- an acknowledgement within **2 working days**,
- an assessment within **7 days**,
- a fix and advisory as soon as possible after that, crediting you unless you prefer otherwise.

## What counts as a vulnerability

- **Bypasses:** a request that should be blocked under the active rules but gets through (encoding tricks, header or body parsing differences, HTTP/2 or HTTP/3 quirks, request smuggling).
- **Attacks on hostwall itself:** remote code execution, crashes or hangs from crafted requests, memory exhaustion, authentication or authorisation flaws in the dashboard or API.
- **Leaks:** exposure of secrets, certificates, session data or logged request data to unauthorised users.
- **Supply chain:** problems with release signing, the install script or update checks.

## Not vulnerabilities

- A specific attack payload that the current CRS paranoia level doesn't catch. Please open a [false positive or missed attack](https://github.com/hostwall/hostwall/issues/new/choose) issue instead, unless the payload targets an unpatched real-world application.
- Volumetric network-layer DDoS (layer 3/4). A self-hosted WAF can't absorb those; see the docs on running hostwall behind a CDN.
- Missing hardening on a dashboard you exposed to the internet on purpose without 2FA.
