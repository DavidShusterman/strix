---
name: web-cache-deception
description: Web cache deception testing — tricking a CDN/proxy into caching an authenticated response under an unauthenticated, cacheable URL so any visitor is served another user's private data
---

# Web Cache Deception

Reverse proxies and CDNs (Cloudflare, Fastly, Akamai, Varnish, CloudFront, nginx) often decide what to cache from the URL's extension or path prefix (`.css`, `.js`, `.jpg`, `/static/`). If the origin returns the *authenticated* page for a crafted path that the cache treats as a public static asset, the cache stores one user's private response under a URL anyone can request. This is distinct from cache *poisoning* (injecting content into a normally-cached resource via unkeyed inputs) — deception leaks victim data; poisoning serves attacker content. Both are worth testing on any CDN-fronted authenticated app.

## Attack Surface
- Any authenticated page that reflects user data (account, profile, dashboard, API that returns the caller's record)
- Apps behind a CDN/proxy with extension- or prefix-based cache rules
- Look for cache headers in responses: `CF-Cache-Status`, `X-Cache`, `Age`, `Cache-Control`

## The Mechanism
```
Attacker (own session):  GET /account/foo.css
  → cache miss → origin ignores the fake suffix, returns /account (the attacker's authenticated page)
  → cache stores the response keyed on /account/foo.css because ".css" looks static

Victim OR any unauth visitor:  GET /account/foo.css
  → cache HIT → served the stored authenticated response
```
If the stored body is keyed per-attacker it leaks the attacker to others (low value); the high-value case is when a victim's own request to a cacheable path gets cached and then served to the attacker, or when the cached page contains session tokens / CSRF tokens.

## Probing

```bash
TARGET=https://target
AUTH='session=<YOUR_AUTH_COOKIE>'

# 1) Authenticated request to a fake-static path; note cache + body size
curl -s -i -H "Cookie: $AUTH" "$TARGET/account/foo.css" | grep -iE '^(HTTP|cache-control|age|x-cache|cf-cache-status|content-length)'

# 2) Immediately request the SAME url with NO cookie
curl -s -i "$TARGET/account/foo.css" | grep -iE '^(HTTP|age|x-cache|cf-cache-status)'
#   → X-Cache: HIT / CF-Cache-Status: HIT with the authenticated content = deception confirmed
```

## Path-confusion variants to try
Different cache/origin pairs normalise paths differently; cycle through these against a known authenticated endpoint:

| Variant | Example |
|---|---|
| Appended extension | `/account.css`, `/account/foo.js` |
| Path parameter | `/account.css/anything` |
| Encoded delimiter | `/account%2Ffoo.css`, `/account%3Bfoo.css` |
| Matrix / semicolon | `/account;foo.css` |
| Double extension | `/account.html.css` |
| Static prefix traversal | `/static/..%2faccount`, `/assets/../account` |
| Double slash | `/account//foo.css` |

## Confirming it (not a false positive)
A finding is real only when **all** hold:
1. The second (unauthenticated or cross-user) request returns a **HIT** on the cache, and
2. the body served contains **private, user-specific data** (name, email, balance, PII) or a **session/CSRF token** — not a public page and not a 404/login redirect, and
3. it is **repeatable**.

A `Cache-Control: public` header alone, or a cache HIT on a page with no private content, is informational, not a vulnerability. If the cached content is only the attacker's own data and cannot be made to capture a victim, record it as low/informational and say so.

## Severity guide
- Cached response exposes a session token / enables ATO → Critical
- Cached response exposes PII (name, email, address, balance) to arbitrary visitors → High/Critical
- Cache HIT on authenticated page with no sensitive content → Informational

## Remediation (for the report)
Cache by `Content-Type`, not URL extension; send `Cache-Control: private, no-store` on every authenticated response; key cache on `Cookie`/`Authorization` for dynamic paths; disable "cache everything" rules on authenticated routes.

## Tools
- Burp Repeater + **Param Miner** (unkeyed-input / cache probing)
- `curl` for the two-request HIT/MISS proof

<!-- Adapted for the 8200 Strix fork from the Decepticon skills library (BitterSecurity/Decepticon, Apache-2.0). -->
