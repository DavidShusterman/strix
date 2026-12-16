---
name: saml
description: SAML 2.0 testing covering XML signature wrapping (XSW 1-8), signature stripping, comment injection, KeyInfo/certificate confusion, assertion replay, and IdP metadata abuse
---

# SAML 2.0

SAML is XML-based SSO used heavily in enterprise apps. Signatures protect assertions, but XML's structural flexibility gives many ways to confuse a signature validator into verifying one element while the application trusts another. A single successful variant is full authentication bypass / account takeover, so treat any SAML SP as high-value.

## Attack Surface

- Service Provider (SP) endpoints: `/saml/login`, `/sso/saml`, `/saml2/acs`, `/Shibboleth.sso/SAML2/POST`, `/simplesaml/`
- Metadata: SP at `/saml/metadata`, `/sp/metadata.xml`; IdP at `/idp/metadata.xml`
- Message carriers: form params `SAMLRequest` / `SAMLResponse` (base64, often DEFLATE-compressed for redirect binding), `RelayState`
- Libraries with a history of bypasses: python3-saml / OneLogin, ruby-saml, passport-saml, Spring Security SAML, SimpleSAMLphp, older Shibboleth

## Reconnaissance

```bash
# Decode a captured SAMLResponse (POST binding = base64 only)
echo "$SAMLResponse" | base64 -d | xmllint --format -

# Redirect binding = base64 + raw DEFLATE
echo "$SAMLResponse" | base64 -d | python3 -c "import sys,zlib; sys.stdout.write(zlib.decompress(sys.stdin.buffer.read(),-15).decode())"
```

Map, before attacking: which element is signed (the `<Response>`, the `<Assertion>`, or both), the `ID` attributes, the `Issuer`, `Destination`, `NotOnOrAfter`, and whether the SP pins the IdP certificate or trusts a cert carried inline in `<ds:KeyInfo>`.

## Key Techniques

### 1. XML Signature Wrapping (XSW)
The canonical SAML bug class: the validator checks the signature over the original (still-valid) element, while the application reads identity claims from an injected, unsigned element. Eight canonical variants (XSW1-8) vary *which* element is signed, *what* is injected, and *where* it sits relative to the signed element and its `ID`.

```xml
<!-- XSW: keep the original signed Assertion valid, add an evil one the app reads first -->
<samlp:Response>
  <saml:Assertion ID="evil">
    <saml:Subject><saml:NameID>admin@target.com</saml:NameID></saml:Subject>
    <!-- original signed assertion moved inside/aside so its signature still verifies -->
    <saml:Assertion ID="orig"> ...victim... <ds:Signature>...</ds:Signature> </saml:Assertion>
  </saml:Assertion>
</samlp:Response>
```

Run all 8 with **SAML Raider** (Burp). Any variant that returns a session authenticated as the injected identity is confirmed.

### 2. Signature stripping / missing-signature enforcement
Delete the `<ds:Signature>` entirely, or submit an unsigned assertion. Some SPs only validate a signature *if present* and accept the assertion when it is absent. Also test: signed `<Response>` but unsigned `<Assertion>` (and vice versa) — if the SP reads claims from the unsigned half, you win.

### 3. Comment / text-node truncation (ruby-saml, python3-saml classes)
Canonicalisation differences mean the signature is checked over one text value but the app reads another:
```xml
<saml:NameID>admin@target.com<!---->.attacker.com</saml:NameID>
```
Some parsers return `admin@target.com`; the validated node is unchanged. CVE-2017-11427 / CVE-2018-0489 and the 2025 ruby-saml round are this family — if the SP uses a known-vulnerable library+version, test it directly.

### 4. KeyInfo / certificate confusion
If the SP validates against the cert embedded in the message's `<ds:KeyInfo>` instead of its pinned trust store, sign your own forged assertion with your own key and attach your own cert. Instant forgery.

### 5. Assertion replay
Capture a victim's valid `SAMLResponse` and resend it. SPs that do not track used `ID`s / enforce `NotOnOrAfter` accept the replay.

### 6. Unpinned IdP metadata
If the SP fetches IdP metadata from a URL at runtime (not pinned/cached), poisoning or spoofing that URL lets you register an attacker-controlled signing cert as the "IdP".

## Tools
- **SAML Raider** (Burp extension) — XSW1-8 automation, signature ops, cert injection, message editing. The primary tool.
- `xmllint` / `samltool.com` — decode and pretty-print.
- Known-vuln libraries → pin the exact version and check its CVE history before hand-crafting.

## Validation / False-Positive Discipline
- A confirmed finding means a **request produced a session authenticated as a subject you were not entitled to** (injected or forged identity), reproduced at least twice. Capture the request and the authenticated response as evidence.
- A 500 or a parser error is **not** a bypass — it is an input-handling bug at most. Do not report "the server accepted malformed XML" without a demonstrated identity change.
- Comment-truncation findings must show the *concrete* identity the app resolved differs from the signed one.
- Test only on in-scope SPs with authorised test accounts; never replay a real third party's assertion.

<!-- Adapted for the 8200 Strix fork from the Decepticon skills library (BitterSecurity/Decepticon, Apache-2.0). -->
