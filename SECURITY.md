# Security policy

## Reporting a vulnerability

Report privately through **[GitHub Security Advisories](https://github.com/su-senka/EstSign/security/advisories/new)**
(Security → Report a vulnerability), or by email to the address on the maintainer's GitHub profile
if you cannot use that form.

Please do not open a public issue for a vulnerability first. Include what you did, what happened,
and — if you have one — a container or a test that reproduces it. Small, ugly repro files are more
useful than descriptions.

This is a personal open-source project with one maintainer, so an honest expectation rather than a
service-level promise: acknowledgement within a few days, and a fix or a written explanation of why
it is not one before any public disclosure.

## Supported versions

Only the latest 0.x release. There is no back-porting while the project is pre-1.0.

## What counts as a vulnerability here

This library's job is to produce signatures that are what they claim to be, and to refuse to
validate ones that are not. Anything that breaks either half is in scope:

- A container that `ContainerValidator` reports as `TOTAL-PASSED` or `INDETERMINATE` when the
  signature, a reference digest, the timestamp imprint or the OCSP correspondence is in fact
  broken. **Reporting something as valid when it is not is the worst failure this code has**, and
  the whole validation suite is built around catching it.
- A signature this library produces that does not actually cover what it appears to cover — a data
  file outside the references, a manifest that disagrees with the zip, a certificate in
  `ds:KeyInfo` that is not the one the signed properties attest to.
- Accepting an OCSP response or timestamp token whose signature does not verify, or that is about
  a different certificate than the one being validated.
- Any path where a signature value, digest or certificate reaches a caller without the check the
  API's documentation says it performs.

## What is out of scope, by design

These are known and documented, not oversights — see the README's "Limits" section:

- **No trust decisions.** There is no EU trusted-list (TSL/LOTL) support in v0.1, so
  `ContainerValidator` never reports `TOTAL-PASSED` and never claims a certificate is trusted.
  "This library does not establish trust" is the documented design, not a vulnerability.
- **A Baseline-B container reported `INDETERMINATE`** where SiVa's POLv4 policy reports
  `TOTAL-FAILED`. This library has no policy engine; the divergence is deliberate and tested.
- **Demo endpoints.** The Smart-ID, Mobile-ID and TSA credentials in this repository are SK's own
  published demo values. They are public by design and are not secrets.
- **OCSP responder chain verification beyond one link**, which needs a trust anchor v0.1 does not
  have.
- Weaknesses in the underlying algorithms or in .NET's cryptography — report those upstream.

## Cryptography

No cryptography is implemented here. Hashing, RSA and ECDSA verification, XML canonicalization,
RFC 3161 token parsing and ASN.1 come from .NET's own
`System.Security.Cryptography.*` and `System.Formats.Asn1`. What this project writes is the
container format, the XAdES structure, and the decisions about what to check — which is where its
bugs will be.
