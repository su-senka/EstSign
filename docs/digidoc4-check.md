# What DigiDoc4 shows

DigiDoc4 is Estonia's desktop signing client. It can't be automated, so this page records what it
showed for containers this library made, next to a digidoc4j-made container as the control.

Environment: DigiDoc4 4.11.0 on macOS, stock install, no configuration changes.

| Screenshot | Container |
|---|---|
| [`digidoc4-ecdsa-lt-fixture.png`](images/digidoc4-ecdsa-lt-fixture.png) | `tests/fixtures/ecdsa-lt.asice`, made by **digidoc4j** (the control) |
| [`digidoc4-smartid.png`](images/digidoc4-smartid.png) | Made by **this library**: Smart-ID demo signature (RSA), SK demo timestamp, OCSP response for that certificate (`SmartIdDemoTests`) |
| [`digidoc4-mobileid.png`](images/digidoc4-mobileid.png) | Made by **this library**: the same with Mobile-ID (ECDSA P-256) (`MobileIdDemoTests`) |
| [`digidoc4-two-signers-overview.png`](images/digidoc4-two-signers-overview.png), [`-smartid`](images/digidoc4-two-signers-smartid.png), [`-mobileid`](images/digidoc4-two-signers-mobileid.png) | Made by **this library**: one file signed twice, Smart-ID then Mobile-ID |

Local SiVa in TEST mode reports every one of them `XAdES_BASELINE_LT` / `TOTAL-PASSED`.

## What it says

Every container, the control included, gets the same red "Signature is unknown", the same
`Signature format: BES/time-stamp`, and the same technical lines in the same order:

```
SignatureXAdES_LTA.cpp:122 Signature validation
SignatureXAdES_B.cpp:643 Unable to verify signing certificate
X509CertStore.cpp:218 unable to get local issuer certificate
TS.cpp:255 Certificate status: unknown
time stamp routines:0 error:17800064:time stamp routines::certificate verify error
OCSP.cpp:220 Failed to verify OCSP Responder certificate
OCSP routines:0 error:13800065:OCSP routines::certificate verify error
```

The only differences are the ones that should differ: signer, issuer, signature method, times.
DigiDoc4 found and displayed the timestamp (`DEMO SK TIMESTAMPING UNIT 2025E`) and the embedded
OCSP response in every container. It parsed them; it declined to trust them.

## Why "unknown"

A stock DigiDoc4 validates against the production EU trusted list, which doesn't contain SK's test
CAs, test TSA or test OCSP responders. No demo-signed container can show as valid there, digidoc4j's
included. It's the same wall SiVa hits without its TEST profile, and the dialog says so itself:
*"Signature status is displayed 'unknown' if you don't have all validity confirmation service
certificates and/or certificate authority certificates installed into your computer."*

`BES/time-stamp` is libdigidocpp's name for the profile, not a downgrade. DSS/SiVa calls the same
containers `XAdES_BASELINE_LT`.

So what this shows: **DigiDoc4 displays a container made by this library exactly as it displays one
made by digidoc4j**, down to the warning text. The trust verdict comes from SiVa in TEST mode.

## The two-signer container

- Both signatures are listed in signing order with the right names ("OK TEST, 40404040009" for
  Smart-ID, "MARY ÄNN O'CONNEŽ-ŠUSLIK TESTNUMBER, 51307149560" for Mobile-ID), one data file.
- Each panel shows its own signature method, `rsa-sha256` and `ecdsa-sha256`.
- Each resolves its own OCSP responder and CA generation (EID-Q 2024E for Smart-ID, EID-Q 2021E
  for Mobile-ID).
- The Smart-ID panel is field for field the same as in the single-signer container, times aside,
  so adding the second signature didn't touch the first.

DigiDoc4 also separates `Signing time (UTC)` (the timestamp's `genTime`) from `Claimed signing time
(UTC)` (`xades:SigningTime`), the same split `ValidationReport` makes between `TimestampTime` and
`SigningTime`. Timestamp to OCSP was 0-1 seconds in the containers this library made.

## Not tried

Pointing DigiDoc4 at the test trusted list. The bundled `digidocpp.conf` only has `tsl.autoupdate`,
`tsl.cache`, `tsl.onlineDigest` and `tsl.timeOut`, no URL setting. Seeding the `tsl.cache`
directory with the test TSL might work; nobody has tried.
