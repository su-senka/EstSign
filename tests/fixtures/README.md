# Test fixtures

## From digidoc4j

These come from [open-eid/digidoc4j](https://github.com/open-eid/digidoc4j) (`develop` branch,
`digidoc4j/src/test/resources/testFiles/valid-containers/`) and are redistributed under its
license, the GNU Lesser General Public License v2.1, for testing only.

| File | Source | Signature | Profile |
|---|---|---|---|
| `rsa-lt.asice` | `valid-asice.asice` | RSA-SHA256 | ASiC-E, LT |
| `ecdsa-lt.asice` | `valid-asice-esteid2018.asice` | ECDSA-SHA384 | ASiC-E, LT |
| `bdoc-lt-tm.bdoc` | `valid-bdoc-tm.bdoc` | RSA-SHA256 | BDOC, LT-TM (`SignaturePolicyIdentifier`, no `SignatureTimeStamp`) |

`rsa-lt.asice`'s signer (issuer "TEST of ESTEID-SK 2015") expired on 2021-04-12 and has no AIA
extension. Use it for zip layout, canonicalization and signature checks, never for OCSP.
`ecdsa-lt.asice` (issuer "TEST of ESTEID2018") has a working AIA extension.

## Negative controls

Each is generated from `ecdsa-lt.asice` with exactly one defect. Every other zip entry is copied
byte for byte with its original timestamp and compression, so the scripts are deterministic.

| File | Defect | Local SiVa | Script |
|---|---|---|---|
| `tampered-ecdsa-lt.asice` | one bit flipped in the signed `test.txt` | `TOTAL-FAILED` / `HASH_FAILURE` | `scripts/make-tampered-fixture.sh` |
| `missing-file-ecdsa-lt.asice` | signed `test.txt` removed (its manifest row stays) | `INDETERMINATE` / `SIGNED_DATA_NOT_FOUND` | `scripts/make-structural-fixtures.sh` |
| `extra-file-ecdsa-lt.asice` | unsigned `unsigned.txt` added, with a manifest row | `TOTAL-FAILED` / `FORMAT_FAILURE` | `scripts/make-structural-fixtures.sh` |
| `mismatched-ocsp-ecdsa-lt.asice` | OCSP response replaced with `rsa-lt.asice`'s: valid, signed, `good`, about a different certificate | `INDETERMINATE` / `CERTIFICATE_CHAIN_GENERAL_FAILURE`, format drops to `XAdES_BASELINE_T` | `scripts/make-mismatched-ocsp-fixture.sh` |

Notes:

- Without `tampered-ecdsa-lt.asice` every fixture passes, and the SiVa suite would stay green even
  if TEST-mode trust silently stopped working.
- A missing file is `INDETERMINATE`, not `TOTAL-FAILED`: data the validator can't see, it can't
  judge.
- The extra file gets a manifest row on purpose. The manifest isn't signed, so anyone adding a file
  can add its row, and without one the fixture would trip the manifest check instead of reference
  coverage.
- In the mismatched-OCSP fixture, `RevocationValues` isn't covered by the signature or the
  timestamp, so every other check still passes. `rsa-lt`'s response is also older than
  `ecdsa-lt`'s timestamp, so it's out of order as well. `ContainerValidator` reports `TRY_LATER`
  instead of SiVa's `CERTIFICATE_CHAIN_GENERAL_FAILURE`, since it doesn't build chains.

## OCSP (`ocsp/`)

Request and response captured from SK's demo AIA responder (`http://aia.demo.sk.ee/esteid2018`)
for `ecdsa-lt.asice`'s signer on 2026-09-23. Request nonce (RFC 8954, 16 bytes), for
`OcspClient.ParseAndVerify`'s `expectedNonce`:

```
F4 16 B0 62 6B 4F 37 7B 9A 3C 68 B3 58 42 ED 37
```

`ecdsa-lt.response.der`: status `good`, responder `C=EE, O=SK ID Solutions AS,
OID.2.5.4.97=NTREE-10747013, CN=DEMO of ESTEID2018 OCSP RESPONDER 2026`, `producedAt`
`2026-09-23T07:05:53Z`. `OcspClientTests` pins these.

## Timestamp (`timestamp/`)

`demo-tsa-response.der` is a raw RFC 3161 `TimeStampResp` from SK's demo TSA
(`http://tsa.demo.sk.ee/tsa`), captured 2026-09-23 over the SHA-256 digest
`A1C0E340C8A714879425C194BCA721014D3C1D73B4815875DC345A84B75E2A0A`.

The client sends a fresh random nonce every time, so replaying this response can never fully pass,
which makes it a free nonce-mismatch test. `Rfc3161TimestampClientTests` also flips single bytes in
it to hit the signature check and the decode failure.
