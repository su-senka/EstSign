# Changelog

All notable changes to this project are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-12-24

No library API changes.

### Added

- The `estsign` CLI sample ships as a .NET tool: `dotnet tool install --global EstSign.Cli`.
- `estsign --version`.
- `create --force`, to replace an existing file on purpose.
- Package icon.

### Fixed

- `estsign create` no longer overwrites an existing container. It used to replace a signed
  container with an unsigned one and exit 0. It now exits 1 unless `--force` is given.
- `sign` and `create` write to a temporary file and move it into place, so a failure while saving
  can't leave a truncated container behind.
- `sign`, `validate` and `siva` report a missing container as `no such file`, exit 4, the same way
  `create` already did, instead of the runtime's exception message.

## [0.1.0] - 2026-12-20

First release. Targets `net10.0`; the only dependencies are `System.Security.Cryptography.Xml`
and `System.Security.Cryptography.Pkcs`.

### Added

- **EstSign.Core**
  - `AsiceContainer`: create, open and save ASiC-E containers with the zip layout the profile
    requires (`mimetype` first, stored, no data descriptor). Signature entries and the manifest of
    an opened container are written back byte for byte.
  - Two-phase XAdES signing: `SignatureBuilder.Prepare` returns a `PendingSignature` that
    serializes to JSON, `SignatureBuilder.FinalizeAsync` inserts the signature value and verifies
    it before returning. `AsiceContainer.SignAsync` does both in one call through an
    `IDigestSigner`.
  - Baseline B, T and LT: RFC 3161 timestamps (`Rfc3161TimestampClient`) and OCSP
    (`OcspClient`, responder found through the certificate's AIA extension).
  - RSA PKCS#1 v1.5 and ECDSA P-256/P-384 signing, algorithm picked from the signer's key.
  - `ContainerValidator`: offline validation of structure, reference digests, signature value,
    signing certificate, timestamp imprint, and whether the OCSP response is about the signer and
    produced after the timestamp. Reports in ETSI EN 319 102-1 vocabulary
    (`ValidationReport.ToSummaryString` for people).
  - Reads and validates BDOC time-mark (LT-TM) containers.
- **EstSign.SmartId**: Smart-ID RP API v3 client and `SmartIdSigner`.
- **EstSign.MobileId**: Mobile-ID REST client and `MobileIdSigner`, with the verification code
  computed locally.
- **EstSign.Siva**: SiVa REST client returning a typed report.
- `estsign` CLI sample (not packaged): `create`, `sign --smart-id`, `sign --mobile-id`, `validate`,
  `siva`. See [docs/cli.md](docs/cli.md).

### Known limitations

- Tested against SK's demo services only. Production needs a contract with SK ID Solutions.
- No EU trusted-list support, so `ContainerValidator` never reports `TOTAL-PASSED`; a good
  container is `INDETERMINATE`. Ask SiVa for a trust verdict.
- A bare Baseline B container is `INDETERMINATE` here and `TOTAL-FAILED` / `FORMAT_FAILURE` in
  SiVa, which applies Estonia's POLv4 policy.
- No archive timestamps (LTA), no BDOC-TM creation, no RSASSA-PSS signing, no Web eID.

[Unreleased]: https://github.com/su-senka/EstSign/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/su-senka/EstSign/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/su-senka/EstSign/releases/tag/v0.1.0
