# EstSign.NET

[![PR](https://github.com/su-senka/EstSign/actions/workflows/pr.yml/badge.svg)](https://github.com/su-senka/EstSign/actions/workflows/pr.yml)
[![Nightly](https://github.com/su-senka/EstSign/actions/workflows/nightly.yml/badge.svg)](https://github.com/su-senka/EstSign/actions/workflows/nightly.yml)
[![NuGet](https://img.shields.io/nuget/v/EstSign.Core.svg)](https://www.nuget.org/packages/EstSign.Core)

Create, sign and validate Estonian **ASiC-E containers with XAdES Baseline LT signatures** — in
pure managed .NET, with no native libraries and no third-party dependencies.

For .NET teams that sign documents with Estonian eID (Smart-ID, Mobile-ID) and would rather not
ship a native binding.

> **Status: 0.1.0, tested against SK's demo services only.** The API may change before 1.0.
> Everything below is implemented and tested; see [Evidence](#evidence).

```bash
dotnet add package EstSign.Core
dotnet add package EstSign.SmartId    # and/or EstSign.MobileId, EstSign.Siva
```

## Try it in a minute

The `estsign` tool signs with SK's public demo accounts, so there is nothing to sign up for and no
phone needed:

```console
$ dotnet tool install --global EstSign.Cli
$ estsign create leping.asice leping.txt
added  leping.txt  (text/plain)
wrote  leping.asice
$ estsign sign leping.asice --mobile-id
DEMO ENVIRONMENT — SK's published test services. Not a real signature.
Mobile-ID +37269930366 / 51307149560
signer  MARY ÄNN,O'CONNEŽ-ŠUSLIK TESTNUMBER
issuer  TEST of SK ID Solutions EID-Q 2021E (via AIA)
verification code: 7344  <- check this matches what your phone shows
signed  leping.asice  (1 signature(s), profile LT)
$ estsign validate leping.asice
1 signature: 0 passed, 1 indeterminate, 0 failed.
...
```

`INDETERMINATE` is the right answer for a good container here; the
[walkthrough](https://github.com/su-senka/EstSign/blob/master/docs/cli.md) explains why and shows
SiVa's `TOTAL-PASSED` for the same file.

## Why this exists

Estonia's official signing libraries are `libdigidocpp` (C++) and `digidoc4j` (Java); the official
.NET route is SWIG bindings over the native `libdigidocpp`. General-purpose managed .NET libraries
that write XAdES and ASiC-E do exist, commercial and open source. If you need PAdES, CAdES, B-LTA
or EU trusted lists, look at those.

This library is narrower. It writes the containers Estonia's own tools write, signs them through
Smart-ID and Mobile-ID with a two-phase API built for stateless servers, and holds its output to
SiVa's verdict, all on .NET's own cryptography with no native code. A .NET deployment stays a .NET
deployment.

## What it does

```csharp
// 1. Build a container.
var container = AsiceContainer.Create();
using var file = File.OpenRead("leping.txt");
container.AddDataFile("leping.txt", file, "text/plain");

// 2. Fetch the signer's certificate — the signature covers it, so this comes first.
using var http = new HttpClient();
var smartId = new SmartIdClient(http);
using var certificate = await smartId.GetSignerCertificateAsync(documentNumber);

// 3. Sign, timestamp and OCSP-validate in one call.
await container.SignAsync(
    new SmartIdSigner(smartId, documentNumber, certificate),
    timestampClient: new Rfc3161TimestampClient(http),
    ocspClient: new OcspClient(http),
    issuerCertificate: issuer);

using var output = File.Create("leping.asice");
container.Save(output);
```

**Two-phase signing, for stateless servers.** `SignatureBuilder.Prepare` returns a
`PendingSignature` — the digest to sign plus the unsigned XAdES — that serializes to JSON, so a web
server can hand the digest to a browser or a signing service and finish the signature in a
different request, on a different machine.

```csharp
var pending = SignatureBuilder.Prepare(container, certificate);
var json = pending.ToJson();                       // ... survive a round trip ...
var resumed = PendingSignature.FromJson(json);
var xml = await SignatureBuilder.FinalizeAsync(resumed, signatureValue);
```

**Validation that says what it knows.** `ContainerValidator` checks container structure, every
reference digest, the signature value, the signing-certificate digest, the timestamp imprint, and
whether the OCSP response is actually about the signer and was produced after the timestamp.

```csharp
var report = ContainerValidator.Validate(File.OpenRead("leping.asice"));
Console.WriteLine(report.ToSummaryString());
```

The `estsign` command-line sample (the `EstSign.Cli` .NET tool) shows the whole flow — see the
[walkthrough](https://github.com/su-senka/EstSign/blob/master/docs/cli.md), which is executable and
is how the CLI is tested.

## Packages

| Package | What it is |
|---|---|
| `EstSign.Core` | ASiC-E read/write, XAdES build and parse, canonicalization, two-phase signing, RFC 3161 timestamping, OCSP, offline validation |
| `EstSign.SmartId` | Smart-ID RP API v3: certificate choice, signature session, polling, verification code |
| `EstSign.MobileId` | Mobile-ID REST: certificate query, signature session, polling, verification code |
| `EstSign.Siva` | A thin SiVa REST client returning a typed report |
| `EstSign.Cli` | The `estsign` .NET tool: a sample of the whole flow against demo services |

Dependencies are two Microsoft packages and nothing else: `System.Security.Cryptography.Xml` and
`System.Security.Cryptography.Pkcs` (ASN.1 comes from the in-box `System.Formats.Asn1`). No
BouncyCastle, no native binaries. Targets `net10.0`, the current LTS.

## What this project claims, and what proves it

Every row here is backed by a test you can run.

| Claim | Proof |
|---|---|
| Creates ASiC-E containers with XAdES Baseline LT signatures that SiVa reports as valid | `SmartIdDemoTests`, `MobileIdDemoTests` — sign on SK's demo services, then assert `XAdES_BASELINE_LT` / `TOTAL-PASSED` from SiVa |
| Reads and validates containers made by digidoc4j, offline | `ContainerValidationTests` against digidoc4j's own fixtures, and `InteropTests` direction B |
| Its verdict agrees with SiVa's on every fixture, including the ones that must fail | `InteropTests` runs both validators over each fixture and holds them to a written contract |
| A tampered byte is caught, and caught by the right check | `tampered-ecdsa-lt.asice` → `TOTAL-FAILED` / `HASH_FAILURE`, naming the data file |
| An OCSP response for the *wrong* certificate is rejected | `mismatched-ocsp-ecdsa-lt.asice` → `INDETERMINATE`, profile degraded to `XAdES_BASELINE_T` |
| Pure managed, no native or third-party dependencies | The dependency list above is the whole of it; `dotnet list package` agrees |
| Tested against SK's demo Smart-ID, Mobile-ID, TSA and AIA-OCSP | `SmartIdClientLiveTests`, `MobileIdClientLiveTests`, `TimestampClientTests`, `OcspClientLiveTests`, nightly in CI |
| Two-phase signing survives a JSON round trip | `PendingSignatureTests` |
| Publishes as a native AOT binary, with no trim or AOT warnings | Verified by hand on macOS arm64 — an 8.5 MB executable that signs and validates for real; procedure and result in [`docs/testing.md`](https://github.com/su-senka/EstSign/blob/master/docs/testing.md#native-aot) |
| One document, two signers, two different services | `InteropTests.ContainerSignedByTwoDifferentServices_IsFullyValidForBoth` |

## Evidence

- [`docs/testing.md`](https://github.com/su-senka/EstSign/blob/master/docs/testing.md) — the test tiers, and the table comparing this library's
  verdict with SiVa's on every fixture.
- [`docs/cli.md`](https://github.com/su-senka/EstSign/blob/master/docs/cli.md) — the walkthrough, with output captured from real runs.
- [`docs/digidoc4-check.md`](https://github.com/su-senka/EstSign/blob/master/docs/digidoc4-check.md) — what the DigiDoc4 desktop client shows for
  containers this library makes, with screenshots and a control experiment.

## Limits — read this before trusting it

- **Demo environments only.** Production Smart-ID, Mobile-ID and TSA endpoints need a contract with
  SK ID Solutions. Everything here is tested against SK's published demo services.
- **Trust is delegated.** There is no EU trusted-list (TSL/LOTL) support, by design for v0.1. So
  `ContainerValidator` never reports `TOTAL-PASSED`: the best it says about a good container is
  `INDETERMINATE`, meaning "everything I can check, checks out, and I cannot check trust". For a
  trust verdict, ask SiVa. The CLI makes this visible — `estsign validate` exits 2 where
  `estsign siva` exits 0.
- **Baseline B containers** are reported `INDETERMINATE` where SiVa reports `TOTAL-FAILED`, because
  SiVa applies Estonia's POLv4 policy and this library has no policy engine. It is the one place
  the two deliberately disagree.
- **Not checked by any fixture**: an OCSP response produced *before* its timestamp, or more than 15
  minutes after it. Both rules are implemented from digidoc4j's published behaviour, but no
  container that isolates them can be built offline.
- **OCSP responder chains** are verified one link deep, and only when the container carries the
  responder's issuer.
- **No LTA/archive timestamps, no BDOC-TM creation, no RSASSA-PSS signing, no Web eID.** Reading
  and validating BDOC time-mark containers does work.
- **Interop evidence is digidoc4j-made containers.** A container from the DigiDoc4 *desktop* client
  would need a real Estonian ID card; see `docs/digidoc4-check.md` for what is demonstrated instead.

This is 0.1.0, tested on demo services. It is not a drop-in replacement for libdigidocpp or
digidoc4j, and nothing here is legal advice about signature validity.

## Building and testing

```bash
dotnet build EstSign.CI.slnf -c Release
dotnet test  EstSign.CI.slnf            # offline, no network
```

The live tests are opt-in and need SK's demo services and a local SiVa; see
[`docs/testing.md`](https://github.com/su-senka/EstSign/blob/master/docs/testing.md).

## Security

Report vulnerabilities as described in [SECURITY.md](https://github.com/su-senka/EstSign/blob/master/SECURITY.md).

## Licence

MIT — see [LICENSE](https://github.com/su-senka/EstSign/blob/master/LICENSE). Test fixtures under `tests/fixtures/` come from the digidoc4j project
and are redistributed under LGPL-2.1; see `tests/fixtures/README.md`.
