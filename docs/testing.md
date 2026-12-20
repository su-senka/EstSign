# Testing

## Test tiers

| Tier | Projects | Command | Network |
|---|---|---|---|
| Offline | `EstSign.Core.Tests`, `EstSign.Siva.Tests`, `EstSign.SmartId.Tests`, `EstSign.MobileId.Tests`, `EstSign.Cli.Tests` | `dotnet test EstSign.CI.slnf` | None |
| Integration | `EstSign.IntegrationTests`, every test opt-in (see below) | `dotnet test tests/EstSign.IntegrationTests` | Local SiVa and/or SK's demo services |
| Nightly | Both | `.github/workflows/nightly.yml` | Also Maven Central and Docker Hub to build SiVa |

`EstSign.CI.slnf` covers the four packages and their offline tests, which is what the PR workflow
builds on Linux, Windows and macOS. `EstSign.Siva.Tests` references both Core and Siva so it can
check that the two report vocabularies spell every shared name the same.

```bash
dotnet build EstSign.CI.slnf
dotnet test EstSign.CI.slnf
```

### Opt-in gates

Integration tests skip (a real xUnit skip, not a failure) when their dependency isn't there, so the
same command works locally and in CI.

| Attribute | Needs | Covers |
|---|---|---|
| `[IntegrationFact]` / `[IntegrationTheory]` | `SIVA_OPT_IN=1` and `./scripts/siva-up.sh` | The fixture table against local SiVa, malformed requests |
| `[SkDemoFact]` / `[SkDemoTheory]` | `SK_DEMO_OPT_IN=1` | SK's demo TSA, AIA OCSP, Smart-ID and Mobile-ID |
| `[EndToEndFact]` / `[EndToEndTheory]` | both | Sign on SK's demo services, then validate in local SiVa (`BaselineBDemoTests`, `BaselineTDemoTests`, `SmartIdDemoTests`, `MobileIdDemoTests`, `InteropTests`) |

The SK demo calls use SK's published demo relying-party name/UUID and test identifiers, no
credentials. `SK_DEMO_OPT_IN` is only a switch.

```bash
./scripts/siva-up.sh
SIVA_OPT_IN=1 SK_DEMO_OPT_IN=1 dotnet test tests/EstSign.IntegrationTests
```

SK's Smart-ID demo account serves one session at a time and is shared with everyone using it, so
two runs signing at the same moment can make one of them time out after ~2 minutes. Mobile-ID's
demo number doesn't have this problem.

### Checking the offline tier really is offline

CI runners aren't network-isolated, so this is a manual check. Build on the host, then run the
tests in a container with no network:

```bash
dotnet build EstSign.CI.slnf -c Release
docker run --rm --network none \
  -v "$(pwd)":/repo -v "$HOME/.nuget/packages":/root/.nuget/packages:ro -w /repo \
  mcr.microsoft.com/dotnet/sdk:10.0 \
  dotnet test EstSign.CI.slnf -c Release --no-build --no-restore
```

A test that secretly reaches the network shows up as a timeout or DNS failure. Worth re-running
when adding anything network-shaped to the validator.

## Local SiVa

`https://siva-demo.eesti.ee` is behind a Cloudflare challenge and returns 403 to anything that
isn't a browser, so the tests run against a self-hosted `siva-webapp` built from
[open-eid/SiVa](https://github.com/open-eid/SiVa), pinned to `release-3.10.3`.

```bash
./scripts/siva-up.sh                                # needs Docker and JDK 17+
curl http://localhost:8080/monitoring/health
docker stop estsign-siva && docker rm estsign-siva  # when done
```

The first run builds the image (several minutes). The endpoint is `POST
http://localhost:8080/validate`; the context path is `/`, not `/v3`.

```json
{ "document": "<base64 container>", "filename": "ecdsa-lt.asice", "signaturePolicy": "POLv4" }
```

### TEST mode

Out of the box SiVa validates against the production EU trusted lists, which don't contain SK's
test CAs, so every fixture fails chain building. Setting `-Ddigidoc4j.mode=TEST` does nothing. The
switch is the Spring profile: `SPRING_PROFILES_ACTIVE=test` activates the `@Profile("test")` bean
in tsl-loader's `TSLLoaderConfiguration`, which points at the test LOTL
(`https://open-eid.github.io/test-TL/tl-mp-test-EE.xml`). `siva-up.sh` sets it and warns if the
startup log doesn't say `DigiDoc4J will be executed in <TEST> mode`.

### Expected results

| Fixture | Indication | Sub-indication |
|---|---|---|
| `ecdsa-lt.asice` | `TOTAL-PASSED` | |
| `rsa-lt.asice` | `TOTAL-PASSED` | |
| `bdoc-lt-tm.bdoc` | `TOTAL-PASSED` | |
| `tampered-ecdsa-lt.asice` | `TOTAL-FAILED` | `HASH_FAILURE` |
| `missing-file-ecdsa-lt.asice` | `INDETERMINATE` | `SIGNED_DATA_NOT_FOUND` |
| `extra-file-ecdsa-lt.asice` | `TOTAL-FAILED` | `FORMAT_FAILURE` |
| `mismatched-ocsp-ecdsa-lt.asice` | `INDETERMINATE` | `CERTIFICATE_CHAIN_GENERAL_FAILURE` |

`rsa-lt.asice`'s signer expired in 2021 and still passes: an LT signature is judged at signing
time from its own timestamp and OCSP response. `SivaFixtureValidationTests` asserts this table.
The fixtures and the scripts that generate the broken ones are described in
[`tests/fixtures/README.md`](../tests/fixtures/README.md).

## The library against SiVa

`InteropTests` runs every fixture through both `ContainerValidator` and SiVa, and every container
this library signs through SiVa.

| Fixture | SiVa | `ContainerValidator` |
|---|---|---|
| `ecdsa-lt.asice` | `TOTAL-PASSED` · LT | `INDETERMINATE` / `NO_CERTIFICATE_CHAIN_FOUND` · LT |
| `rsa-lt.asice` | `TOTAL-PASSED` · LT | `INDETERMINATE` / `NO_CERTIFICATE_CHAIN_FOUND` · LT |
| `bdoc-lt-tm.bdoc` | `TOTAL-PASSED` · LT_TM | `INDETERMINATE` / `NO_CERTIFICATE_CHAIN_FOUND` · LT_TM |
| `tampered-ecdsa-lt.asice` | `TOTAL-FAILED` / `HASH_FAILURE` | same |
| `missing-file-ecdsa-lt.asice` | `INDETERMINATE` / `SIGNED_DATA_NOT_FOUND` | same |
| `extra-file-ecdsa-lt.asice` | `TOTAL-FAILED` / `FORMAT_FAILURE` | same |
| `mismatched-ocsp-ecdsa-lt.asice` | `INDETERMINATE` / `CERTIFICATE_CHAIN_GENERAL_FAILURE` · T | `INDETERMINATE` / `TRY_LATER` · T |

The profile agrees on every row. `INDETERMINATE` where SiVa says `TOTAL-PASSED` is by design:
there's no trusted list here, so the library never makes a trust decision. Stricter than SiVa is
allowed, looser is a bug.

Containers signed on SK's demo services:

| Signed with | Profile | SiVa | `ContainerValidator` |
|---|---|---|---|
| Smart-ID (RSA) or Mobile-ID (ECDSA) | B | `TOTAL-FAILED` / `FORMAT_FAILURE` | `INDETERMINATE` / `TRY_LATER` |
| Smart-ID (RSA) or Mobile-ID (ECDSA) | T | `INDETERMINATE` / `CERTIFICATE_CHAIN_GENERAL_FAILURE` | `INDETERMINATE` / `TRY_LATER` |
| Smart-ID (RSA) or Mobile-ID (ECDSA) | LT | `TOTAL-PASSED` | `INDETERMINATE` / `NO_CERTIFICATE_CHAIN_FOUND` |

The B row is the one intended disagreement. SiVa applies POLv4, whose format allow-list rejects
Baseline B; this library has no policy engine. `InteropTests.BaselineBPolicyDivergence` allows
exactly that case and nothing else. The suite also signs one container with both services and gets
`XAdES_BASELINE_LT` / `TOTAL-PASSED` for both signatures.

All fixtures come from digidoc4j. A container made by the DigiDoc4 desktop client would need a
real ID card or a production Mobile-ID account, so the claim is "validates containers made by
digidoc4j". What the desktop client shows for containers this library makes is in
[`digidoc4-check.md`](digidoc4-check.md).

## Nightly

`nightly.yml` runs the offline suite, then:

- `siva` builds and starts local SiVa in TEST mode and runs the integration project with both
  opt-ins, so the end-to-end tests run here. The whole build-start-test cycle retries up to 3 times
  (10s/30s/60s backoff), because the test-LOTL fetch at startup sometimes fails.
- `sk-demo-services` runs the integration project without SiVa, after `siva` (`if: always()`), so
  there's a separate "are SK's services up" signal. It runs after rather than alongside because of
  the single-session Smart-ID demo account.

Without the `SK_DEMO_OPT_IN` secret, on a fork for example, the SK tests skip and the rest still
runs.

## Releasing

Pushing a `v*` tag runs `.github/workflows/release.yml`: it checks the tag matches `<Version>` in
`Directory.Build.props`, builds, tests, packs, pushes to nuget.org through Trusted Publishing (no
stored API key) and creates the GitHub release. Move `PublicAPI.Unshipped.txt` entries into
`PublicAPI.Shipped.txt` as part of each release, and bump `PackageValidationBaselineVersion`
afterwards.

### Packing locally

```bash
dotnet pack EstSign.CI.slnf -c Release -o out -p:ContinuousIntegrationBuild=true
```

Expect four `.nupkg` and four `.snupkg` with no warnings. Each package has `lib/net10.0/*.dll`, the
XML docs and `README.md`. Without `ContinuousIntegrationBuild` the PDBs carry local paths.

Two packs give `.nupkg` files with different hashes (zip metadata), but the DLLs inside are
byte-identical. Compare the assemblies, not the packages.

### Native AOT

Not run in CI. The CLI roots the `System.Security.Cryptography.Xml` canonicalization types, so it's the project
to AOT-publish:

```bash
dotnet publish src/EstSign.Cli/EstSign.Cli.csproj -c Release -r osx-arm64 -p:PublishAot=true -o out-aot
```

Last run on macOS arm64: no IL2xxx/IL3xxx warnings, an 8.5 MB executable that validated a
container and signed one end to end against SK's demo Mobile-ID (HTTPS, JSON, the signing session,
an RFC 3161 timestamp, OCSP and XML canonicalization) with no .NET runtime installed.
`IsAotCompatible` is set on all five projects, so trim/AOT warnings fail the build.
