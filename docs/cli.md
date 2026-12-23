# The `estsign` CLI walkthrough

`src/EstSign.Cli` is a **sample**, shipped as the `EstSign.Cli` .NET tool so it can be tried
without cloning. It exists so this walkthrough is executable, and so there is one place that shows
the whole flow end to end.

Everything below talks to **demo services**: SK's published demo Smart-ID, Mobile-ID, TSA and
AIA-OCSP endpoints, plus a locally-run SiVa. Production needs an SK ID Solutions contract.

Every command and every line of output on this page was produced by running it. When the tool
changes, re-run this page; it should run as written.

```bash
dotnet tool install --global EstSign.Cli
```

or, from a clone:

```bash
dotnet build src/EstSign.Cli/EstSign.Cli.csproj -c Release
estsign=src/EstSign.Cli/bin/Release/net10.0/estsign
```

## 1. Create a container

```console
$ estsign create leping.asice leping.txt
added  leping.txt  (text/plain)
wrote  leping.asice
  [exit 0]
```

`create` will not replace a file that is already there, signed or not:

```console
$ estsign create leping.asice leping.txt
estsign: leping.asice already exists. Pass --force to replace it, or use another name.
  [exit 1]
```

## 2. Sign it with Mobile-ID

```console
$ estsign sign leping.asice --mobile-id
DEMO ENVIRONMENT — SK's published test services. Not a real signature.
Mobile-ID +37269930366 / 51307149560
signer  MARY ÄNN,O'CONNEŽ-ŠUSLIK TESTNUMBER
issuer  TEST of SK ID Solutions EID-Q 2021E (via AIA)
verification code: 3346  <- check this matches what your phone shows
signed  leping.asice  (1 signature(s), profile LT)
  [exit 0]
```

The defaults are SK's published test number, so nothing here needs a phone in your hand. The
verification code is printed **before** the signing session opens, because that is when a real
user's phone lights up — for Mobile-ID this library computes it (SK's published algorithm), and
for Smart-ID the server supplies it. The CLI cannot tell the two apart, which is the point of the
`IDigestSigner` seam.

`--profile` picks how much evidence the signature carries: `lt` (default) adds an RFC 3161
timestamp **and** an OCSP response, `t` adds only the timestamp, `b` adds neither. The issuer
certificate needed for LT is discovered through the signer certificate's own AIA CA-Issuers URI —
never hardcoded.

## 3. Sign the same container with Smart-ID

One document, two signers, two different services — a realistic Estonian workflow, and the
signature files of the first signature are untouched byte for byte.

```console
$ estsign sign leping.asice --smart-id
DEMO ENVIRONMENT — SK's published test services. Not a real signature.
Smart-ID document number PNOEE-40404040009-MOCK-Q
signer  TEST,OK
issuer  TEST of SK ID Solutions EID-Q 2024E (via AIA)
verification code: 6084  <- check this matches what your phone shows
signed  leping.asice  (2 signature(s), profile LT)
  [exit 0]
```

## 4. Validate offline, with the library alone

```console
$ estsign validate leping.asice
2 signatures: 0 passed, 2 indeterminate, 0 failed.

[1] id-22d0706722a24b4ebbb0b32fea8e762e
    INDETERMINATE (NO_CERTIFICATE_CHAIN_FOUND)
    Signed by     MARY ÄNN,O'CONNEŽ-ŠUSLIK TESTNUMBER
    Signing time  2026-09-24T15:57:47Z
    Format        XAdES_BASELINE_LT
    Timestamp     2026-09-24T15:57:50Z
    OCSP          2026-09-24T15:57:51Z
    Warnings
      - Trust is not evaluated: this library has no EU trusted list (TSL/LOTL), so no signature can be reported TOTAL-PASSED. Delegate that judgement to SiVa.

[2] id-d720a01313a74d018ea212618aab3eb5
    INDETERMINATE (NO_CERTIFICATE_CHAIN_FOUND)
    Signed by     TEST,OK
    Signing time  2026-09-24T15:57:52Z
    Format        XAdES_BASELINE_LT
    Timestamp     2026-09-24T15:57:54Z
    OCSP          2026-09-24T15:57:54Z
    Warnings
      - Trust is not evaluated: this library has no EU trusted list (TSL/LOTL), so no signature can be reported TOTAL-PASSED. Delegate that judgement to SiVa.
  [exit 2]
```

**Exit 2 on a perfectly good container is the correct answer, not a bug.** This library has no EU
trusted list by design — trust is delegated to SiVa — so the most it can honestly say is
"everything I can check, checks out, and I cannot check trust". That is `INDETERMINATE` in ETSI
vocabulary, and collapsing it into exit 0 would let "I cannot tell" pass for "valid" in every
script that uses this tool.

Note what it *did* check: both reference digests, the canonicalized SignedProperties digest, the
signing-certificate digest and serial, both signature values, both timestamp imprints, and that
each OCSP response is about its own signer and was produced after that signature's timestamp.

## 5. Ask SiVa for the trust verdict

```console
$ estsign siva leping.asice
2 signature(s), 2 valid per SiVa
  TOTAL-PASSED
  format  XAdES_BASELINE_LT

  TOTAL-PASSED
  format  XAdES_BASELINE_LT
  [exit 0]
```

Run `./scripts/siva-up.sh` first; `--url` points at a different instance.

The two commands together are the whole design in one shell session: the library is conservative
about what it cannot prove, and the service that *does* hold a trusted list says `TOTAL-PASSED`.

## 6. What failure looks like

A container with one flipped byte in a signed file (`tests/fixtures/tampered-ecdsa-lt.asice`):

```console
$ estsign validate tampered-ecdsa-lt.asice
1 signature: 0 passed, 0 indeterminate, 1 failed.

[1] id-bac421862afdffc411c72aabf8ec3db2
    TOTAL-FAILED (HASH_FAILURE)
    Signed by     JÕEORG,JAAK-KRISTJAN,38001085718
    ...
  [exit 3]
```

```console
$ estsign sign leping.asice
estsign: choose exactly one of --smart-id or --mobile-id.
  [exit 1]
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Valid — every signature `TOTAL-PASSED`. From `validate`, only once trust support exists; from `siva`, today. |
| 1 | Wrong arguments. Nothing was attempted. |
| 2 | `INDETERMINATE` — **the usual result of `validate` in v0.1**, see above. |
| 3 | `TOTAL-FAILED` — a check this library owns failed. |
| 4 | The operation could not be carried out: a service said no, or a file was unreadable. |

When a network call fails, the cause is printed underneath the message, and `ESTSIGN_DEBUG=1`
prints the full exception. That exists because a transient TLS failure against SK's demo host
first surfaced as *"The SSL connection could not be established, see inner exception"* — advice
the reader could not act on, since nothing was printing the inner exception.
