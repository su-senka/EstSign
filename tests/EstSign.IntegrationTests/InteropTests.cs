using System.Security.Cryptography.X509Certificates;
using EstSign.Core;
using EstSign.Core.Ocsp;
using EstSign.Core.Signing;
using EstSign.Core.Timestamping;
using EstSign.Core.Validation;
using EstSign.MobileId;
using EstSign.Siva;
using EstSign.SmartId;
using Xunit;

namespace EstSign.IntegrationTests;

/// <summary>
/// The interop suite, both directions: the library and SiVa agree on every fixture and on
/// everything we sign.
/// </summary>
// Direction A: containers we create, through SiVa, as {Smart-ID (RSA), Mobile-ID (ECDSA)} x {B, T,
// LT}, plus one container signed by both.
//
// Direction B: every fixture through ContainerValidator and SiVa in the same test.
//
// Both go through AssertAgreement, not Assert.Equal. We have no trusted list, so where SiVa says
// TOTAL-PASSED we may say INDETERMINATE. Stricter is fine, looser is the bug. The one allowed
// divergence is BaselineBPolicyDivergence.
//
// Every branch is hit by real data, so the assertion can actually fail:
//   TOTAL-FAILED, must match       tampered-ecdsa-lt (HASH_FAILURE), extra-file-ecdsa-lt (FORMAT_FAILURE)
//   TOTAL-PASSED, may be softer    ecdsa-lt, rsa-lt, bdoc-lt-tm, every LT row
//   INDETERMINATE, stays so        missing-file-ecdsa-lt, mismatched-ocsp-ecdsa-lt, every T row
//   B divergence                   both B rows
//
// All fixtures are digidoc4j-made. A DigiDoc4 desktop container needs a real ID card or a
// production Mobile-ID account, so we don't claim that. See docs/testing.md.
public class InteropTests
{
    /// <summary>
    /// The one pairing where the two verdicts are allowed to differ, and why.
    /// </summary>
    /// <remarks>
    /// A bare Baseline-B container comes back TOTAL-FAILED / FORMAT_FAILURE from SiVa — "The
    /// signature does not correspond to the expected format(s)!" — because POLv4's format
    /// allow-list rejects Baseline B outright. That is a POLICY decision, not a structural
    /// finding: B is a legitimate XAdES profile that simply carries no time or revocation
    /// evidence, and this library has no policy engine to apply Estonia's. It says INDETERMINATE,
    /// which is the true statement.
    ///
    /// Deliberately narrow: it applies only when SiVa's own signatureFormat is XAdES_BASELINE_B
    /// and its sub-indication is FORMAT_FAILURE. A B container failed for any other reason, or a
    /// non-B container failed at all, still has to be failed by this library too.
    /// </remarks>
    private static bool BaselineBPolicyDivergence(SivaSignatureReport siva) =>
        siva.SignatureFormat == SignatureFormats.BaselineB &&
        siva.SubIndication == SivaSignatureReport.SubIndications.FormatFailure;

    // Direction A.

    /// <summary>
    /// Every row is a real signing session against SK's demo services. The SiVa column is what
    /// local SiVa answered. Both providers get the same answer per profile, the profile decides the
    /// verdict, not the key type.
    /// </summary>
    public static TheoryData<string, string, string, string?> SigningMatrix => new()
    {
        // provider, profile, SiVa indication, SiVa sub-indication
        { "smart-id", "B", SivaSignatureReport.Indications.TotalFailed, SivaSignatureReport.SubIndications.FormatFailure },
        { "smart-id", "T", SivaSignatureReport.Indications.Indeterminate, SivaSignatureReport.SubIndications.CertificateChainGeneralFailure },
        { "smart-id", "LT", SivaSignatureReport.Indications.TotalPassed, null },
        { "mobile-id", "B", SivaSignatureReport.Indications.TotalFailed, SivaSignatureReport.SubIndications.FormatFailure },
        { "mobile-id", "T", SivaSignatureReport.Indications.Indeterminate, SivaSignatureReport.SubIndications.CertificateChainGeneralFailure },
        { "mobile-id", "LT", SivaSignatureReport.Indications.TotalPassed, null },
    };

    [EndToEndTheory]
    [MemberData(nameof(SigningMatrix))]
    public async Task OurContainers_AreJudgedBySivaAsExpectedAndAgreeWithOurOwnValidator(
        string provider, string profile, string expectedIndication, string? expectedSubIndication)
    {
        using var httpClient = new HttpClient();
        using var signerCertificate = await FetchCertificateAsync(provider, httpClient);
        var signer = CreateSigner(provider, signerCertificate, httpClient);
        using var issuerCertificate = await FetchIssuerAsync(signerCertificate, httpClient);

        var container = AsiceContainer.Create();
        using (var data = new MemoryStream("EstSign.NET interop suite - direction A."u8.ToArray()))
        {
            container.AddDataFile("hello.txt", data, "text/plain");
        }

        await container.SignAsync(
            signer,
            timestampClient: profile == "B" ? null : new Rfc3161TimestampClient(httpClient),
            ocspClient: profile == "LT" ? new OcspClient(httpClient) : null,
            issuerCertificate: profile == "LT" ? issuerCertificate : null);

        using var output = new MemoryStream();
        container.Save(output);
        var containerBytes = output.ToArray();

        var siva = Assert.Single((await new SivaClient(httpClient).ValidateAsync(containerBytes, "interop.asice")).Signatures);
        Assert.Equal(expectedIndication, siva.Indication);
        Assert.Equal(expectedSubIndication, siva.SubIndication);
        Assert.Equal($"XAdES_BASELINE_{profile}", siva.SignatureFormat);

        AssertAgreement(siva, ValidateLocally(containerBytes));
    }

    [EndToEndFact]
    public async Task ContainerSignedByTwoDifferentServices_IsFullyValidForBoth()
    {
        // Two real signatures from two providers on one container, RSA Smart-ID and ECDSA
        // Mobile-ID. Two people signing the same document with whatever each of them has.
        using var httpClient = new HttpClient();

        var container = AsiceContainer.Create();
        using (var data = new MemoryStream("EstSign.NET - signed by Smart-ID and Mobile-ID."u8.ToArray()))
        {
            container.AddDataFile("hello.txt", data, "text/plain");
        }

        foreach (var provider in new[] { "smart-id", "mobile-id" })
        {
            using var certificate = await FetchCertificateAsync(provider, httpClient);
            using var issuer = await FetchIssuerAsync(certificate, httpClient);

            await container.SignAsync(
                CreateSigner(provider, certificate, httpClient),
                timestampClient: new Rfc3161TimestampClient(httpClient),
                ocspClient: new OcspClient(httpClient),
                issuerCertificate: issuer);
        }

        Assert.Equal(2, container.Signatures.Count);

        // Signature method is picked per signature from its own cert.
        Assert.Contains(container.Signatures, s => s.SignatureMethod.EndsWith("rsa-sha256", StringComparison.Ordinal));
        Assert.Contains(container.Signatures, s => s.SignatureMethod.EndsWith("ecdsa-sha256", StringComparison.Ordinal));

        using var output = new MemoryStream();
        container.Save(output);
        var containerBytes = output.ToArray();

        var report = await new SivaClient(httpClient).ValidateAsync(containerBytes, "interop-two-signers.asice");

        Assert.Equal(2, report.SignaturesCount);
        Assert.True(report.AllSignaturesValid);
        Assert.All(report.Signatures, s => Assert.Equal("XAdES_BASELINE_LT", s.SignatureFormat));

        // And we see the same two signatures and agree on each.
        var ours = ContainerValidator.Validate(new MemoryStream(containerBytes));
        Assert.Equal(2, ours.Signatures.Count);
        for (var i = 0; i < report.Signatures.Count; i++)
        {
            AssertAgreement(report.Signatures[i], ours.Signatures[i]);
        }
    }

    // Direction B.

    /// <summary>
    /// Derived from <see cref="SivaFixtureValidationTests.ExpectedIndications"/> rather than
    /// listed again, so a fixture cannot be added to one suite and forgotten in the other.
    /// </summary>
    public static TheoryData<string> AllFixtures
    {
        get
        {
            var fixtures = new TheoryData<string>();
            foreach (var row in SivaFixtureValidationTests.ExpectedIndications)
            {
                fixtures.Add((string)row[0]);
            }

            return fixtures;
        }
    }

    [IntegrationTheory]
    [MemberData(nameof(AllFixtures))]
    public async Task EveryFixture_IsJudgedTheSameWayByTheLibraryAndBySiva(string fixtureFileName)
    {
        // No expected values here, SivaFixtureValidationTests pins those. This only checks we never
        // disagree the wrong way.
        var containerBytes = await File.ReadAllBytesAsync(RepoFixtures.Path(fixtureFileName));

        using var httpClient = new HttpClient();
        var siva = Assert.Single((await new SivaClient(httpClient).ValidateAsync(containerBytes, fixtureFileName)).Signatures);

        AssertAgreement(siva, ValidateLocally(containerBytes));
    }

    // The agreement contract.
    private static void AssertAgreement(SivaSignatureReport siva, SignatureValidationResult ours)
    {
        // Profile must always match exactly, it's the same claim from the same evidence on both
        // sides. Holds on all seven fixtures and all six signing combos.
        Assert.Equal(siva.SignatureFormat, ours.SignatureFormat);

        switch (siva.Indication)
        {
            case SivaSignatureReport.Indications.TotalFailed when BaselineBPolicyDivergence(siva):
                // The B exception. Still not allowed to pass it.
                Assert.Equal(ValidationIndications.Indeterminate, ours.Indication);
                break;

            case SivaSignatureReport.Indications.TotalFailed:
                // SiVa fails it, we fail it, same reason.
                Assert.Equal(ValidationIndications.TotalFailed, ours.Indication);
                Assert.Equal(siva.SubIndication, ours.SubIndication);
                break;

            case SivaSignatureReport.Indications.TotalPassed:
                // TOTAL-PASSED or INDETERMINATE, never failed.
                Assert.NotEqual(ValidationIndications.TotalFailed, ours.Indication);
                break;

            case SivaSignatureReport.Indications.Indeterminate:
                // Never upgraded to a pass. Sub-indication doesn't have to match, SiVa's are about
                // chain building which we don't do.
                Assert.Equal(ValidationIndications.Indeterminate, ours.Indication);
                break;

            default:
                Assert.Fail($"SiVa returned an indication this contract does not cover: '{siva.Indication}'.");
                break;
        }
    }

    private static SignatureValidationResult ValidateLocally(byte[] containerBytes)
    {
        using var stream = new MemoryStream(containerBytes);
        return Assert.Single(ContainerValidator.Validate(stream).Signatures);
    }

    private static async Task<X509Certificate2> FetchCertificateAsync(string provider, HttpClient httpClient) =>
        provider switch
        {
            "smart-id" => await new SmartIdClient(httpClient).GetSignerCertificateAsync(SmartIdClient.DemoTestDocumentNumber),
            "mobile-id" => await new MobileIdClient(httpClient).GetSignerCertificateAsync(
                MobileIdClient.DemoTestPhoneNumber, MobileIdClient.DemoTestNationalIdentityNumber),
            _ => throw new ArgumentOutOfRangeException(nameof(provider), provider, "Unknown provider."),
        };

    private static IDigestSigner CreateSigner(string provider, X509Certificate2 certificate, HttpClient httpClient) =>
        provider switch
        {
            "smart-id" => new SmartIdSigner(
                new SmartIdClient(httpClient), SmartIdClient.DemoTestDocumentNumber, certificate),
            "mobile-id" => new MobileIdSigner(
                new MobileIdClient(httpClient), MobileIdClient.DemoTestPhoneNumber,
                MobileIdClient.DemoTestNationalIdentityNumber, certificate),
            _ => throw new ArgumentOutOfRangeException(nameof(provider), provider, "Unknown provider."),
        };

    // Via the cert's own AIA CA Issuers URI, never hardcoded. Both demo providers have one.
    private static async Task<X509Certificate2> FetchIssuerAsync(X509Certificate2 certificate, HttpClient httpClient)
    {
        var aia = Assert.Single(certificate.Extensions.OfType<X509AuthorityInformationAccessExtension>());
        var caIssuerUri = Assert.Single(aia.EnumerateCAIssuersUris());
        return X509CertificateLoader.LoadCertificate(await httpClient.GetByteArrayAsync(caIssuerUri));
    }
}
