using EstSign.Siva;
using Xunit;

namespace EstSign.IntegrationTests;

/// <summary>
/// Local SiVa, the test oracle, against the four fixtures whose expected
/// indication is already pinned by <c>.github/workflows/nightly.yml</c>'s shell+jq check. This is
/// the C# version the build-plan step notes call for: "that assertion belongs in C# where it can
/// be read and maintained." The shell version stays in nightly.yml until this one is green in CI
/// and someone deliberately retires it — that swap is not part of this change.
///
/// Requires <c>SIVA_OPT_IN=1</c> and a running local SiVa (<c>scripts/siva-up.sh</c>); otherwise
/// every test here reports as Skipped, not Failed — see <see cref="IntegrationFactAttribute"/>.
/// </summary>
public class SivaFixtureValidationTests
{
    // tampered-ecdsa-lt.asice is the negative control. Without a fixture that has to fail, this
    // could stay green while TEST mode trust silently stopped working.
    public static TheoryData<string, string, string?> ExpectedIndications => new()
    {
        { "ecdsa-lt.asice", SivaSignatureReport.Indications.TotalPassed, null },
        { "rsa-lt.asice", SivaSignatureReport.Indications.TotalPassed, null },
        { "bdoc-lt-tm.bdoc", SivaSignatureReport.Indications.TotalPassed, null },
        { "tampered-ecdsa-lt.asice", SivaSignatureReport.Indications.TotalFailed, SivaSignatureReport.SubIndications.HashFailure },
        // Structural negative controls (scripts/make-structural-fixtures.sh). These are what SiVa
        // answered, ContainerValidationTests was written from them. A missing file is
        // INDETERMINATE, not TOTAL-FAILED.
        { "missing-file-ecdsa-lt.asice", SivaSignatureReport.Indications.Indeterminate, SivaSignatureReport.SubIndications.SignedDataNotFound },
        { "extra-file-ecdsa-lt.asice", SivaSignatureReport.Indications.TotalFailed, SivaSignatureReport.SubIndications.FormatFailure },
        // CertID negative control (scripts/make-mismatched-ocsp-fixture.sh): valid, good OCSP
        // response about a different cert. SiVa also drops the format from LT to T.
        { "mismatched-ocsp-ecdsa-lt.asice", SivaSignatureReport.Indications.Indeterminate, SivaSignatureReport.SubIndications.CertificateChainGeneralFailure },
    };

    [IntegrationTheory]
    [MemberData(nameof(ExpectedIndications))]
    public async Task LocalSiva_ReturnsExpectedIndicationForFixture(
        string fixtureFileName, string expectedIndication, string? expectedSubIndication)
    {
        using var httpClient = new HttpClient();
        var client = new SivaClient(httpClient);

        var containerBytes = await File.ReadAllBytesAsync(RepoFixtures.Path(fixtureFileName));
        var report = await client.ValidateAsync(containerBytes, fixtureFileName);

        var signature = Assert.Single(report.Signatures);
        Assert.Equal(expectedIndication, signature.Indication);
        if (expectedSubIndication is not null)
        {
            Assert.Equal(expectedSubIndication, signature.SubIndication);
        }
    }

    [IntegrationFact]
    public async Task LocalSiva_IsReachable()
    {
        using var httpClient = new HttpClient();
        var client = new SivaClient(httpClient);

        Assert.True(await client.IsAvailableAsync(), "scripts/siva-up.sh should have been run before this test.");
    }

    [IntegrationFact]
    public async Task ValidateAsync_MalformedDocument_ThrowsSivaRequestException()
    {
        // A document that isn't a zip gets a 400 with a top-level "requestErrors" array, a
        // different shape from validationReport and not in SiVa's docs. See SivaWireModels.
        using var httpClient = new HttpClient();
        var client = new SivaClient(httpClient);

        await Assert.ThrowsAsync<SivaRequestException>(
            () => client.ValidateAsync([1, 2, 3], "not-a-real-container.asice"));
    }
}
