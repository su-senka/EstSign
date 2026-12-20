using EstSign.Core.Validation;
using Xunit;

namespace EstSign.Core.Tests;

/// <summary>
/// <see cref="ValidationReport.ToSummaryString"/>, which is what <c>estsign validate</c> prints.
/// </summary>
/// <remarks>
/// Expected text is built with <c>string.Join("\n", ...)</c> instead of one literal, the suite runs
/// on Windows too and a literal would carry whatever line endings the checkout has.
/// </remarks>
public class ValidationReportSummaryTests
{
    [Fact]
    public void ToSummaryString_RealLtContainer_RendersEveryFactAHumanWants()
    {
        using var stream = File.OpenRead(RepoFixtures.Path("ecdsa-lt.asice"));

        var summary = ContainerValidator.Describe(AsiceContainer.Open(stream));

        Assert.Equal(
            string.Join("\n",
                "1 signature: 0 passed, 1 indeterminate, 0 failed.",
                "",
                "[1] id-bac421862afdffc411c72aabf8ec3db2",
                "    INDETERMINATE (NO_CERTIFICATE_CHAIN_FOUND)",
                "    Signed by     JÕEORG,JAAK-KRISTJAN,38001085718",
                // Claimed signing time, then the two that are evidence. The 3 s gap is the real
                // container's.
                "    Signing time  2024-09-02T12:36:44Z",
                "    Format        XAdES_BASELINE_LT",
                "    Timestamp     2024-09-02T12:36:45Z",
                "    OCSP          2024-09-02T12:36:48Z",
                "    Warnings",
                "      - " + ContainerValidator.TrustNotEvaluatedWarning),
            summary);
    }

    [Fact]
    public void ToSummaryString_FailedContainer_LeadsWithTheVerdictAndNamesTheError()
    {
        using var stream = File.OpenRead(RepoFixtures.Path("extra-file-ecdsa-lt.asice"));

        var summary = ContainerValidator.Describe(AsiceContainer.Open(stream));

        Assert.StartsWith("1 signature: 0 passed, 0 indeterminate, 1 failed.\n", summary, StringComparison.Ordinal);
        Assert.Contains("\n    TOTAL-FAILED (FORMAT_FAILURE)\n", summary, StringComparison.Ordinal);
        Assert.Contains("\n    Errors\n      - Data file 'unsigned.txt' is not signed", summary, StringComparison.Ordinal);
    }

    [Fact]
    public void ToSummaryString_BaselineB_OmitsTheTimestampAndOcspLines()
    {
        // No timestamp means no time evidence to print, the Format line already covers it.
        var report = new ValidationReport(
            [
                new SignatureValidationResult(
                    "id-1", ValidationIndications.Indeterminate, ValidationSubIndications.TryLater,
                    SignatureFormats.BaselineB, "SIGNER,TEST,1234", DateTimeOffset.Parse("2026-09-24T08:00:00Z"),
                    TimestampTime: null, OcspTime: null, ["Baseline B: no SignatureTimeStamp and no revocation data."], []),
            ],
            [], []);

        var summary = report.ToSummaryString();

        Assert.Contains("    Format        XAdES_BASELINE_B", summary, StringComparison.Ordinal);
        Assert.DoesNotContain("Timestamp", summary, StringComparison.Ordinal);
        Assert.DoesNotContain("OCSP", summary, StringComparison.Ordinal);
    }

    [Fact]
    public void ToSummaryString_UnsignedContainer_SaysSoInsteadOfRenderingNothing()
    {
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("sisu"u8.ToArray());
        container.AddDataFile("test.txt", data, "text/plain");

        Assert.Equal("No signatures — this container is not signed.", ContainerValidator.Describe(container));
    }

    [Fact]
    public void ToSummaryString_ContainerThatWouldNotOpen_RendersTheContainerErrorAlone()
    {
        using var stream = new MemoryStream([1, 2, 3]);

        var summary = ContainerValidator.Validate(stream).ToSummaryString();

        Assert.StartsWith("No signatures — this container is not signed.\nContainer errors\n  - ", summary, StringComparison.Ordinal);
    }

    [Fact]
    public void ToSummaryString_ResultWithNothingKnownAboutIt_StillRenders()
    {
        // No cert, no times, no profile, no findings. Validate() can't produce this today (KeyInfo
        // is required to parse), which is why it's pinned with a hand-built report.
        var report = new ValidationReport(
            [
                new SignatureValidationResult(
                    "id-1", ValidationIndications.TotalFailed, SubIndication: null, SignatureFormat: null,
                    SignedBy: null, SigningTime: null, TimestampTime: null, OcspTime: null, [], []),
            ],
            [], []);

        Assert.Equal(
            string.Join("\n",
                "1 signature: 0 passed, 0 indeterminate, 1 failed.",
                "",
                "[1] id-1",
                // SiVa gives no sub-indication for a broken imprint, so no empty brackets.
                "    TOTAL-FAILED",
                "    Signed by     (unknown)",
                "    Signing time  (unknown)",
                "    Format        (undetermined)"),
            report.ToSummaryString());
    }

    [Fact]
    public void ToSummaryString_SecondSignature_IsNumberedAndSeparate()
    {
        var result = new SignatureValidationResult(
            "id-1", ValidationIndications.Indeterminate, ValidationSubIndications.NoCertificateChainFound,
            SignatureFormats.BaselineLt, "SIGNER,TEST,1234", DateTimeOffset.Parse("2026-09-24T08:00:00Z"),
            DateTimeOffset.Parse("2026-09-24T08:00:01Z"), DateTimeOffset.Parse("2026-09-24T08:00:02Z"), [], []);

        var summary = new ValidationReport([result, result with { SignatureId = "id-2" }], [], []).ToSummaryString();

        Assert.StartsWith("2 signatures: 0 passed, 2 indeterminate, 0 failed.", summary, StringComparison.Ordinal);
        Assert.Contains("\n[1] id-1\n", summary, StringComparison.Ordinal);
        Assert.Contains("\n[2] id-2\n", summary, StringComparison.Ordinal);
    }
}
