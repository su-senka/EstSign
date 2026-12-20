using EstSign.Core.Validation;
using Xunit;

namespace EstSign.Cli.Tests;

/// <summary>
/// The verdict-to-exit-code mapping — the part of the CLI a script actually depends on.
/// </summary>
/// <remarks>
/// The load-bearing case is <see cref="Indeterminate_DoesNotReportSuccess"/>. In v0.1 every good
/// container is INDETERMINATE, because trust is delegated to SiVa and `ContainerValidator` never
/// issues TOTAL-PASSED; collapsing that into 0 for convenience would let "I cannot tell" pass for
/// "valid" in every pipeline that uses this tool.
/// </remarks>
public class ExitCodeTests
{
    [Fact]
    public void AllPassed_IsSuccess()
    {
        var report = ReportWith(ValidationIndications.TotalPassed, ValidationIndications.TotalPassed);

        Assert.Equal(ExitCode.Ok, Commands.ExitCodeFor(report));
    }

    [Fact]
    public void Indeterminate_DoesNotReportSuccess()
    {
        var report = ReportWith(ValidationIndications.Indeterminate);

        Assert.Equal(ExitCode.Indeterminate, Commands.ExitCodeFor(report));
    }

    [Fact]
    public void OneFailedSignature_MakesTheWholeContainerFailed()
    {
        // Worst one wins, one good and one broken isn't "mostly fine".
        var report = ReportWith(ValidationIndications.TotalPassed, ValidationIndications.TotalFailed);

        Assert.Equal(ExitCode.Invalid, Commands.ExitCodeFor(report));
    }

    [Fact]
    public void ContainerLevelError_IsFailedEvenWithNoSignatures()
    {
        var report = new ValidationReport([], ["The container could not be opened."], []);

        Assert.Equal(ExitCode.Invalid, Commands.ExitCodeFor(report));
    }

    [Fact]
    public void UnsignedContainer_IsNeverSuccess()
    {
        // Same rule as ValidationReport.AllSignaturesValid: nothing to fail isn't the same as
        // nothing wrong.
        var report = new ValidationReport([], [], []);

        Assert.Equal(ExitCode.Indeterminate, Commands.ExitCodeFor(report));
    }

    [Theory]
    [InlineData("contract.pdf", "application/pdf")]
    [InlineData("notes.txt", "text/plain")]
    [InlineData("scan.JPG", "image/jpeg")]
    [InlineData("archive.bin", "application/octet-stream")]
    [InlineData("no-extension", "application/octet-stream")]
    public void MediaTypeFor_UsesTheExtensionAndFallsBackOtherwise(string fileName, string expected)
    {
        Assert.Equal(expected, Commands.MediaTypeFor(fileName));
    }

    private static ValidationReport ReportWith(params string[] indications) =>
        new(indications.Select((indication, i) => new SignatureValidationResult(
                $"id-{i}", indication, SubIndication: null, SignatureFormats.BaselineLt,
                "SIGNER,TEST", DateTimeOffset.UtcNow, null, null, [], []))
            .ToList(),
            [], []);
}
