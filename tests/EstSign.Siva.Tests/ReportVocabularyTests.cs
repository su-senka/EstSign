using System.Reflection;
using EstSign.Core.Validation;
using Xunit;

namespace EstSign.Siva.Tests;

/// <summary>
/// <see cref="ValidationIndications"/>/<see cref="ValidationSubIndications"/> in
/// <c>EstSign.Core</c> and
/// <see cref="SivaSignatureReport.Indications"/>/<see cref="SivaSignatureReport.SubIndications"/>
/// in <c>EstSign.Siva</c> must spell every shared name the same.
/// </summary>
/// <remarks>
/// InteropTests compares the two reports string by string. If `TOTAL-FAILED` became `TOTAL_FAILED`
/// on one side, every container would disagree and the cause would be a typo.
///
/// Reflection over the constants, not a hand-written list, so a constant added to both later is
/// covered right away.
///
/// This needs its own project: <c>EstSign.Core.Tests</c> only references Core, and Siva depends on
/// Core, not the other way.
/// </remarks>
public class ReportVocabularyTests
{
    [Fact]
    public void Indications_SpellTheSameStringsInBothAssemblies()
    {
        AssertSharedConstantsMatch(typeof(ValidationIndications), typeof(SivaSignatureReport.Indications));
    }

    [Fact]
    public void SubIndications_SpellTheSameStringsInBothAssemblies()
    {
        AssertSharedConstantsMatch(typeof(ValidationSubIndications), typeof(SivaSignatureReport.SubIndications));
    }

    [Fact]
    public void EachSideMayCarryNamesTheOtherDoesNot()
    {
        // Not meant to be symmetric. Core lists what we produce (SIGNED_DATA_NOT_FOUND, TRY_LATER,
        // REVOKED, CRYPTO_CONSTRAINTS_FAILURE_NO_POE), Siva lists what SiVa has been seen to return
        // (CERTIFICATE_CHAIN_GENERAL_FAILURE). Only the overlap has to agree.
        var core = ConstantsOf(typeof(ValidationSubIndications));
        var siva = ConstantsOf(typeof(SivaSignatureReport.SubIndications));

        Assert.Contains(nameof(ValidationSubIndications.SignedDataNotFound), core.Keys);
        Assert.Contains("CertificateChainGeneralFailure", siva.Keys);
        Assert.DoesNotContain("CertificateChainGeneralFailure", core.Keys);
    }

    private static void AssertSharedConstantsMatch(Type core, Type siva)
    {
        var coreConstants = ConstantsOf(core);
        var sivaConstants = ConstantsOf(siva);

        var shared = coreConstants.Keys.Intersect(sivaConstants.Keys, StringComparer.Ordinal).ToList();

        // If the reflection finds nothing, everything below passes for nothing.
        Assert.NotEmpty(shared);

        foreach (var name in shared)
        {
            Assert.Equal(coreConstants[name], sivaConstants[name]);
        }
    }

    private static Dictionary<string, string> ConstantsOf(Type type) =>
        type.GetFields(BindingFlags.Public | BindingFlags.Static | BindingFlags.FlattenHierarchy)
            .Where(f => f is { IsLiteral: true, IsInitOnly: false } && f.FieldType == typeof(string))
            .ToDictionary(f => f.Name, f => (string)f.GetRawConstantValue()!, StringComparer.Ordinal);
}
