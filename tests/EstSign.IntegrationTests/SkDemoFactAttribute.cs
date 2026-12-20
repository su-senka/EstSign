using Xunit;

namespace EstSign.IntegrationTests;

/// <summary>
/// A <see cref="FactAttribute"/> that skips the test — with a proper xUnit "Skipped" result, not a
/// failure — unless <c>SK_DEMO_OPT_IN</c> is set. Gates tests that hit SK's own demo services
/// directly (TSA, AIA-OCSP, Smart-ID/Mobile-ID) rather than local SiVa — the same split
/// <c>nightly.yml</c> already draws between its <c>siva</c> job and its <c>sk-demo-services</c>
/// job, kept as its own variable (distinct from <see cref="IntegrationFactAttribute"/>'s
/// <c>SIVA_OPT_IN</c>) so the two kinds of live dependency can be opted into independently.
/// </summary>
public sealed class SkDemoFactAttribute : FactAttribute
{
    public SkDemoFactAttribute()
    {
        Skip = SkipReasonIfNotOptedIn();
    }

    internal static string? SkipReasonIfNotOptedIn() =>
        string.IsNullOrEmpty(Environment.GetEnvironmentVariable("SK_DEMO_OPT_IN"))
            ? "Set SK_DEMO_OPT_IN=1 to exercise this test against SK's demo services."
            : null;
}

/// <summary>The <see cref="TheoryAttribute"/> counterpart to <see cref="SkDemoFactAttribute"/>.</summary>
public sealed class SkDemoTheoryAttribute : TheoryAttribute
{
    public SkDemoTheoryAttribute()
    {
        Skip = SkDemoFactAttribute.SkipReasonIfNotOptedIn();
    }
}
