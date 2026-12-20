using Xunit;

namespace EstSign.IntegrationTests;

/// <summary>
/// A <see cref="FactAttribute"/> that skips (a real xUnit skip, not a failure) unless both
/// <c>SIVA_OPT_IN</c> and <c>SK_DEMO_OPT_IN</c> are set. For tests that sign against SK's demo
/// services and then send the result to local SiVa in the same run. Only the nightly's <c>siva</c>
/// job has both up, so it gets both variables.
/// </summary>
public sealed class EndToEndFactAttribute : FactAttribute
{
    public EndToEndFactAttribute()
    {
        Skip = SkipReasonIfNotOptedIn();
    }

    internal static string? SkipReasonIfNotOptedIn()
    {
        var missing = new List<string>();
        if (IntegrationFactAttribute.SkipReasonIfNotOptedIn() is not null)
        {
            missing.Add("SIVA_OPT_IN=1 (and run scripts/siva-up.sh)");
        }

        if (SkDemoFactAttribute.SkipReasonIfNotOptedIn() is not null)
        {
            missing.Add("SK_DEMO_OPT_IN=1");
        }

        return missing.Count == 0 ? null : $"Requires {string.Join(" and ", missing)} to exercise this end-to-end test.";
    }
}

/// <summary>
/// The <see cref="TheoryAttribute"/> version of <see cref="EndToEndFactAttribute"/>, for the
/// InteropTests signing matrix. Same compile-time <c>Skip</c> as
/// <see cref="IntegrationTheoryAttribute"/>, see that type for why a runtime skip doesn't work on
/// our xUnit version.
/// </summary>
public sealed class EndToEndTheoryAttribute : TheoryAttribute
{
    public EndToEndTheoryAttribute()
    {
        Skip = EndToEndFactAttribute.SkipReasonIfNotOptedIn();
    }
}
