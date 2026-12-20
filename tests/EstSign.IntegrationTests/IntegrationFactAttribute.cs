using Xunit;

namespace EstSign.IntegrationTests;

/// <summary>
/// A <see cref="FactAttribute"/> that skips the test — with a proper xUnit "Skipped" result, not
/// a failure — unless <c>SIVA_OPT_IN</c> is set. Same opt-in shape as the SK-demo job's
/// <c>SK_DEMO_OPT_IN</c> in <c>.github/workflows/nightly.yml</c>, kept as a separate variable so
/// SiVa-only and SK-demo-only runs can be gated independently.
/// </summary>
// xUnit v2 has no runtime skip. Skip is read when the attribute is constructed at discovery, which
// is early enough for an env var check to be a real skip.
public sealed class IntegrationFactAttribute : FactAttribute
{
    public IntegrationFactAttribute()
    {
        Skip = SkipReasonIfNotOptedIn();
    }

    internal static string? SkipReasonIfNotOptedIn() =>
        string.IsNullOrEmpty(Environment.GetEnvironmentVariable("SIVA_OPT_IN"))
            ? "Set SIVA_OPT_IN=1 and run scripts/siva-up.sh first to exercise this test."
            : null;
}

/// <summary>
/// The <see cref="TheoryAttribute"/> counterpart to <see cref="IntegrationFactAttribute"/>.
/// xUnit v2's <see cref="TheoryAttribute"/> derives from <see cref="FactAttribute"/>, so the same
/// compile-time-resolved <c>Skip</c> property works here too — confirmed empirically: an earlier
/// version of this file tried to skip theory cases with a runtime-thrown exception instead, and
/// xunit.runner.visualstudio 4.0.0 (the version pinned in Directory.Packages.props) reported that
/// as Failed, not Skipped. This is the mechanism that actually produces a Skipped result.
/// </summary>
public sealed class IntegrationTheoryAttribute : TheoryAttribute
{
    public IntegrationTheoryAttribute()
    {
        Skip = IntegrationFactAttribute.SkipReasonIfNotOptedIn();
    }
}
