using Xunit;

namespace EstSign.MobileId.Tests;

/// <summary>
/// Pins the demo-environment parameters to the values that worked against SK's demo service.
/// </summary>
// These strings are easy to mistype, and a wrong digit in a phone number comes back as an opaque
// NOT_FOUND from SK, not a compile error.
public class MobileIdDemoParametersTests
{
    [Fact]
    public void DemoConstants_MatchTheValuesThatWorkLive()
    {
        Assert.Equal("https://tsp.demo.sk.ee/mid-api", MobileIdClient.DemoBaseUrl);
        Assert.Equal("00000000-0000-0000-0000-000000000000", MobileIdClient.DemoRelyingPartyUuid);
        Assert.Equal("DEMO", MobileIdClient.DemoRelyingPartyName);
        Assert.Equal("+37269930366", MobileIdClient.DemoTestPhoneNumber);
        Assert.Equal("51307149560", MobileIdClient.DemoTestNationalIdentityNumber);
    }

    [Fact]
    public void DemoOptions_UseTheDemoConstants()
    {
        var options = MobileIdOptions.Demo;

        Assert.Equal(MobileIdClient.DemoBaseUrl, options.BaseUrl);
        Assert.Equal(MobileIdClient.DemoRelyingPartyUuid, options.RelyingPartyUuid);
        Assert.Equal(MobileIdClient.DemoRelyingPartyName, options.RelyingPartyName);
    }
}
