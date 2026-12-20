using Xunit;

namespace EstSign.MobileId.Tests;

/// <summary>
/// <see cref="MobileIdClient.CalculateVerificationCode"/> against SK's published algorithm and test
/// vector.
/// </summary>
/// <remarks>
/// Unlike Smart-ID signing, where the code comes from the server (<c>vc.value</c>), Mobile-ID has
/// no such field and the RP computes it. SK describes it as "6 bits from the beginning of hash and
/// 7 bits from the end of hash are taken. The resulting 13 bits are transformed into decimal
/// number", which doesn't say which 6 bits of the first byte. Their test vector does, so it's
/// pinned here.
/// </remarks>
public class MobileIdVerificationCodeTests
{
    [Fact]
    public void CalculateVerificationCode_SkPublishedVector_Matches()
    {
        // SK's example: 2f665f6a6999e0ef0752e00ec9f453adf59d8cb6 -> 1462.
        //   0x2f = 0b00101111, high 6 bits = 0b001011 = 11, 11 << 7 = 1408.
        //   0xb6 = 0b10110110, low 7 bits = 0b0110110 = 54. 1408 + 54 = 1462.
        var digest = Convert.FromHexString("2f665f6a6999e0ef0752e00ec9f453adf59d8cb6");

        Assert.Equal("1462", MobileIdClient.CalculateVerificationCode(digest));
    }

    [Theory]
    // Only the first and last bytes matter, so these pin both ends. SK says "0000 to 8192" but 13
    // bits top out at 8191.
    [InlineData("00000000", "0000")]
    [InlineData("ffffffff", "8191")]
    [InlineData("fc00007f", "8191")]
    [InlineData("03ffff80", "0000")]
    public void CalculateVerificationCode_UsesOnlyTheTopSixAndBottomSevenBits(string hex, string expected)
    {
        Assert.Equal(expected, MobileIdClient.CalculateVerificationCode(Convert.FromHexString(hex)));
    }

    [Fact]
    public void CalculateVerificationCode_IsAlwaysFourDigits()
    {
        // "42" wouldn't match the phone's "0042", and comparing those is all the user does.
        var code = MobileIdClient.CalculateVerificationCode([0x00, 0x2a]);

        Assert.Equal("0042", code);
        Assert.Equal(4, code.Length);
    }

    [Fact]
    public void CalculateVerificationCode_EmptyDigest_Throws()
    {
        Assert.Throws<ArgumentException>(() => MobileIdClient.CalculateVerificationCode([]));
        Assert.Throws<ArgumentNullException>(() => MobileIdClient.CalculateVerificationCode(null!));
    }
}
