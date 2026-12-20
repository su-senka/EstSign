using Xunit;

namespace EstSign.Core.Tests;

public class NonceComparerTests
{
    [Fact]
    public void NoncesEqual_IdenticalBytes_ReturnsTrue()
    {
        byte[] nonce = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];

        Assert.True(NonceComparer.NoncesEqual(nonce, nonce));
    }

    [Fact]
    public void NoncesEqual_DifferentValues_ReturnsFalse()
    {
        byte[] requested = [0x01, 0x02, 0x03];
        byte[] received = [0x01, 0x02, 0x04];

        Assert.False(NonceComparer.NoncesEqual(requested, received));
    }

    [Fact]
    public void NoncesEqual_LeadingZeroFromDerSignPadding_StillReturnsTrue()
    {
        // What broke SequenceEqual against tsa.demo.sk.ee. High bit set on the first
        // byte means DER adds a 0x00, so the echo can be one byte longer.
        byte[] requested = [0xFF, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        byte[] receivedWithDerPadding = [0x00, 0xFF, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];

        Assert.False(requested.AsSpan().SequenceEqual(receivedWithDerPadding)); // what broke
        Assert.True(NonceComparer.NoncesEqual(requested, receivedWithDerPadding)); // the fix
    }

    [Fact]
    public void NoncesEqual_ExtraLeadingZeroOnAlreadyPositiveValue_StillReturnsTrue()
    {
        byte[] requested = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        byte[] receivedWithExtraZero = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];

        Assert.True(NonceComparer.NoncesEqual(requested, receivedWithExtraZero));
    }

    [Fact]
    public void NoncesEqual_EmptyVsZero_ReturnsTrue()
    {
        Assert.True(NonceComparer.NoncesEqual([], [0x00]));
    }
}
