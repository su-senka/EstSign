using EstSign.Core.Signing;
using Xunit;

namespace EstSign.Core.Tests;

/// <summary>
/// PendingSignature round-trips through JSON with every field intact, so a stateless server can
/// finish signing in a later request.
/// </summary>
public class PendingSignatureTests
{
    [Fact]
    public void ToJson_FromJson_PreservesEveryField()
    {
        using var chain = TestPki.CreateRsaChain();
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello world"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");

        var original = SignatureBuilder.Prepare(container, chain.Signer);

        var json = original.ToJson();
        var restored = PendingSignature.FromJson(json);

        Assert.Equal(original.DigestToSign, restored.DigestToSign);
        Assert.Equal(original.DigestAlgorithm, restored.DigestAlgorithm);
        Assert.Equal(original.SignatureAlgorithm, restored.SignatureAlgorithm);
        Assert.Equal(original.UnsignedSignatureXml, restored.UnsignedSignatureXml);
    }

    [Fact]
    public void ToJson_ProducesTextWithoutBinaryBytes()
    {
        // byte[] fields really come out as base64 text, it has to fit in a JSON body.
        using var chain = TestPki.CreateRsaChain();
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");

        var pending = SignatureBuilder.Prepare(container, chain.Signer);
        var json = pending.ToJson();

        Assert.All(json, c => Assert.True(c < 128, $"Non-ASCII character in JSON output: {(int)c}"));
        Assert.Contains("digestToSign", json);
        Assert.Contains("unsignedSignatureXml", json);
    }

    [Fact]
    public void FromJson_NullArgument_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => PendingSignature.FromJson(null!));
    }
}
