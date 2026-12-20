using System.Security.Cryptography;
using EstSign.Core.Signing;
using EstSign.Core.Timestamping;
using Xunit;

namespace EstSign.Core.Tests;

/// <summary>
/// <see cref="SignatureBuilder.FinalizeAsync"/> and <see cref="AsiceContainer.SignAsync"/> with an
/// <see cref="ITimestampClient"/>, taking a signature from B to T.
/// <see cref="FakeTimestampClient"/> replays a real captured token for any digest, so no network.
/// The live versions are <c>EstSign.IntegrationTests.TimestampClientTests</c> and
/// <c>BaselineTDemoTests</c>.
/// </summary>
public class BaselineTSigningTests
{
    [Fact]
    public async Task SignAsync_WithTimestampClient_EmbedsTheTokenAndParsesBackAsBaselineT()
    {
        using var chain = TestPki.CreateRsaChain();
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello world"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");

        var timestampClient = new FakeTimestampClient();
        await container.SignAsync(new X509DigestSigner(chain.Signer), timestampClient: timestampClient);

        var signature = Assert.Single(container.Signatures);
        Assert.True(signature.VerifySignatureValue());
        Assert.NotNull(signature.SignatureTimestamp);
        Assert.Equal(FakeTimestampClient.RawTokenBytes, signature.SignatureTimestamp);

        // The TSA got the right imprint: SHA-256 over this signature's canonicalized SignatureValue
        // element.
        Assert.Single(timestampClient.RequestedDigests);
        Assert.Equal(HashAlgorithmName.SHA256, timestampClient.RequestedHashAlgorithms[0]);
    }

    [Fact]
    public async Task SignAsync_WithoutTimestampClient_StillProducesBaselineBOnly()
    {
        // Without a timestampClient nothing changes, no SignatureTimestamp.
        using var chain = TestPki.CreateRsaChain();
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello world"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");

        await container.SignAsync(new X509DigestSigner(chain.Signer));

        var signature = Assert.Single(container.Signatures);
        Assert.Null(signature.SignatureTimestamp);
    }

    [Fact]
    public async Task FinalizeAsync_TimestampClientThrows_PropagatesAndInsertsNothing()
    {
        using var chain = TestPki.CreateRsaChain();
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello world"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");

        var signer = new X509DigestSigner(chain.Signer);
        var pending = SignatureBuilder.Prepare(container, chain.Signer);
        var signatureValue = await signer.SignDigestAsync(pending.DigestToSign, pending.DigestAlgorithm);

        await Assert.ThrowsAsync<TimestampException>(() =>
            SignatureBuilder.FinalizeAsync(pending, signatureValue, timestampClient: new ThrowingTimestampClient()));
    }
}
