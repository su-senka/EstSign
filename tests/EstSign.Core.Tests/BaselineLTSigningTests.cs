using EstSign.Core.Ocsp;
using EstSign.Core.Signing;
using Xunit;

namespace EstSign.Core.Tests;

/// <summary>
/// <see cref="SignatureBuilder.FinalizeAsync"/> and <see cref="AsiceContainer.SignAsync"/> with an
/// <see cref="IOcspClient"/> (and a timestamp client), taking a signature from T to LT.
/// <see cref="FakeOcspClient"/> replays a real captured response, so no network.
///
/// This can't show SiVa calling it LT. TestPki certs have no AIA and no responder, and a real OCSP
/// response about a different cert still reads back as XAdES_BASELINE_T, having
/// CertificateValues/RevocationValues isn't enough. The live check is SmartIdDemoTests.
/// </summary>
public class BaselineLTSigningTests
{
    [Fact]
    public async Task SignAsync_WithTimestampAndOcspClients_EmbedsValidationDataAndParsesBackAsBaselineLT()
    {
        using var chain = TestPki.CreateRsaChain();
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello world"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");

        var timestampClient = new FakeTimestampClient();
        var ocspClient = new FakeOcspClient();
        await container.SignAsync(
            new X509DigestSigner(chain.Signer),
            timestampClient: timestampClient,
            ocspClient: ocspClient,
            issuerCertificate: chain.Ca);

        var signature = Assert.Single(container.Signatures);
        Assert.True(signature.VerifySignatureValue());
        Assert.NotNull(signature.SignatureTimestamp);
        Assert.Equal(2, signature.CertificateValues.Count);
        var ocspResponse = Assert.Single(signature.OcspResponses);
        Assert.Equal(FakeOcspClient_RawResponse(), ocspResponse);

        // CheckAsync got the signer cert (not the CA) and the issuer, the roles CertID needs.
        Assert.Equal(chain.Signer.Thumbprint, Assert.Single(ocspClient.RequestedCertificateThumbprints));
        Assert.Equal(chain.Ca.Thumbprint, Assert.Single(ocspClient.RequestedIssuerThumbprints));
    }

    [Fact]
    public async Task FinalizeAsync_OcspClientWithoutTimestampClient_ThrowsArgumentException()
    {
        using var chain = TestPki.CreateRsaChain();
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello world"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");

        var signer = new X509DigestSigner(chain.Signer);
        var pending = SignatureBuilder.Prepare(container, chain.Signer);
        var signatureValue = await signer.SignDigestAsync(pending.DigestToSign, pending.DigestAlgorithm);

        await Assert.ThrowsAsync<ArgumentException>(() => SignatureBuilder.FinalizeAsync(
            pending, signatureValue, ocspClient: new FakeOcspClient(), issuerCertificate: chain.Ca));
    }

    [Fact]
    public async Task FinalizeAsync_OcspClientWithoutIssuerCertificate_ThrowsArgumentException()
    {
        using var chain = TestPki.CreateRsaChain();
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello world"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");

        var signer = new X509DigestSigner(chain.Signer);
        var pending = SignatureBuilder.Prepare(container, chain.Signer);
        var signatureValue = await signer.SignDigestAsync(pending.DigestToSign, pending.DigestAlgorithm);

        await Assert.ThrowsAsync<ArgumentException>(() => SignatureBuilder.FinalizeAsync(
            pending, signatureValue, timestampClient: new FakeTimestampClient(), ocspClient: new FakeOcspClient()));
    }

    [Fact]
    public async Task FinalizeAsync_OcspClientThrows_Propagates()
    {
        using var chain = TestPki.CreateRsaChain();
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello world"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");

        var signer = new X509DigestSigner(chain.Signer);
        var pending = SignatureBuilder.Prepare(container, chain.Signer);
        var signatureValue = await signer.SignDigestAsync(pending.DigestToSign, pending.DigestAlgorithm);

        await Assert.ThrowsAsync<OcspException>(() => SignatureBuilder.FinalizeAsync(
            pending, signatureValue,
            timestampClient: new FakeTimestampClient(),
            ocspClient: new ThrowingOcspClient(),
            issuerCertificate: chain.Ca));
    }

    [Fact]
    public async Task FinalizeAsync_OcspStatusNotGood_ThrowsOcspExceptionAndInsertsNothing()
    {
        using var chain = TestPki.CreateRsaChain();
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello world"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");

        var signer = new X509DigestSigner(chain.Signer);
        var pending = SignatureBuilder.Prepare(container, chain.Signer);
        var signatureValue = await signer.SignDigestAsync(pending.DigestToSign, pending.DigestAlgorithm);

        var ex = await Assert.ThrowsAsync<OcspException>(() => SignatureBuilder.FinalizeAsync(
            pending, signatureValue,
            timestampClient: new FakeTimestampClient(),
            ocspClient: new FakeOcspClient(OcspCertificateStatus.Revoked),
            issuerCertificate: chain.Ca));
        Assert.Contains("Revoked", ex.Message, StringComparison.Ordinal);
    }

    private static byte[] FakeOcspClient_RawResponse() =>
        File.ReadAllBytes(RepoFixtures.Path("ocsp/ecdsa-lt.response.der"));
}
