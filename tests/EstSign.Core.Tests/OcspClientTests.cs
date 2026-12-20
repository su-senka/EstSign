using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using EstSign.Core.Ocsp;
using Xunit;

namespace EstSign.Core.Tests;

/// <summary>
/// Request building, response parsing and verification, and AIA discovery, offline against the
/// recorded fixtures. The live version is <c>EstSign.IntegrationTests.OcspClientLiveTests</c>.
/// </summary>
public class OcspClientTests
{
    // From ecdsa-lt.request.der's requestExtensions, see tests/fixtures/README.md "OCSP fixtures".
    private static readonly byte[] FixtureNonce =
        Convert.FromHexString("F416B0626B4F377B9A3C68B35842ED37");

    [Fact]
    public void Constructor_NullHttpClient_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => new OcspClient(null!));
    }

    [Fact]
    public void ParseAndVerify_NullArguments_Throw()
    {
        Assert.Throws<ArgumentNullException>(() => OcspClient.ParseAndVerify(null!, FixtureNonce));
        Assert.Throws<ArgumentNullException>(() => OcspClient.ParseAndVerify([1, 2, 3], null!));
    }

    [Fact]
    public async Task ParseAndVerify_RealFixture_ReturnsGoodStatusAndResponderCertificate()
    {
        var responseBytes = await File.ReadAllBytesAsync(RepoFixtures.Path("ocsp/ecdsa-lt.response.der"));

        var result = OcspClient.ParseAndVerify(responseBytes, FixtureNonce);

        // Recorded fixture, so an exact match is the right bar.
        Assert.Equal(OcspCertificateStatus.Good, result.Status);
        Assert.Equal(DateTimeOffset.Parse("2026-09-23T07:05:53Z"), result.ProducedAt);

        // Not a full Subject match: whether 2.5.4.97 prints as organizationIdentifier depends on
        // the runtime's OID table (macOS gives "OID.2.5.4.97=NTREE-...", Linux
        // "organizationIdentifier=NTREE-...").
        Assert.Contains("O=SK ID Solutions AS", result.ResponderCertificate.Subject, StringComparison.Ordinal);
        Assert.Contains("CN=DEMO of ESTEID2018 OCSP RESPONDER 2026", result.ResponderCertificate.Subject, StringComparison.Ordinal);
        Assert.Equal(responseBytes, result.RawResponse);
    }

    [Fact]
    public async Task ParseAndVerify_WrongNonce_ThrowsOcspException()
    {
        var responseBytes = await File.ReadAllBytesAsync(RepoFixtures.Path("ocsp/ecdsa-lt.response.der"));

        var ex = Assert.Throws<OcspException>(() => OcspClient.ParseAndVerify(responseBytes, [1, 2, 3]));
        Assert.Contains("nonce", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ParseAndVerify_TamperedSignature_ThrowsOcspException()
    {
        // Offset is inside tbsResponseData (see tests/fixtures/README.md), so it still decodes but
        // the signature fails.
        var responseBytes = await File.ReadAllBytesAsync(RepoFixtures.Path("ocsp/ecdsa-lt.response.der"));
        var tampered = (byte[])responseBytes.Clone();
        tampered[50] ^= 0x01;

        var ex = Assert.Throws<OcspException>(() => OcspClient.ParseAndVerify(tampered, FixtureNonce));
        Assert.Contains("signature", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ParseAndVerify_MalformedAsn1_ThrowsOcspException()
    {
        var ex = Assert.Throws<OcspException>(() => OcspClient.ParseAndVerify([1, 2, 3], FixtureNonce));
        Assert.Contains("well-formed", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ParseAndVerify_NonSuccessfulResponseStatus_ThrowsOcspException()
    {
        // Minimal OCSPResponse: responseStatus 1 (malformedRequest), no responseBytes.
        byte[] response = [0x30, 0x03, 0x0A, 0x01, 0x01];

        var ex = Assert.Throws<OcspException>(() => OcspClient.ParseAndVerify(response, FixtureNonce));
        Assert.Contains("malformedRequest", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task CheckAsync_CertificateWithNoAiaExtension_ThrowsWithoutMakingAnHttpCall()
    {
        using var chain = TestPki.CreateRsaChain(); // no AIA, see TestPki
        var handler = new NeverCalledHandler();
        using var httpClient = new HttpClient(handler);
        var client = new OcspClient(httpClient);

        var ex = await Assert.ThrowsAsync<OcspException>(
            () => client.CheckAsync(chain.Signer, chain.Ca));
        Assert.Contains("Authority Information Access", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.False(handler.WasCalled);
    }

    [Fact]
    public async Task CheckAsync_WithExplicitResponderUrl_PostsAWellFormedRequest()
    {
        using var chain = TestPki.CreateRsaChain();
        var handler = new CapturingHandler([1, 2, 3]); // content doesn't matter here
        using var httpClient = new HttpClient(handler);
        var client = new OcspClient(httpClient);

        // [1,2,3] isn't a valid response, so CheckAsync throws, but only after sending the request,
        // which is all we need.
        await Assert.ThrowsAsync<OcspException>(
            () => client.CheckAsync(chain.Signer, chain.Ca, "http://responder.example/ocsp"));

        Assert.Equal("http://responder.example/ocsp", handler.LastRequestUri?.ToString());
        Assert.Equal("application/ocsp-request", handler.LastContentType);
        Assert.NotNull(handler.LastRequestBody);

        AssertRequestMatches(handler.LastRequestBody!, chain.Signer, chain.Ca);
    }

    /// <summary>
    /// Re-parses a built request and checks its CertID against values computed here from the certs,
    /// not through OcspClient's own code.
    /// </summary>
    private static void AssertRequestMatches(byte[] requestBytes, System.Security.Cryptography.X509Certificates.X509Certificate2 signer, System.Security.Cryptography.X509Certificates.X509Certificate2 issuer)
    {
        var reader = new AsnReader(requestBytes, AsnEncodingRules.DER);
        var ocspRequest = reader.ReadSequence();
        var tbsRequest = ocspRequest.ReadSequence();
        var requestList = tbsRequest.ReadSequence();
        var request = requestList.ReadSequence();
        var certId = request.ReadSequence();

        var hashAlgSeq = certId.ReadSequence();
        Assert.Equal("1.3.14.3.2.26", hashAlgSeq.ReadObjectIdentifier()); // SHA-1

        var issuerNameHash = certId.ReadOctetString();
        var issuerKeyHash = certId.ReadOctetString();
        var serial = certId.ReadInteger();

#pragma warning disable CA5350 // same protocol-required SHA-1 as OcspClient
        Assert.Equal(SHA1.HashData(signer.IssuerName.RawData), issuerNameHash);

        var spkiReader = new AsnReader(issuer.PublicKey.ExportSubjectPublicKeyInfo(), AsnEncodingRules.DER);
        var spkiSeq = spkiReader.ReadSequence();
        spkiSeq.ReadSequence();
        var expectedKeyBits = spkiSeq.ReadBitString(out _);
        Assert.Equal(SHA1.HashData(expectedKeyBits), issuerKeyHash);
#pragma warning restore CA5350

        var expectedSerial = new System.Numerics.BigInteger(signer.GetSerialNumber(), isUnsigned: true, isBigEndian: false);
        Assert.Equal(expectedSerial, serial);

        // requestExtensions [2] EXPLICIT -> Extensions -> Extension(nonce OID, extnValue)
        var extTag = new Asn1Tag(TagClass.ContextSpecific, 2, isConstructed: true);
        Assert.Equal(extTag, tbsRequest.PeekTag());
        var extsOuter = tbsRequest.ReadSequence(extTag);
        var exts = extsOuter.ReadSequence();
        var ext = exts.ReadSequence();
        Assert.Equal("1.3.6.1.5.5.7.48.1.2", ext.ReadObjectIdentifier());
        var extnValue = ext.ReadOctetString();
        var nonce = new AsnReader(extnValue, AsnEncodingRules.DER).ReadOctetString();
        Assert.Equal(16, nonce.Length); // 16 random bytes, per RFC 8954
    }

    private sealed class NeverCalledHandler : HttpMessageHandler
    {
        public bool WasCalled { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            WasCalled = true;
            throw new InvalidOperationException("CheckAsync should not have made an HTTP call.");
        }
    }

    private sealed class CapturingHandler(byte[] response) : HttpMessageHandler
    {
        public Uri? LastRequestUri { get; private set; }
        public string? LastContentType { get; private set; }
        public byte[]? LastRequestBody { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            LastRequestUri = request.RequestUri;
            LastContentType = request.Content?.Headers.ContentType?.MediaType;
            LastRequestBody = request.Content is null ? null : await request.Content.ReadAsByteArrayAsync(cancellationToken);

            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(response) };
        }
    }
}
