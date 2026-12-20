using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Xunit;

namespace EstSign.SmartId.Tests;

/// <summary>
/// Offline coverage of <see cref="SmartIdClient"/>'s request construction, response parsing, and
/// end-result-to-exception mapping, using a fake
/// <see cref="HttpMessageHandler"/> so nothing here touches the network. The live round trip
/// against SK's demo (including the three negative end results confirmed here structurally) lives
/// in <c>EstSign.IntegrationTests.SmartIdClientLiveTests</c>.
/// </summary>
public class SmartIdClientTests
{
    private const string DigestAlgorithm = "http://www.w3.org/2001/04/xmlenc#sha256";

    [Fact]
    public void Constructor_NullHttpClient_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => new SmartIdClient(null!));
    }

    [Fact]
    public async Task GetSignerCertificateAsync_PostsToExpectedUrlWithExpectedBody()
    {
        using var chain = CreateTestRsaCertificate();
        var handler = new ScriptedHandler();
        handler.Enqueue(CertificateOkResponse(chain.PublicOnly));
        using var httpClient = new HttpClient(handler);
        var client = new SmartIdClient(httpClient);

        var result = await client.GetSignerCertificateAsync("PNOEE-40404040009-MOCK-Q");

        Assert.Equal(chain.PublicOnly.Thumbprint, result.Thumbprint);
        var request = Assert.Single(handler.Requests);
        Assert.Equal(HttpMethod.Post, request.Method);
        Assert.Equal(
            "https://sid.demo.sk.ee/smart-id-rp/v3/signature/certificate/PNOEE-40404040009-MOCK-Q",
            request.Uri.ToString());

        using var body = JsonDocument.Parse(request.Body);
        Assert.Equal(SmartIdClient.DemoRelyingPartyUuid, body.RootElement.GetProperty("relyingPartyUUID").GetString());
        Assert.Equal(SmartIdClient.DemoRelyingPartyName, body.RootElement.GetProperty("relyingPartyName").GetString());
        Assert.Equal("QUALIFIED", body.RootElement.GetProperty("certificateLevel").GetString());
    }

    [Fact]
    public async Task GetSignerCertificateAsync_UsesGivenOptions()
    {
        var handler = new ScriptedHandler();
        handler.Enqueue("""{"state":"DOCUMENT_UNUSABLE"}""");
        using var httpClient = new HttpClient(handler);
        var client = new SmartIdClient(httpClient, new SmartIdOptions(
            BaseUrl: "https://example.test/rp/v3",
            RelyingPartyUuid: "11111111-1111-1111-1111-111111111111",
            RelyingPartyName: "ACME"));

        await Assert.ThrowsAsync<SmartIdDocumentUnusableException>(
            () => client.GetSignerCertificateAsync("doc-1"));

        var request = Assert.Single(handler.Requests);
        Assert.Equal("https://example.test/rp/v3/signature/certificate/doc-1", request.Uri.ToString());
        using var body = JsonDocument.Parse(request.Body);
        Assert.Equal("11111111-1111-1111-1111-111111111111", body.RootElement.GetProperty("relyingPartyUUID").GetString());
        Assert.Equal("ACME", body.RootElement.GetProperty("relyingPartyName").GetString());
    }

    [Fact]
    public async Task GetSignerCertificateAsync_NonOkState_ThrowsDocumentUnusable()
    {
        var handler = new ScriptedHandler();
        handler.Enqueue("""{"state":"DOCUMENT_UNUSABLE"}""");
        using var httpClient = new HttpClient(handler);
        var client = new SmartIdClient(httpClient);

        await Assert.ThrowsAsync<SmartIdDocumentUnusableException>(
            () => client.GetSignerCertificateAsync("doc-1"));
    }

    [Fact]
    public async Task GetSignerCertificateAsync_MalformedJson_ThrowsProtocolException()
    {
        var handler = new ScriptedHandler();
        handler.Enqueue("not json");
        using var httpClient = new HttpClient(handler);
        var client = new SmartIdClient(httpClient);

        await Assert.ThrowsAsync<SmartIdProtocolException>(() => client.GetSignerCertificateAsync("doc-1"));
    }

    [Fact]
    public async Task SignDigestAsync_PostsExpectedRequestAndReturnsVerifiedSignature()
    {
        using var chain = CreateTestRsaCertificate();
        var digest = SHA256.HashData("hello"u8.ToArray());
        var signatureValue = SignPkcs1(chain, digest, HashAlgorithmName.SHA256);

        var handler = new ScriptedHandler();
        handler.Enqueue("""{"sessionID":"11111111-1111-1111-1111-111111111111","vc":{"type":"numeric4","value":"1234"}}""");
        handler.Enqueue(CompleteSignatureResponse(chain.PublicOnly, signatureValue, "sha256WithRSAEncryption"));
        using var httpClient = new HttpClient(handler);
        var client = new SmartIdClient(httpClient);

        string? reportedVc = null;
        var result = await client.SignDigestAsync(
            "doc-1", chain.PublicOnly, digest, DigestAlgorithm,
            verificationCode: new Progress<string>(vc => reportedVc = vc));

        Assert.Equal(signatureValue, result);
        Assert.Equal("1234", reportedVc);

        var signRequest = handler.Requests[0];
        Assert.Equal(
            "https://sid.demo.sk.ee/smart-id-rp/v3/signature/notification/document/doc-1",
            signRequest.Uri.ToString());

        using var body = JsonDocument.Parse(signRequest.Body);
        Assert.Equal("RAW_DIGEST_SIGNATURE", body.RootElement.GetProperty("signatureProtocol").GetString());
        var parameters = body.RootElement.GetProperty("signatureProtocolParameters");
        Assert.Equal(Convert.ToBase64String(digest), parameters.GetProperty("digest").GetString());
        Assert.Equal("sha256WithRSAEncryption", parameters.GetProperty("signatureAlgorithm").GetString());

        var interactionsBase64 = body.RootElement.GetProperty("interactions").GetString()!;
        var interactionsJson = Encoding.UTF8.GetString(Convert.FromBase64String(interactionsBase64));
        using var interactions = JsonDocument.Parse(interactionsJson);
        var firstInteraction = interactions.RootElement[0];
        Assert.Equal("displayTextAndPIN", firstInteraction.GetProperty("type").GetString());

        var pollRequest = handler.Requests[1];
        Assert.Equal(HttpMethod.Get, pollRequest.Method);
        Assert.Contains("/session/11111111-1111-1111-1111-111111111111", pollRequest.Uri.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task SignDigestAsync_LongDisplayText_IsTruncatedTo60Characters()
    {
        using var chain = CreateTestRsaCertificate();
        var digest = SHA256.HashData("hello"u8.ToArray());
        var signatureValue = SignPkcs1(chain, digest, HashAlgorithmName.SHA256);

        var handler = new ScriptedHandler();
        handler.Enqueue("""{"sessionID":"11111111-1111-1111-1111-111111111111","vc":{"type":"numeric4","value":"1234"}}""");
        handler.Enqueue(CompleteSignatureResponse(chain.PublicOnly, signatureValue, "sha256WithRSAEncryption"));
        using var httpClient = new HttpClient(handler);
        var client = new SmartIdClient(httpClient);

        await client.SignDigestAsync("doc-1", chain.PublicOnly, digest, DigestAlgorithm, displayText: new string('x', 200));

        using var body = JsonDocument.Parse(handler.Requests[0].Body);
        var interactionsBase64 = body.RootElement.GetProperty("interactions").GetString()!;
        using var interactions = JsonDocument.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(interactionsBase64)));
        Assert.Equal(60, interactions.RootElement[0].GetProperty("displayText60").GetString()!.Length);
    }

    [Theory]
    [InlineData("USER_REFUSED", typeof(SmartIdUserRefusedException))]
    [InlineData("USER_REFUSED_INTERACTION", typeof(SmartIdUserRefusedException))]
    [InlineData("USER_REFUSED_CERT_CHOICE", typeof(SmartIdUserRefusedException))]
    [InlineData("TIMEOUT", typeof(SmartIdTimeoutException))]
    [InlineData("WRONG_VC", typeof(SmartIdWrongVerificationCodeException))]
    [InlineData("DOCUMENT_UNUSABLE", typeof(SmartIdDocumentUnusableException))]
    [InlineData("PROTOCOL_FAILURE", typeof(SmartIdSessionFailedException))]
    [InlineData("SOME_FUTURE_UNKNOWN_CODE", typeof(SmartIdSessionFailedException))]
    public async Task SignDigestAsync_NonOkEndResult_ThrowsExpectedExceptionType(string endResult, Type expectedExceptionType)
    {
        using var chain = CreateTestRsaCertificate();
        var digest = SHA256.HashData("hello"u8.ToArray());

        var handler = new ScriptedHandler();
        handler.Enqueue("""{"sessionID":"11111111-1111-1111-1111-111111111111","vc":{"type":"numeric4","value":"1234"}}""");
        handler.Enqueue("{\"state\":\"COMPLETE\",\"result\":{\"endResult\":\"" + endResult + "\"}}");
        using var httpClient = new HttpClient(handler);
        var client = new SmartIdClient(httpClient);

        var ex = await Assert.ThrowsAnyAsync<SmartIdException>(
            () => client.SignDigestAsync("doc-1", chain.PublicOnly, digest, DigestAlgorithm));
        Assert.IsType(expectedExceptionType, ex);
        if (ex is SmartIdSessionFailedException sessionFailed)
        {
            Assert.Equal(endResult, sessionFailed.EndResult);
        }
    }

    [Fact]
    public async Task SignDigestAsync_ForgedSignature_ThrowsSignatureForgedException()
    {
        using var chain = CreateTestRsaCertificate();
        using var otherChain = CreateTestRsaCertificate(); // different key
        var digest = SHA256.HashData("hello"u8.ToArray());
        // Signed with the wrong key but claiming to be for chain.PublicOnly, a forged response.
        var forgedSignature = SignPkcs1(otherChain, digest, HashAlgorithmName.SHA256);

        var handler = new ScriptedHandler();
        handler.Enqueue("""{"sessionID":"11111111-1111-1111-1111-111111111111","vc":{"type":"numeric4","value":"1234"}}""");
        handler.Enqueue(CompleteSignatureResponse(chain.PublicOnly, forgedSignature, "sha256WithRSAEncryption"));
        using var httpClient = new HttpClient(handler);
        var client = new SmartIdClient(httpClient);

        await Assert.ThrowsAsync<SmartIdSignatureForgedException>(
            () => client.SignDigestAsync("doc-1", chain.PublicOnly, digest, DigestAlgorithm));
    }

    [Fact]
    public async Task SignDigestAsync_CertificateWithNoRsaKey_ThrowsNotSupportedException()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=EstSign SmartId Test (ECDSA)", ecdsa, HashAlgorithmName.SHA256);
        using var ecdsaCert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(1));

        var digest = SHA256.HashData("hello"u8.ToArray());
        var handler = new ScriptedHandler();
        handler.Enqueue("""{"sessionID":"11111111-1111-1111-1111-111111111111","vc":{"type":"numeric4","value":"1234"}}""");
        handler.Enqueue("""{"state":"COMPLETE","result":{"endResult":"OK"},"signature":{"value":"AAAA","signatureAlgorithm":"sha256WithRSAEncryption"}}""");
        using var httpClient = new HttpClient(handler);
        var client = new SmartIdClient(httpClient);

        await Assert.ThrowsAsync<NotSupportedException>(
            () => client.SignDigestAsync("doc-1", ecdsaCert, digest, DigestAlgorithm));
    }

    [Fact]
    public async Task SignDigestAsync_UnsupportedDigestAlgorithm_ThrowsNotSupportedException()
    {
        using var chain = CreateTestRsaCertificate();
        var handler = new ScriptedHandler(); // never reached, the check runs before any HTTP call
        using var httpClient = new HttpClient(handler);
        var client = new SmartIdClient(httpClient);

        await Assert.ThrowsAsync<NotSupportedException>(() => client.SignDigestAsync(
            "doc-1", chain.PublicOnly, [1, 2, 3], "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"));
        Assert.Empty(handler.Requests);
    }

    private static TestRsaCertificate CreateTestRsaCertificate()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=EstSign SmartId Test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var withKey = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(1));
        return new TestRsaCertificate
        {
            WithPrivateKey = X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), password: null),
            PublicOnly = X509CertificateLoader.LoadCertificate(withKey.Export(X509ContentType.Cert)),
        };
    }

    private static byte[] SignPkcs1(TestRsaCertificate chain, byte[] digest, HashAlgorithmName hashAlgorithm)
    {
        using var rsa = chain.WithPrivateKey.GetRSAPrivateKey()!;
        return rsa.SignHash(digest, hashAlgorithm, RSASignaturePadding.Pkcs1);
    }

    private static string CertificateOkResponse(X509Certificate2 cert) =>
        $"{{\"state\":\"OK\",\"cert\":{{\"value\":\"{Convert.ToBase64String(cert.RawData)}\",\"certificateLevel\":\"QUALIFIED\"}}}}";

    private static string CompleteSignatureResponse(X509Certificate2 cert, byte[] signatureValue, string signatureAlgorithm) =>
        "{\"state\":\"COMPLETE\",\"result\":{\"endResult\":\"OK\",\"documentNumber\":\"doc-1\"}," +
        $"\"signature\":{{\"value\":\"{Convert.ToBase64String(signatureValue)}\",\"signatureAlgorithm\":\"{signatureAlgorithm}\"}}," +
        $"\"cert\":{{\"value\":\"{Convert.ToBase64String(cert.RawData)}\",\"certificateLevel\":\"QUALIFIED\"}}}}";

    private sealed class TestRsaCertificate : IDisposable
    {
        public required X509Certificate2 WithPrivateKey { get; init; }
        public required X509Certificate2 PublicOnly { get; init; }

        public void Dispose()
        {
            WithPrivateKey.Dispose();
            PublicOnly.Dispose();
        }
    }

    private sealed record CapturedRequest(HttpMethod Method, Uri Uri, string Body);

    private sealed class ScriptedHandler : HttpMessageHandler
    {
        private readonly Queue<string> _responses = new();
        public List<CapturedRequest> Requests { get; } = [];

        public void Enqueue(string responseJson) => _responses.Enqueue(responseJson);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken);
            Requests.Add(new CapturedRequest(request.Method, request.RequestUri!, body));

            if (_responses.Count == 0)
            {
                throw new InvalidOperationException("ScriptedHandler ran out of enqueued responses.");
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(_responses.Dequeue(), Encoding.UTF8, "application/json"),
            };
        }
    }
}
