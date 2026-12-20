using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Xunit;

namespace EstSign.MobileId.Tests;

/// <summary>
/// <see cref="MobileIdClient"/>'s requests, response parsing and result-to-exception mapping,
/// through a scripted <see cref="HttpMessageHandler"/>, no network. The live version is
/// <c>EstSign.IntegrationTests.MobileIdClientLiveTests</c>.
/// </summary>
/// <remarks>
/// The demo service only ever answers 200 / OK / COMPLETE, so these are the only place the
/// failure paths run.
/// </remarks>
public class MobileIdClientTests
{
    private const string DigestAlgorithm = "http://www.w3.org/2001/04/xmlenc#sha256";

    [Fact]
    public void Constructor_NullHttpClient_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => new MobileIdClient(null!));
    }

    [Fact]
    public async Task GetSignerCertificateAsync_PostsTheFourDocumentedFieldsAndReturnsTheCertificate()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = CreateCertificate(key);
        var handler = new ScriptedHandler();
        handler.Enqueue(Json($$"""{"result":"OK","cert":"{{Convert.ToBase64String(certificate.RawData)}}"}"""));
        using var http = new HttpClient(handler);
        var client = new MobileIdClient(http);

        using var result = await client.GetSignerCertificateAsync(
            MobileIdClient.DemoTestPhoneNumber, MobileIdClient.DemoTestNationalIdentityNumber);

        Assert.Equal(certificate.Thumbprint, result.Thumbprint);
        var request = Assert.Single(handler.Requests);
        Assert.Equal(HttpMethod.Post, request.Method);
        Assert.Equal("https://tsp.demo.sk.ee/mid-api/certificate", request.Uri.ToString());

        using var body = JsonDocument.Parse(request.Body);
        Assert.Equal(MobileIdClient.DemoRelyingPartyUuid, body.RootElement.GetProperty("relyingPartyUUID").GetString());
        Assert.Equal(MobileIdClient.DemoRelyingPartyName, body.RootElement.GetProperty("relyingPartyName").GetString());
        Assert.Equal(MobileIdClient.DemoTestPhoneNumber, body.RootElement.GetProperty("phoneNumber").GetString());
        Assert.Equal(MobileIdClient.DemoTestNationalIdentityNumber, body.RootElement.GetProperty("nationalIdentityNumber").GetString());
    }

    [Theory]
    [InlineData("NOT_FOUND")]
    [InlineData("NOT_ACTIVE")]
    public async Task GetSignerCertificateAsync_NoUsableCertificate_ThrowsAccountUnusable(string result)
    {
        // No Mobile-ID is 200 + NOT_FOUND. Checking only the status would read it as success and
        // then fail on the missing cert.
        var client = ClientFor(Json($$"""{"result":"{{result}}"}"""));

        await Assert.ThrowsAsync<MobileIdAccountUnusableException>(() => client.GetSignerCertificateAsync("+372", "1"));
    }

    [Fact]
    public async Task GetSignerCertificateAsync_UndocumentedResult_ThrowsProtocolExceptionNamingIt()
    {
        var client = ClientFor(Json("""{"result":"SOMETHING_NEW"}"""));

        var ex = await Assert.ThrowsAsync<MobileIdProtocolException>(() => client.GetSignerCertificateAsync("+372", "1"));
        Assert.Contains("SOMETHING_NEW", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task GetSignerCertificateAsync_Unauthorized_ThrowsRelyingPartyNotAuthorized()
    {
        // 401 is bad RP credentials or source IP. Retrying won't help, so it mustn't look like a
        // signing failure.
        var client = ClientFor(Json("""{"error":"Failed to authorize user"}""", HttpStatusCode.Unauthorized));

        await Assert.ThrowsAsync<MobileIdRelyingPartyNotAuthorizedException>(
            () => client.GetSignerCertificateAsync("+372", "1"));
    }

    [Fact]
    public async Task GetSignerCertificateAsync_OtherHttpFailure_CarriesTheStatusCode()
    {
        var client = ClientFor(Json("""{"error":"Internal error"}""", HttpStatusCode.InternalServerError));

        var ex = await Assert.ThrowsAsync<MobileIdRequestFailedException>(() => client.GetSignerCertificateAsync("+372", "1"));
        Assert.Equal(500, ex.StatusCode);
    }

    [Fact]
    public async Task SignDigestAsync_SendsTheDocumentedSignatureRequestAndPollsUntilComplete()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = CreateCertificate(key);
        var digest = SHA256.HashData("EstSign Mobile-ID client test"u8);
        var signature = key.SignHash(digest);

        var handler = new ScriptedHandler();
        handler.Enqueue(Json("""{"sessionID":"session-1"}"""));
        handler.Enqueue(Json("""{"state":"RUNNING"}"""));
        handler.Enqueue(CompleteSession(signature));
        using var http = new HttpClient(handler);
        var client = new MobileIdClient(http);

        string? reportedVc = null;
        var result = await client.SignDigestAsync(
            MobileIdClient.DemoTestPhoneNumber, MobileIdClient.DemoTestNationalIdentityNumber,
            certificate, digest, DigestAlgorithm,
            verificationCode: new Progress<string>(vc => reportedVc = vc),
            displayText: "EstSign test");

        Assert.Equal(signature, result);
        Assert.Equal(3, handler.Requests.Count);

        using var body = JsonDocument.Parse(handler.Requests[0].Body);
        Assert.Equal("https://tsp.demo.sk.ee/mid-api/signature", handler.Requests[0].Uri.ToString());
        Assert.Equal(Convert.ToBase64String(digest), body.RootElement.GetProperty("hash").GetString());
        Assert.Equal("SHA256", body.RootElement.GetProperty("hashType").GetString());
        Assert.Equal("ENG", body.RootElement.GetProperty("language").GetString());
        Assert.Equal("EstSign test", body.RootElement.GetProperty("displayText").GetString());
        Assert.Equal("GSM-7", body.RootElement.GetProperty("displayTextFormat").GetString());

        // Long polling: RUNNING gets asked again right away, with timeoutMs on the query.
        Assert.Equal(HttpMethod.Get, handler.Requests[1].Method);
        Assert.Equal(
            "https://tsp.demo.sk.ee/mid-api/signature/session/session-1?timeoutMs=10000",
            handler.Requests[1].Uri.ToString());

        // Computed here, the signature response has no vc field.
        Assert.Equal(MobileIdClient.CalculateVerificationCode(digest), reportedVc);
    }

    [Fact]
    public async Task SignDigestAsync_ReportsTheVerificationCodeBeforeOpeningTheSession()
    {
        // The phone rings as soon as MID accepts the request, so the code has to be out before
        // that. The first call fails here and the code still arrives.
        var handler = new ScriptedHandler();
        handler.Enqueue(Json("""{"error":"boom"}""", HttpStatusCode.InternalServerError));
        using var http = new HttpClient(handler);
        var client = new MobileIdClient(http);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = CreateCertificate(key);
        var digest = SHA256.HashData("EstSign"u8);

        string? reportedVc = null;
        await Assert.ThrowsAsync<MobileIdRequestFailedException>(() => client.SignDigestAsync(
            "+372", "1", certificate, digest, DigestAlgorithm,
            verificationCode: new Progress<string>(vc => reportedVc = vc)));

        Assert.Equal(MobileIdClient.CalculateVerificationCode(digest), reportedVc);
    }

    [Fact]
    public async Task SignDigestAsync_LongDisplayText_IsTruncatedToWhatGsm7Allows()
    {
        var handler = new ScriptedHandler();
        handler.Enqueue(Json("""{"sessionID":"s"}"""));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = CreateCertificate(key);
        using var http = new HttpClient(handler);
        var client = new MobileIdClient(http);

        // Polling throws because the session response is the last scripted one. Doesn't matter, the
        // request body is already captured.
        await Assert.ThrowsAnyAsync<Exception>(() => client.SignDigestAsync(
            "+372", "1", certificate, SHA256.HashData("x"u8), DigestAlgorithm,
            displayText: new string('x', 250)));

        using var body = JsonDocument.Parse(handler.Requests[0].Body);
        Assert.Equal(100, body.RootElement.GetProperty("displayText").GetString()!.Length);
    }

    [Theory]
    [InlineData("USER_CANCELLED", typeof(MobileIdUserCancelledException))]
    [InlineData("TIMEOUT", typeof(MobileIdTimeoutException))]
    [InlineData("NOT_MID_CLIENT", typeof(MobileIdAccountUnusableException))]
    [InlineData("SIGNATURE_HASH_MISMATCH", typeof(MobileIdSignatureHashMismatchException))]
    [InlineData("PHONE_ABSENT", typeof(MobileIdDeliveryException))]
    [InlineData("DELIVERY_ERROR", typeof(MobileIdDeliveryException))]
    [InlineData("SIM_ERROR", typeof(MobileIdDeliveryException))]
    // Not in SK's table: a new value has to come through by name.
    [InlineData("SOMETHING_NEW", typeof(MobileIdSessionFailedException))]
    public async Task SignDigestAsync_EveryDocumentedSessionResult_MapsToItsOwnException(string result, Type expected)
    {
        var handler = new ScriptedHandler();
        handler.Enqueue(Json("""{"sessionID":"s"}"""));
        handler.Enqueue(Json($$"""{"state":"COMPLETE","result":"{{result}}"}"""));
        using var http = new HttpClient(handler);
        var client = new MobileIdClient(http);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = CreateCertificate(key);

        var ex = await Record.ExceptionAsync(() => client.SignDigestAsync(
            "+372", "1", certificate, SHA256.HashData("x"u8), DigestAlgorithm));

        Assert.IsType(expected, ex);
        // The three SIM/network failures share a type, so the raw result has to be on it.
        if (ex is MobileIdDeliveryException delivery)
        {
            Assert.Equal(result, delivery.Result);
        }
    }

    [Fact]
    public async Task SignDigestAsync_SignatureThatDoesNotVerify_ThrowsForged()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = CreateCertificate(key);
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var digest = SHA256.HashData("EstSign"u8);

        var handler = new ScriptedHandler();
        handler.Enqueue(Json("""{"sessionID":"s"}"""));
        handler.Enqueue(CompleteSession(otherKey.SignHash(digest)));
        using var http = new HttpClient(handler);
        var client = new MobileIdClient(http);

        await Assert.ThrowsAsync<MobileIdSignatureForgedException>(() => client.SignDigestAsync(
            "+372", "1", certificate, digest, DigestAlgorithm));
    }

    [Fact]
    public async Task SignDigestAsync_DerEncodedEcSignature_IsConvertedToRawForXades()
    {
        // Raw r||s passes through unchanged. DER is still valid, so it gets converted rather than
        // passed on.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = CreateCertificate(key);
        var digest = SHA256.HashData("EstSign"u8);
        var der = key.SignHash(digest, DSASignatureFormat.Rfc3279DerSequence);

        var handler = new ScriptedHandler();
        handler.Enqueue(Json("""{"sessionID":"s"}"""));
        handler.Enqueue(CompleteSession(der));
        using var http = new HttpClient(handler);
        var client = new MobileIdClient(http);

        var result = await client.SignDigestAsync("+372", "1", certificate, digest, DigestAlgorithm);

        Assert.Equal(64, result.Length);
        Assert.True(key.VerifyHash(digest, result));
    }

    [Fact]
    public async Task SignDigestAsync_UnsupportedDigestAlgorithm_Throws()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = CreateCertificate(key);
        var client = ClientFor(Json("""{"sessionID":"s"}"""));

        await Assert.ThrowsAsync<NotSupportedException>(() => client.SignDigestAsync(
            "+372", "1", certificate, SHA256.HashData("x"u8), "http://www.w3.org/2000/09/xmldsig#sha1"));
    }

    [Fact]
    public async Task SignDigestAsync_UndocumentedSessionState_ThrowsProtocolException()
    {
        var handler = new ScriptedHandler();
        handler.Enqueue(Json("""{"sessionID":"s"}"""));
        handler.Enqueue(Json("""{"state":"PENDING"}"""));
        using var http = new HttpClient(handler);
        var client = new MobileIdClient(http);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = CreateCertificate(key);

        await Assert.ThrowsAsync<MobileIdProtocolException>(() => client.SignDigestAsync(
            "+372", "1", certificate, SHA256.HashData("x"u8), DigestAlgorithm));
    }

    private static MobileIdClient ClientFor(HttpResponseMessage response)
    {
        var handler = new ScriptedHandler();
        handler.Enqueue(response);
        return new MobileIdClient(new HttpClient(handler));
    }

    // Plain concatenation, the JSON ends in "}}" which a $$""" literal reads as the end of a hole.
    private static HttpResponseMessage CompleteSession(byte[] signature) =>
        Json("{\"state\":\"COMPLETE\",\"result\":\"OK\",\"signature\":{\"value\":\"" +
             Convert.ToBase64String(signature) +
             "\",\"algorithm\":\"SHA256WithECEncryption\"}}");

    private static HttpResponseMessage Json(string body, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private static X509Certificate2 CreateCertificate(ECDsa key)
    {
        var request = new CertificateRequest("CN=EstSign Mobile-ID test", key, HashAlgorithmName.SHA256);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }

    /// <summary>Replays queued responses in order and records every request that was sent.</summary>
    private sealed class ScriptedHandler : HttpMessageHandler
    {
        private readonly Queue<HttpResponseMessage> _responses = new();

        public List<(HttpMethod Method, Uri Uri, string Body)> Requests { get; } = [];

        public void Enqueue(HttpResponseMessage response) => _responses.Enqueue(response);

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is null
                ? string.Empty
                : await request.Content.ReadAsStringAsync(cancellationToken);
            Requests.Add((request.Method, request.RequestUri!, body));

            return _responses.Count > 0
                ? _responses.Dequeue()
                : throw new InvalidOperationException("The scripted handler ran out of responses.");
        }
    }
}
