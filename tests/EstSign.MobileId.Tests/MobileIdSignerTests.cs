using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using EstSign.Core.Signing;
using Xunit;

namespace EstSign.MobileId.Tests;

/// <summary>
/// <see cref="MobileIdSigner"/> as an <see cref="IDigestSigner"/>: it forwards
/// its constructor arguments and its two settable properties to
/// <see cref="MobileIdClient.SignDigestAsync"/> and adds nothing of its own.
/// </summary>
/// <remarks>
/// Deliberately small, because the class is. The end-to-end proof that the
/// <see cref="IDigestSigner"/> seam holds for an external ECDSA signer — signature method, raw
/// r‖s, SiVa's verdict — is <c>EstSign.IntegrationTests.MobileIdDemoTests</c>, which needs a phone
/// network and a validation service and cannot live here.
/// </remarks>
public class MobileIdSignerTests
{
    private const string DigestAlgorithm = "http://www.w3.org/2001/04/xmlenc#sha256";

    [Fact]
    public void Constructor_NullArguments_Throw()
    {
        using var http = new HttpClient(new ScriptedHandler());
        var client = new MobileIdClient(http);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = CreateCertificate(key);

        Assert.Throws<ArgumentNullException>(() => new MobileIdSigner(null!, "+372", "1", certificate));
        Assert.Throws<ArgumentNullException>(() => new MobileIdSigner(client, null!, "1", certificate));
        Assert.Throws<ArgumentNullException>(() => new MobileIdSigner(client, "+372", null!, certificate));
        Assert.Throws<ArgumentNullException>(() => new MobileIdSigner(client, "+372", "1", null!));
    }

    [Fact]
    public async Task SignDigestAsync_ForwardsIdentityDisplayTextAndVerificationCode()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = CreateCertificate(key);
        var digest = SHA256.HashData("EstSign Mobile-ID signer test"u8);

        var handler = new ScriptedHandler();
        handler.Enqueue(Json("""{"sessionID":"session-1"}"""));
        handler.Enqueue(CompleteSession(key.SignHash(digest)));
        using var http = new HttpClient(handler);

        string? reportedVc = null;
        var signer = new MobileIdSigner(
            new MobileIdClient(http),
            MobileIdClient.DemoTestPhoneNumber,
            MobileIdClient.DemoTestNationalIdentityNumber,
            certificate)
        {
            VerificationCode = new Progress<string>(vc => reportedVc = vc),
            DisplayText = "Sign the demo",
        };

        var signature = await signer.SignDigestAsync(digest, DigestAlgorithm);

        Assert.Equal(key.SignHash(digest).Length, signature.Length);
        Assert.Equal(certificate.Thumbprint, signer.Certificate.Thumbprint);
        Assert.Equal(MobileIdClient.CalculateVerificationCode(digest), reportedVc);

        using var body = JsonDocument.Parse(handler.Requests[0].Body);
        Assert.Equal(MobileIdClient.DemoTestPhoneNumber, body.RootElement.GetProperty("phoneNumber").GetString());
        Assert.Equal(MobileIdClient.DemoTestNationalIdentityNumber, body.RootElement.GetProperty("nationalIdentityNumber").GetString());
        Assert.Equal("Sign the demo", body.RootElement.GetProperty("displayText").GetString());
    }

    [Fact]
    public async Task SignDigestAsync_WithoutAVerificationCodeSink_StillSigns()
    {
        // The progress sink is optional, there may be nobody to show the code to.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = CreateCertificate(key);
        var digest = SHA256.HashData("no sink"u8);

        var handler = new ScriptedHandler();
        handler.Enqueue(Json("""{"sessionID":"s"}"""));
        handler.Enqueue(CompleteSession(key.SignHash(digest)));
        using var http = new HttpClient(handler);
        var signer = new MobileIdSigner(new MobileIdClient(http), "+372", "1", certificate);

        var signature = await signer.SignDigestAsync(digest, DigestAlgorithm);

        Assert.True(key.VerifyHash(digest, signature));
        Assert.Equal("Sign document", JsonDocument.Parse(handler.Requests[0].Body)
            .RootElement.GetProperty("displayText").GetString());
    }

    [Fact]
    public async Task SignDigestAsync_SessionFailure_SurfacesTheClientsException()
    {
        // The signer adds no error handling, a cancel has to reach the caller as
        // MobileIdUserCancelledException.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = CreateCertificate(key);

        var handler = new ScriptedHandler();
        handler.Enqueue(Json("""{"sessionID":"s"}"""));
        handler.Enqueue(Json("""{"state":"COMPLETE","result":"USER_CANCELLED"}"""));
        using var http = new HttpClient(handler);
        var signer = new MobileIdSigner(new MobileIdClient(http), "+372", "1", certificate);

        await Assert.ThrowsAsync<MobileIdUserCancelledException>(
            () => signer.SignDigestAsync(SHA256.HashData("x"u8), DigestAlgorithm));
    }

    private static HttpResponseMessage CompleteSession(byte[] signature) =>
        Json("{\"state\":\"COMPLETE\",\"result\":\"OK\",\"signature\":{\"value\":\"" +
             Convert.ToBase64String(signature) +
             "\",\"algorithm\":\"SHA256WithECEncryption\"}}");

    private static HttpResponseMessage Json(string body, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private static X509Certificate2 CreateCertificate(ECDsa key) =>
        new CertificateRequest("CN=EstSign Mobile-ID test", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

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
