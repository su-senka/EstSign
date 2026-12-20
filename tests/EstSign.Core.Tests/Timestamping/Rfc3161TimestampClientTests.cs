using System.Net;
using System.Security.Cryptography;
using EstSign.Core.Timestamping;
using Xunit;

namespace EstSign.Core.Tests.Timestamping;

/// <summary>
/// Offline coverage for <see cref="Rfc3161TimestampClient"/>'s hand-rolled <c>TimeStampResp</c>
/// envelope parsing — the live round trip against SK's demo TSA lives in
/// <c>EstSign.IntegrationTests</c> instead. See tests/fixtures/README.md, "Timestamp fixture", for
/// how <c>demo-tsa-response.der</c> was captured and why replaying it can never produce a full
/// PASS through the public API (the client generates a fresh nonce every call).
/// </summary>
public class Rfc3161TimestampClientTests
{
    // The digest the recorded fixture request was built over, see tests/fixtures/README.md.
    private static readonly byte[] FixtureDigest =
        Convert.FromHexString("A1C0E340C8A714879425C194BCA721014D3C1D73B4815875DC345A84B75E2A0A");

    [Fact]
    public void Constructor_NullHttpClient_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => new Rfc3161TimestampClient(null!));
    }

    [Fact]
    public async Task GetTimestampAsync_ReplayingRecordedResponse_ThrowsForNonceMismatch()
    {
        // The client always sends a fresh nonce, so a genuine recorded response can never pass.
        // That's exactly what a replay looks like.
        var responseBytes = await File.ReadAllBytesAsync(RepoFixtures.Path("timestamp/demo-tsa-response.der"));
        using var httpClient = new HttpClient(new FixedResponseHandler(responseBytes));
        var client = new Rfc3161TimestampClient(httpClient);

        var ex = await Assert.ThrowsAsync<TimestampException>(
            () => client.GetTimestampAsync(FixtureDigest, HashAlgorithmName.SHA256));
        Assert.Contains("nonce", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task GetTimestampAsync_TamperedSignature_ThrowsForVerificationFailure()
    {
        // This byte is inside the CMS signature value (see tests/fixtures/README.md), so the token
        // still decodes but doesn't verify.
        var responseBytes = await File.ReadAllBytesAsync(RepoFixtures.Path("timestamp/demo-tsa-response.der"));
        var tampered = (byte[])responseBytes.Clone();
        tampered[400] ^= 0x01;

        using var httpClient = new HttpClient(new FixedResponseHandler(tampered));
        var client = new Rfc3161TimestampClient(httpClient);

        var ex = await Assert.ThrowsAsync<TimestampException>(
            () => client.GetTimestampAsync(FixtureDigest, HashAlgorithmName.SHA256));
        Assert.Contains("signature/imprint verification", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task GetTimestampAsync_TamperedToken_ThrowsWhenDecodeFails()
    {
        // This byte breaks the ASN.1 instead, so it fails at decode. Both are valid ways to reject
        // a corrupted token.
        var responseBytes = await File.ReadAllBytesAsync(RepoFixtures.Path("timestamp/demo-tsa-response.der"));
        var tampered = (byte[])responseBytes.Clone();
        tampered[600] ^= 0x01;

        using var httpClient = new HttpClient(new FixedResponseHandler(tampered));
        var client = new Rfc3161TimestampClient(httpClient);

        var ex = await Assert.ThrowsAsync<TimestampException>(
            () => client.GetTimestampAsync(FixtureDigest, HashAlgorithmName.SHA256));
        Assert.Contains("could not be decoded", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task GetTimestampAsync_MalformedEnvelope_ThrowsForBadAsn1()
    {
        // Not a TSA response at all, checks the outer SEQUENCE parsing is guarded.
        using var httpClient = new HttpClient(new FixedResponseHandler([1, 2, 3]));
        var client = new Rfc3161TimestampClient(httpClient);

        var ex = await Assert.ThrowsAsync<TimestampException>(
            () => client.GetTimestampAsync(FixtureDigest, HashAlgorithmName.SHA256));
        Assert.Contains("well-formed TimeStampResp", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(2)] // rejection
    [InlineData(4)] // revocationWarning
    public async Task GetTimestampAsync_UngrantedStatus_ThrowsForPKIStatus(int pkiStatus)
    {
        // Minimal TimeStampResp, status only, no token.
        var response = new byte[] { 0x30, 0x05, 0x30, 0x03, 0x02, 0x01, (byte)pkiStatus };

        using var httpClient = new HttpClient(new FixedResponseHandler(response));
        var client = new Rfc3161TimestampClient(httpClient);

        var ex = await Assert.ThrowsAsync<TimestampException>(
            () => client.GetTimestampAsync(FixtureDigest, HashAlgorithmName.SHA256));
        Assert.Contains("did not grant", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task GetTimestampAsync_GrantedWithNoToken_ThrowsForMissingToken()
    {
        // status 0 (granted) but no timeStampToken.
        var response = new byte[] { 0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x00 };

        using var httpClient = new HttpClient(new FixedResponseHandler(response));
        var client = new Rfc3161TimestampClient(httpClient);

        var ex = await Assert.ThrowsAsync<TimestampException>(
            () => client.GetTimestampAsync(FixtureDigest, HashAlgorithmName.SHA256));
        Assert.Contains("no timeStampToken", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task GetTimestampAsync_RequestsExpectedTsaUrlByDefault()
    {
        var handler = new FixedResponseHandler([1, 2, 3]);
        using var httpClient = new HttpClient(handler);
        var client = new Rfc3161TimestampClient(httpClient);

        await Assert.ThrowsAsync<TimestampException>(
            () => client.GetTimestampAsync(FixtureDigest, HashAlgorithmName.SHA256));

        Assert.Equal(Rfc3161TimestampClient.DemoTsaUrl, handler.LastRequestUri?.ToString());
        Assert.Equal("application/timestamp-query", handler.LastContentType);
    }

    private sealed class FixedResponseHandler(byte[] response) : HttpMessageHandler
    {
        public Uri? LastRequestUri { get; private set; }
        public string? LastContentType { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            LastRequestUri = request.RequestUri;
            LastContentType = request.Content?.Headers.ContentType?.MediaType;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(response),
            });
        }
    }
}
