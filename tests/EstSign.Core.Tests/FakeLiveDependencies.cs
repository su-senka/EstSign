using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using EstSign.Core.Ocsp;
using EstSign.Core.Timestamping;

namespace EstSign.Core.Tests;

/// <summary>
/// Fakes for <see cref="ITimestampClient"/> and <see cref="IOcspClient"/> that replay a real
/// captured response for any request. Used by <c>BaselineTSigningTests</c> and
/// <c>BaselineLTSigningTests</c>.
/// </summary>
internal sealed class FakeTimestampClient : ITimestampClient
{
    private static readonly byte[] FullResponse =
        File.ReadAllBytes(RepoFixtures.Path("timestamp/demo-tsa-response.der"));

    public static readonly byte[] RawTokenBytes = ExtractInnerToken(FullResponse);

    public List<byte[]> RequestedDigests { get; } = [];
    public List<HashAlgorithmName> RequestedHashAlgorithms { get; } = [];

    public Task<TimestampResult> GetTimestampAsync(
        byte[] digest, HashAlgorithmName hashAlgorithm, CancellationToken cancellationToken = default)
    {
        RequestedDigests.Add(digest);
        RequestedHashAlgorithms.Add(hashAlgorithm);

        Rfc3161TimestampToken.TryDecode(RawTokenBytes, out var token, out _);
        return Task.FromResult(new TimestampResult(token!, RawTokenBytes));
    }

    // Same hand-peel as Rfc3161TimestampClient. Test setup only.
    private static byte[] ExtractInnerToken(byte[] timeStampResp)
    {
        var reader = new AsnReader(timeStampResp, AsnEncodingRules.DER);
        var outer = reader.ReadSequence();
        var statusInfo = outer.ReadSequence();
        _ = statusInfo.ReadInteger();
        while (statusInfo.HasData) statusInfo.ReadEncodedValue();
        return outer.ReadEncodedValue().ToArray();
    }
}

internal sealed class ThrowingTimestampClient : ITimestampClient
{
    public Task<TimestampResult> GetTimestampAsync(
        byte[] digest, HashAlgorithmName hashAlgorithm, CancellationToken cancellationToken = default) =>
        throw new TimestampException("simulated TSA failure");
}

/// <summary>
/// Replays tests/fixtures/ocsp/ecdsa-lt.response.der (see tests/fixtures/README.md) with status
/// forced to <see cref="OcspCertificateStatus.Good"/>, whatever was asked. Fine here, these tests
/// only care that CheckAsync was called right and the result was embedded as is. Whether the CertID
/// matches is the validator's problem.
/// </summary>
internal sealed class FakeOcspClient(OcspCertificateStatus status = OcspCertificateStatus.Good) : IOcspClient
{
    private static readonly byte[] RawResponseBytes =
        File.ReadAllBytes(RepoFixtures.Path("ocsp/ecdsa-lt.response.der"));

    // Thumbprints, not the certs: FinalizeAsync disposes the cert it passes in once it returns.
    public List<string> RequestedCertificateThumbprints { get; } = [];
    public List<string> RequestedIssuerThumbprints { get; } = [];

    public Task<OcspResponse> CheckAsync(
        X509Certificate2 certificate,
        X509Certificate2 issuer,
        string? responderUrl = null,
        CancellationToken cancellationToken = default)
    {
        RequestedCertificateThumbprints.Add(certificate.Thumbprint);
        RequestedIssuerThumbprints.Add(issuer.Thumbprint);

        // Needs some real responder cert for the shape, reuse the fixture's.
        var responderCertificate = OcspClient.ParseAndVerify(
            RawResponseBytes, Convert.FromHexString("F416B0626B4F377B9A3C68B35842ED37")).ResponderCertificate;

        return Task.FromResult(new OcspResponse(status, DateTimeOffset.UtcNow, responderCertificate, RawResponseBytes));
    }
}

internal sealed class ThrowingOcspClient : IOcspClient
{
    public Task<OcspResponse> CheckAsync(
        X509Certificate2 certificate,
        X509Certificate2 issuer,
        string? responderUrl = null,
        CancellationToken cancellationToken = default) =>
        throw new OcspException("simulated OCSP responder failure");
}
