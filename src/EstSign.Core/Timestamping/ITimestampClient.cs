using System.Formats.Asn1;
using System.Net.Http.Headers;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;

namespace EstSign.Core.Timestamping;

/// <summary>
/// Fetches an RFC 3161 timestamp token over a digest.
/// </summary>
// Interface so tests can replay recorded responses instead of calling SK's demo TSA.
public interface ITimestampClient
{
    /// <summary>
    /// Requests a timestamp token over <paramref name="digest"/>.
    /// </summary>
    /// <param name="digest">The message imprint. For a XAdES SignatureTimeStamp it's SHA-256 over
    /// the canonicalized <c>ds:SignatureValue</c> element.</param>
    /// <param name="hashAlgorithm">The algorithm that produced <paramref name="digest"/>.</param>
    /// <returns>The decoded token; the raw DER bytes go into
    /// <c>xades:EncapsulatedTimeStamp</c>.</returns>
    /// <param name="cancellationToken">Cancels the HTTP call to the TSA.</param>
    Task<TimestampResult> GetTimestampAsync(
        byte[] digest,
        HashAlgorithmName hashAlgorithm,
        CancellationToken cancellationToken = default);
}

/// <summary>A timestamp token plus the raw bytes to embed.</summary>
/// <param name="Token">Decoded, for offline imprint/nonce verification.</param>
/// <param name="RawToken">
/// The inner <c>TimeStampToken</c> (CMS ContentInfo) DER bytes — this is what goes into
/// <c>xades:EncapsulatedTimeStamp</c>, base64-encoded. NOT the outer TimeStampResp envelope.
/// </param>
public sealed record TimestampResult(Rfc3161TimestampToken Token, byte[] RawToken);

/// <summary>
/// <see cref="ITimestampClient"/> against an RFC 3161 HTTP TSA — SK's demo TSA by default.
/// </summary>
//     POST http://tsa.demo.sk.ee/tsa        Content-Type: application/timestamp-query
//
// There's no BCL type for the TimeStampResp envelope, Rfc3161TimestampToken only decodes the inner
// token. So read the outer SEQUENCE with AsnReader, check PKIStatus, and pass the inner bytes to
// TryDecode.
//
// Compare the nonce numerically (NonceComparer), not byte for byte. It's an INTEGER and DER adds a
// 0x00 when the high bit is set, so about half the time the echo is one byte longer. We saw FF 02
// .. 08 come back as 00 FF 02 .. 08.
//
// requestSignerCertificates: true, or the token can't be verified offline.
public sealed class Rfc3161TimestampClient : ITimestampClient
{
    /// <summary>SK's demo TSA. Production needs an SK contract.</summary>
    public const string DemoTsaUrl = "http://tsa.demo.sk.ee/tsa";

    private readonly HttpClient _httpClient;
    private readonly string _tsaUrl;

    /// <param name="httpClient">Injected, never created here.</param>
    /// <param name="tsaUrl">Defaults to <see cref="DemoTsaUrl"/>.</param>
    public Rfc3161TimestampClient(HttpClient httpClient, string? tsaUrl = null)
    {
        ArgumentNullException.ThrowIfNull(httpClient);
        _httpClient = httpClient;
        _tsaUrl = tsaUrl ?? DemoTsaUrl;
    }

    /// <inheritdoc />
    /// <exception cref="TimestampException">
    /// The TSA's response was malformed, was not granted, or failed imprint/signature/nonce
    /// verification.
    /// </exception>
    public async Task<TimestampResult> GetTimestampAsync(
        byte[] digest,
        HashAlgorithmName hashAlgorithm,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(digest);

        var nonceBytes = RandomNumberGenerator.GetBytes(8);
        var request = Rfc3161TimestampRequest.CreateFromHash(
            digest, hashAlgorithm, requestSignerCertificates: true, nonce: nonceBytes);
        var requestBytes = request.Encode();

        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, _tsaUrl)
        {
            Content = new ByteArrayContent(requestBytes),
        };
        httpRequest.Content.Headers.ContentType = new MediaTypeHeaderValue("application/timestamp-query");

        using var httpResponse = await _httpClient.SendAsync(httpRequest, cancellationToken).ConfigureAwait(false);
        var responseBytes = await httpResponse.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);

        // TimeStampResp ::= SEQUENCE { status PKIStatusInfo, timeStampToken TimeStampToken OPTIONAL
        // }
        AsnReader outer;
        BigInteger status;
        try
        {
            var reader = new AsnReader(responseBytes, AsnEncodingRules.DER);
            outer = reader.ReadSequence();
            var statusInfo = outer.ReadSequence();
            status = statusInfo.ReadInteger();
            while (statusInfo.HasData) statusInfo.ReadEncodedValue();
        }
        catch (AsnContentException ex)
        {
            throw new TimestampException(
                $"TSA response from {_tsaUrl} was not a well-formed TimeStampResp.", ex);
        }

        // 0 granted, 1 grantedWithMods, both have a usable token. Anything else doesn't.
        if (status != 0 && status != 1)
        {
            throw new TimestampException($"TSA at {_tsaUrl} did not grant the timestamp (PKIStatus {status}).");
        }

        if (!outer.HasData)
        {
            throw new TimestampException($"TSA at {_tsaUrl} granted the timestamp but sent no timeStampToken.");
        }

        var tokenBytes = outer.ReadEncodedValue().ToArray();

        if (!Rfc3161TimestampToken.TryDecode(tokenBytes, out var token, out _))
        {
            throw new TimestampException($"TSA at {_tsaUrl}'s timeStampToken could not be decoded as an RFC 3161 token.");
        }

        // Checks the token signature and the imprint in one call. We only have the digest, not the
        // message, so ForHash is the right one.
        if (!token.VerifySignatureForHash(digest, hashAlgorithm, out _))
        {
            throw new TimestampException($"TSA at {_tsaUrl}'s timestamp token failed signature/imprint verification.");
        }

        // Numeric compare, see the class comment and NonceComparer.
        var respNonce = token.TokenInfo.GetNonce();
        if (respNonce is null || !NonceComparer.NoncesEqual(nonceBytes, respNonce.Value.Span))
        {
            throw new TimestampException($"TSA at {_tsaUrl} did not echo back the request nonce.");
        }

        return new TimestampResult(token, tokenBytes);
    }
}
