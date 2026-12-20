using System.Formats.Asn1;
using System.Net.Http.Headers;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace EstSign.Core.Ocsp;

/// <summary>
/// Asks an OCSP responder whether a certificate is still good.
/// </summary>
// Interface so tests can replay tests/fixtures/ocsp/*.der instead of hitting aia.demo.sk.ee.
public interface IOcspClient
{
    /// <summary>
    /// Requests the revocation status of <paramref name="certificate"/> from its issuer's responder.
    /// </summary>
    /// <param name="certificate">The certificate whose revocation status is being asked about.</param>
    /// <param name="issuer">Its issuer — needed for the request's CertID, not just for the chain.</param>
    /// <param name="responderUrl">
    /// Overrides AIA discovery. Null means "read it off the certificate's AIA extension" —
    /// which is what the plan's acceptance criterion requires to work unconfigured for demo certs.
    /// </param>
    /// <param name="cancellationToken">Cancels the HTTP call to the responder.</param>
    Task<OcspResponse> CheckAsync(
        X509Certificate2 certificate,
        X509Certificate2 issuer,
        string? responderUrl = null,
        CancellationToken cancellationToken = default);
}

/// <summary>A parsed, signature-verified OCSP response.</summary>
/// <param name="Status">The certificate's status — <c>good</c> is the only acceptable one for signing.</param>
/// <param name="ProducedAt">
/// When the responder produced it. Load-bearing for LT: the validation policy wants this AFTER
/// the signature timestamp and close to it — see <c>XadesUnsignedProperties</c>'s remarks.
/// </param>
/// <param name="ResponderCertificate">The responder's own certificate, from the response's <c>certs</c> field.</param>
/// <param name="RawResponse">
/// The response bytes exactly as received — this is what goes into
/// <c>xades:EncapsulatedOCSPValue</c>, base64-encoded. Never re-encode it.
/// </param>
public sealed record OcspResponse(
    OcspCertificateStatus Status,
    DateTimeOffset ProducedAt,
    X509Certificate2 ResponderCertificate,
    byte[] RawResponse)
{
    /// <summary>
    /// WHICH certificate this response is about, as the responder itself stated it — null only for
    /// an <see cref="OcspResponse"/> constructed by hand rather than parsed.
    /// </summary>
    /// <remarks>
    /// Outside the positional parameter list so the original constructor keeps working. This is the
    /// field that catches a response that verifies perfectly, says <c>good</c>, and is about
    /// somebody else's certificate — see <see cref="OcspCertId"/>.
    /// </remarks>
    public OcspCertId? CertId { get; init; }
}

/// <summary>
/// RFC 6960's <c>CertID</c>: the four values that say which certificate an OCSP response is about.
/// </summary>
/// <param name="HashAlgorithmOid">The algorithm used for the two hashes below — SHA-1 in practice.</param>
/// <param name="IssuerNameHash">Hash of the subject certificate's issuer DN, DER-encoded.</param>
/// <param name="IssuerKeyHash">
/// Hash of the ISSUER's SubjectPublicKeyInfo BIT STRING **contents** — not of the whole SPKI
/// structure. Checking it needs the issuer certificate; the other three fields do not.
/// </param>
/// <param name="SerialNumber">The subject certificate's serial number.</param>
// BuildRequest and ContainerValidator both build CertIDs through ForCertificate, so asking and
// checking can't drift apart.
//
// The check matters: a valid, signed, good response about a different cert embedded in a signature
// looks fine to everything else. mismatched-ocsp-ecdsa-lt.asice is that container, SiVa answers
// INDETERMINATE / CERTIFICATE_CHAIN_GENERAL_FAILURE.
public sealed record OcspCertId(
    string HashAlgorithmOid,
    byte[] IssuerNameHash,
    byte[] IssuerKeyHash,
    BigInteger SerialNumber)
{
    /// <summary>
    /// Rebuilds the <c>CertID</c> that a correct response about <paramref name="certificate"/>
    /// must carry.
    /// </summary>
    /// <exception cref="NotSupportedException">The hash algorithm OID is not implemented.</exception>
    public static OcspCertId ForCertificate(
        X509Certificate2 certificate, X509Certificate2 issuer, string hashAlgorithmOid) =>
        new(hashAlgorithmOid,
            IssuerNameHashOf(certificate, hashAlgorithmOid),
            IssuerKeyHashOf(issuer, hashAlgorithmOid),
            SerialOf(certificate));

    internal static byte[] IssuerNameHashOf(X509Certificate2 certificate, string hashAlgorithmOid) =>
        Hash(certificate.IssuerName.RawData, hashAlgorithmOid);

    internal static byte[] IssuerKeyHashOf(X509Certificate2 issuer, string hashAlgorithmOid) =>
        Hash(ExtractSubjectPublicKeyBits(issuer), hashAlgorithmOid);

    internal static BigInteger SerialOf(X509Certificate2 certificate) =>
        new(certificate.GetSerialNumber(), isUnsigned: true, isBigEndian: false);

    // SHA-1 because RFC 6960 and SK's responders use it for CertID, not our choice. All three
    // fixtures' responses declare it.
    private static byte[] Hash(byte[] data, string hashAlgorithmOid) => hashAlgorithmOid switch
    {
#pragma warning disable CA5350
        "1.3.14.3.2.26" => SHA1.HashData(data),
#pragma warning restore CA5350
        "2.16.840.1.101.3.4.2.1" => SHA256.HashData(data),
        "2.16.840.1.101.3.4.2.2" => SHA384.HashData(data),
        "2.16.840.1.101.3.4.2.3" => SHA512.HashData(data),
        _ => throw new NotSupportedException($"OCSP CertID hash algorithm '{hashAlgorithmOid}' is not supported."),
    };

    private static byte[] ExtractSubjectPublicKeyBits(X509Certificate2 certificate)
    {
        var spki = certificate.PublicKey.ExportSubjectPublicKeyInfo();
        var reader = new AsnReader(spki, AsnEncodingRules.DER);
        var seq = reader.ReadSequence(); // SubjectPublicKeyInfo
        seq.ReadSequence(); // AlgorithmIdentifier, skip
        return seq.ReadBitString(out _); // BIT STRING contents, unused-bits count discarded
    }
}

/// <summary>The three RFC 6960 certificate statuses.</summary>
public enum OcspCertificateStatus
{
    /// <summary>Not revoked at <c>thisUpdate</c>. The only status a signature may be built on.</summary>
    Good,

    /// <summary>Revoked.</summary>
    Revoked,

    /// <summary>The responder does not know about this certificate.</summary>
    Unknown,
}

/// <summary>
/// <see cref="IOcspClient"/> built directly on <c>System.Formats.Asn1</c> — no third-party OCSP
/// library, and there is no BCL one.
/// </summary>
// CertID:
// - hashAlgorithm is SHA-1 (1.3.14.3.2.26), what the responder expects.
// - issuerNameHash is SHA-1 of the signer's IssuerName.RawData.
// - issuerKeyHash is SHA-1 of the issuer's SPKI BIT STRING contents, not of the whole SPKI.
// - serialNumber has to be reversed, GetSerialNumber() is little-endian.
//
// Nonce is 1.3.6.1.5.5.7.48.1.2, 16 random bytes, wrapped twice per RFC 8954 (extnValue holds a DER
// OCTET STRING), under requestExtensions [2] EXPLICIT. Compare it byte for byte. It's an OCTET
// STRING, not an INTEGER like the RFC 3161 nonce, so NonceComparer would treat "00 xx" and "xx" as
// equal and weaken the replay check.
//
// The responder signature is verified over tbsResponseData exactly as read (ReadEncodedValue).
// Re-encoding it first is a good way to get a failure that looks like a broken responder.
//
// AIA lookup uses EnumerateOcspUris(), no manual 1.3.6.1.5.5.7.1.1 parsing.
//
// Tests replay tests/fixtures/ocsp/ecdsa-lt.*.der, and a flipped byte has to fail. rsa-lt.asice's
// signer has no AIA, use ecdsa-lt.asice.
public sealed class OcspClient : IOcspClient
{
    // RFC 6960 / 5280 / 8954 OIDs.
    private const string OidSha1 = "1.3.14.3.2.26";
    private const string OidPkixOcspBasic = "1.3.6.1.5.5.7.48.1.1";
    private const string OidPkixOcspNonce = "1.3.6.1.5.5.7.48.1.2";

    /// <summary>The responder for SK's demo ESTEID2018 chain, as its certificates' AIA names it.</summary>
    public const string DemoAiaResponderUrl = "http://aia.demo.sk.ee/esteid2018";

    private readonly HttpClient _httpClient;

    /// <param name="httpClient">Injected, never created here.</param>
    public OcspClient(HttpClient httpClient)
    {
        ArgumentNullException.ThrowIfNull(httpClient);
        _httpClient = httpClient;
    }

    /// <inheritdoc />
    /// <exception cref="OcspException">
    /// No <paramref name="responderUrl"/> was given and <paramref name="certificate"/> has no
    /// usable AIA OCSP URI, or the responder's response could not be trusted — see
    /// <see cref="OcspClient.ParseAndVerify(byte[], byte[])"/>.
    /// </exception>
    public async Task<OcspResponse> CheckAsync(
        X509Certificate2 certificate,
        X509Certificate2 issuer,
        string? responderUrl = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(issuer);

        var url = responderUrl ?? ResolveOcspUri(certificate)
            ?? throw new OcspException(
                $"Certificate '{certificate.Subject}' has no Authority Information Access OCSP " +
                "URI, and no responderUrl was given explicitly.");

        var nonce = RandomNumberGenerator.GetBytes(16);
        var requestBytes = BuildRequest(certificate, issuer, nonce);

        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = new ByteArrayContent(requestBytes),
        };
        httpRequest.Content.Headers.ContentType = new MediaTypeHeaderValue("application/ocsp-request");

        using var httpResponse = await _httpClient.SendAsync(httpRequest, cancellationToken).ConfigureAwait(false);
        var responseBytes = await httpResponse.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);

        return ParseAndVerify(responseBytes, nonce);
    }

    /// <summary>
    /// Parses and signature-verifies a raw OCSP response — the offline half of
    /// <see cref="CheckAsync"/>, so recorded responses can be tested without any network.
    /// </summary>
    // This only parses and checks the responder signature. It doesn't check the responder cert's
    // chain, and it doesn't compare the response's CertID with what we asked about. CheckAsync asks
    // about one cert per round trip, so that's fine here. ContainerValidator does both checks as
    // far as it can.
    public static OcspResponse ParseAndVerify(byte[] responseBytes, byte[] expectedNonce)
    {
        ArgumentNullException.ThrowIfNull(responseBytes);
        ArgumentNullException.ThrowIfNull(expectedNonce);

        try
        {
            return ParseAndVerifyCore(responseBytes, expectedNonce);
        }
        catch (AsnContentException ex)
        {
            throw new OcspException("OCSP response was not well-formed ASN.1.", ex);
        }
    }

    /// <summary>
    /// Parses and signature-verifies a STORED OCSP response — one lifted out of a container's
    /// <c>xades:EncapsulatedOCSPValue</c> rather than received as the answer to a live request.
    /// </summary>
    // For stored responses. A nonce belongs to a live request/response pair, and a validator
    // reading someone else's container never sent one.
    //
    // The caller has to check which cert the response is about, use CertId on the result.
    public static OcspResponse ParseAndVerify(byte[] responseBytes)
    {
        ArgumentNullException.ThrowIfNull(responseBytes);

        try
        {
            return ParseAndVerifyCore(responseBytes, expectedNonce: null);
        }
        catch (AsnContentException ex)
        {
            throw new OcspException("OCSP response was not well-formed ASN.1.", ex);
        }
    }

    /// <summary>
    /// Verifies that <paramref name="certificate"/> was signed by <paramref name="issuer"/>'s key —
    /// one link, not a chain, and no trust decision of any kind.
    /// </summary>
    /// <returns>
    /// True when the signature verifies, false when it does not, and <b>null when it could not be
    /// checked</b> (an algorithm this library does not implement, or a certificate whose structure
    /// would not parse).
    /// </returns>
    /// <remarks>
    /// The three-way result is not decoration. An earlier two-way version of this method returned
    /// false for "could not check", and the first container it ran against — ecdsa-lt.asice, which
    /// SiVa passes — came back as having an unverifiable OCSP responder, because SK's ESTEID2018 CA
    /// signs with ecdsa-with-SHA512 and the dispatch above did not list it. Collapsing "I do not
    /// know" into "it failed" is precisely the forbidden direction; the algorithm is listed now,
    /// and the shape that produced the bug is gone with it.
    /// <para>
    /// <c>ContainerValidator</c> uses this on an OCSP responder certificate when the container
    /// happens to carry the responder's own issuer. Deliberately not an <c>X509Chain</c> build: a
    /// chain needs a trust anchor, v0.1 has no trusted list, and the platform store would quietly
    /// supply one.
    /// </para>
    /// </remarks>
    internal static bool? VerifyCertificateSignedBy(X509Certificate2 certificate, X509Certificate2 issuer)
    {
        try
        {
            // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
            var reader = new AsnReader(certificate.RawData, AsnEncodingRules.DER).ReadSequence();
            var tbs = reader.ReadEncodedValue().ToArray();
            var algorithmOid = reader.ReadSequence().ReadObjectIdentifier();
            var signature = reader.ReadBitString(out _);

            return VerifyResponderSignature(algorithmOid, tbs, signature, issuer);
        }
        catch (Exception ex) when (ex is AsnContentException or OcspException or NotSupportedException)
        {
            return null;
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    private static OcspResponse ParseAndVerifyCore(byte[] responseBytes, byte[]? expectedNonce)
    {
        var reader = new AsnReader(responseBytes, AsnEncodingRules.DER);
        var ocspResponse = reader.ReadSequence();

        var statusBytes = ocspResponse.ReadEnumeratedBytes();
        var status = statusBytes.Length == 1 ? statusBytes.Span[0] : (byte)255;
        if (status != 0)
        {
            throw new OcspException($"OCSP responder returned a non-successful status: {DescribeResponseStatus(status)}.");
        }

        if (!ocspResponse.HasData)
        {
            throw new OcspException("OCSP responder returned 'successful' but no responseBytes.");
        }

        var responseBytesSeq = ocspResponse.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
        var rb = responseBytesSeq.ReadSequence();
        var responseType = rb.ReadObjectIdentifier();
        if (responseType != OidPkixOcspBasic)
        {
            throw new OcspException($"OCSP response has responseType '{responseType}', not id-pkix-ocsp-basic — cannot parse it.");
        }

        var responseOctets = rb.ReadOctetString();
        var basicReader = new AsnReader(responseOctets, AsnEncodingRules.DER);
        var basicResp = basicReader.ReadSequence(); // BasicOCSPResponse

        // Exact bytes as read, never re-encoded, RFC 6960 signs the encoding as sent.
        var tbsResponseDataBytes = basicResp.ReadEncodedValue().ToArray();

        var sigAlgSeq = basicResp.ReadSequence();
        var sigAlgOid = sigAlgSeq.ReadObjectIdentifier();

        var signatureBits = basicResp.ReadBitString(out _);

        X509Certificate2? responderCertificate = null;
        if (basicResp.HasData)
        {
            var certsTag = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
            if (basicResp.PeekTag() == certsTag)
            {
                var certsSeq = basicResp.ReadSequence(certsTag);
                var certsList = certsSeq.ReadSequence();
                while (certsList.HasData)
                {
                    var certBytes = certsList.ReadEncodedValue();
                    responderCertificate ??= X509CertificateLoader.LoadCertificate(certBytes.Span);
                }
            }
        }

        if (responderCertificate is null)
        {
            throw new OcspException("OCSP response has no embedded responder certificate ('certs' field absent) — cannot verify its signature.");
        }

        var tbs = new AsnReader(tbsResponseDataBytes, AsnEncodingRules.DER).ReadSequence();

        // version [0] EXPLICIT DEFAULT v1, just consume it.
        if (tbs.PeekTag() == new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true))
        {
            tbs.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
        }

        // responderID is [1] Name or [2] KeyHash. Not modeled, just consume it.
        if (tbs.PeekTag().TagValue == 1)
        {
            tbs.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true));
        }
        else
        {
            tbs.ReadOctetString(new Asn1Tag(TagClass.ContextSpecific, 2, isConstructed: false));
        }

        var producedAt = tbs.ReadGeneralizedTime();

        // SEQUENCE OF SingleResponse, there's only one since we only ask about one cert.
        var responses = tbs.ReadSequence();
        var single = responses.ReadSequence();

        // Kept so ContainerValidator can check which cert this answers for. See OcspCertId.
        var certIdSeq = single.ReadSequence();
        var certIdHashAlgorithm = certIdSeq.ReadSequence().ReadObjectIdentifier();
        var certIdIssuerNameHash = certIdSeq.ReadOctetString();
        var certIdIssuerKeyHash = certIdSeq.ReadOctetString();
        var certIdSerial = certIdSeq.ReadInteger();
        var certId = new OcspCertId(
            certIdHashAlgorithm, certIdIssuerNameHash, certIdIssuerKeyHash, certIdSerial);

        // CertStatus ::= CHOICE { good [0] IMPLICIT NULL, revoked [1] IMPLICIT RevokedInfo,
        // unknown [2] IMPLICIT NULL }
        var certStatus = single.PeekTag().TagValue switch
        {
            0 => OcspCertificateStatus.Good,
            1 => OcspCertificateStatus.Revoked,
            2 => OcspCertificateStatus.Unknown,
            var other => throw new OcspException($"OCSP response has an unrecognized CertStatus tag ({other})."),
        };
        single.ReadEncodedValue(); // consume whichever CHOICE it was

        single.ReadGeneralizedTime(); // thisUpdate, not modeled

        // nextUpdate and singleExtensions aren't needed, leave them unread.

        // No expected nonce means a stored response, nothing to check against.
        var nonceMatched = expectedNonce is null;
        var responseExtTag = new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true);
        if (tbs.HasData && tbs.PeekTag() == responseExtTag)
        {
            var extsOuter = tbs.ReadSequence(responseExtTag);
            var exts = extsOuter.ReadSequence();
            while (exts.HasData)
            {
                var extSeq = exts.ReadSequence();
                var extOid = extSeq.ReadObjectIdentifier();
                if (extSeq.PeekTag().TagValue == (int)UniversalTagNumber.Boolean)
                {
                    extSeq.ReadBoolean(); // critical, skip
                }

                var extValue = extSeq.ReadOctetString();
                if (extOid == OidPkixOcspNonce && expectedNonce is not null)
                {
                    var returnedNonce = new AsnReader(extValue, AsnEncodingRules.DER).ReadOctetString();
                    // Byte compare, it's an OCTET STRING. See the class comment.
                    nonceMatched = returnedNonce.AsSpan().SequenceEqual(expectedNonce);
                }
            }
        }

        if (!nonceMatched)
        {
            throw new OcspException("OCSP response did not echo back the request nonce.");
        }

        if (!VerifyResponderSignature(sigAlgOid, tbsResponseDataBytes, signatureBits, responderCertificate))
        {
            throw new OcspException("OCSP responder signature over tbsResponseData does not verify.");
        }

        return new OcspResponse(certStatus, producedAt, responderCertificate, responseBytes)
        {
            CertId = certId,
        };
    }

    private static string? ResolveOcspUri(X509Certificate2 certificate) =>
        certificate.Extensions.OfType<X509AuthorityInformationAccessExtension>()
            .FirstOrDefault()?.EnumerateOcspUris().FirstOrDefault();

    private static byte[] BuildRequest(X509Certificate2 certificate, X509Certificate2 issuer, byte[] nonce)
    {
        // SHA-1 is what RFC 6960 and the responder expect. Goes through OcspCertId so the validator
        // builds the same CertID.
        var certId = OcspCertId.ForCertificate(certificate, issuer, OidSha1);
        var issuerNameHash = certId.IssuerNameHash;
        var issuerKeyHash = certId.IssuerKeyHash;
        var serialBytes = certificate.GetSerialNumber(); // little-endian per .NET convention
        Array.Reverse(serialBytes); // AsnWriter.WriteIntegerUnsigned expects big-endian

        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence()) // OCSPRequest
        {
            using (writer.PushSequence()) // TBSRequest
            {
                using (writer.PushSequence()) // requestList
                {
                    using (writer.PushSequence()) // Request
                    {
                        using (writer.PushSequence()) // CertID
                        {
                            using (writer.PushSequence()) // hashAlgorithm AlgorithmIdentifier
                            {
                                writer.WriteObjectIdentifier(OidSha1);
                                writer.WriteNull();
                            }

                            writer.WriteOctetString(issuerNameHash);
                            writer.WriteOctetString(issuerKeyHash);
                            writer.WriteIntegerUnsigned(serialBytes);
                        }
                    }
                }

                using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 2, isConstructed: true))) // requestExtensions [2] EXPLICIT
                {
                    using (writer.PushSequence()) // Extensions
                    {
                        using (writer.PushSequence()) // Extension (nonce)
                        {
                            writer.WriteObjectIdentifier(OidPkixOcspNonce);
                            // extnValue OCTET STRING containing the DER encoding of the Nonce OCTET STRING
                            var nonceInner = new AsnWriter(AsnEncodingRules.DER);
                            nonceInner.WriteOctetString(nonce);
                            writer.WriteOctetString(nonceInner.Encode());
                        }
                    }
                }
            }
        }

        return writer.Encode();
    }

    private static bool VerifyResponderSignature(
        string signatureAlgorithmOid, byte[] tbsResponseDataBytes, ReadOnlyMemory<byte> signature, X509Certificate2 responderCertificate) =>
        signatureAlgorithmOid switch
        {
            "1.2.840.113549.1.1.11" => VerifyRsa(responderCertificate, tbsResponseDataBytes, signature, HashAlgorithmName.SHA256), // sha256WithRSAEncryption
            "1.2.840.113549.1.1.12" => VerifyRsa(responderCertificate, tbsResponseDataBytes, signature, HashAlgorithmName.SHA384), // sha384WithRSAEncryption
            "1.2.840.113549.1.1.13" => VerifyRsa(responderCertificate, tbsResponseDataBytes, signature, HashAlgorithmName.SHA512), // sha512WithRSAEncryption
            "1.2.840.113549.1.1.5" => VerifyRsa(responderCertificate, tbsResponseDataBytes, signature, HashAlgorithmName.SHA1), // sha1WithRSAEncryption
            "1.2.840.10045.4.3.2" => VerifyEcdsa(responderCertificate, tbsResponseDataBytes, signature, HashAlgorithmName.SHA256), // ecdsa-with-SHA256
            "1.2.840.10045.4.3.3" => VerifyEcdsa(responderCertificate, tbsResponseDataBytes, signature, HashAlgorithmName.SHA384), // ecdsa-with-SHA384
            // ecdsa-with-SHA512, which is what TEST of ESTEID2018 signs with (ecdsa-lt.asice's
            // responder).
            "1.2.840.10045.4.3.4" => VerifyEcdsa(responderCertificate, tbsResponseDataBytes, signature, HashAlgorithmName.SHA512),
            _ => throw new NotSupportedException($"OCSP response signatureAlgorithm '{signatureAlgorithmOid}' is not supported."),
        };

    private static bool VerifyRsa(X509Certificate2 certificate, byte[] data, ReadOnlyMemory<byte> signature, HashAlgorithmName hashAlgorithm)
    {
        using var rsa = certificate.GetRSAPublicKey()
            ?? throw new OcspException($"Responder certificate '{certificate.Subject}' has no RSA public key.");
        return rsa.VerifyData(data, signature.Span, hashAlgorithm, RSASignaturePadding.Pkcs1);
    }

    private static bool VerifyEcdsa(X509Certificate2 certificate, byte[] data, ReadOnlyMemory<byte> signature, HashAlgorithmName hashAlgorithm)
    {
        using var ecdsa = certificate.GetECDsaPublicKey()
            ?? throw new OcspException($"Responder certificate '{certificate.Subject}' has no ECDSA public key.");
        return ecdsa.VerifyData(data, signature.Span, hashAlgorithm, DSASignatureFormat.Rfc3279DerSequence);
    }

    private static string DescribeResponseStatus(byte status) => status switch
    {
        1 => "malformedRequest",
        2 => "internalError",
        3 => "tryLater",
        5 => "sigRequired",
        6 => "unauthorized",
        _ => $"unknown({status})",
    };
}
