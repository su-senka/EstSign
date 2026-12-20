using System.Formats.Asn1;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;

namespace EstSign.MobileId;

/// <summary>
/// Mobile-ID REST client: certificate query, signature session, polling.
/// </summary>
// Mobile-ID REST client, per SK's README (https://github.com/SK-EID/MID) and checked against the
// demo service.
//
// Demo:
//   base    https://tsp.demo.sk.ee/mid-api
//   RP      00000000-0000-0000-0000-000000000000 / DEMO
//   test    +37269930366 / 51307149560
//
//   POST /certificate  { relyingPartyUUID, relyingPartyName, phoneNumber, nationalIdentityNumber }
//                   -> { result: "OK", cert: <base64 DER> }
//   POST /signature    { ...same four..., hash, hashType: "SHA256", language: "ENG",
//                        displayText, displayTextFormat: "GSM-7" }
//                   -> { sessionID }
//   GET  /signature/session/{sessionID}?timeoutMs=10000
//                   -> { state: "RUNNING"|"COMPLETE", result, signature: { algorithm, value } }
//
// The demo SIM has an EC (P-256) key. signature.value is 64 bytes of raw r||s, which is what XAdES
// wants. The cert has an AIA OCSP URI that answers, so the demo signs up to LT.
//
// Unlike Smart-ID signing, the verification code isn't returned by the server, the RP computes it
// from the hash: "6 bits from the beginning of hash and 7 bits from the end of hash ... transformed
// into decimal number". SK's test vector (2f665f6a6999e0ef0752e00ec9f453adf59d8cb6 -> 1462) is in
// MobileIdVerificationCodeTests.
//
// From the README:
//   hashType      SHA256 | SHA384 | SHA512, same mapping as SmartIdClient.
//   language      EST | ENG | RUS | LIT. A mismatch with the phone's country becomes ENG.
//   displayText   100 chars in GSM-7, 50 in UCS-2. We truncate instead of letting MID reject it.
//   timeoutMs     1000..60000 on the poll, we send 10000.
//   signature.algorithm  SHA{256,384,512}With{EC,RSA}Encryption.
public sealed class MobileIdClient
{
    /// <summary>SK's Mobile-ID demo REST base URL.</summary>
    public const string DemoBaseUrl = "https://tsp.demo.sk.ee/mid-api";

    /// <summary>SK's published demo relying-party UUID — public, not a secret.</summary>
    public const string DemoRelyingPartyUuid = "00000000-0000-0000-0000-000000000000";

    /// <summary>SK's published demo relying-party name.</summary>
    public const string DemoRelyingPartyName = "DEMO";

    /// <summary>
    /// SK's published EE test phone number for automated DEMO testing — the documented "OK"
    /// success case, which auto-signs without a human touching a phone.
    /// </summary>
    public const string DemoTestPhoneNumber = "+37269930366";

    /// <summary>The national identity number paired with <see cref="DemoTestPhoneNumber"/>.</summary>
    public const string DemoTestNationalIdentityNumber = "51307149560";

    /// <summary>Characters of <c>displayText</c> MID accepts in the default GSM-7 format.</summary>
    internal const int DisplayTextMaxLength = 100;

    // Spelled out because Core's XadesConstants is internal. Same as SmartIdClient.
    private const string XadesSha256 = "http://www.w3.org/2001/04/xmlenc#sha256";
    private const string XadesSha384 = "http://www.w3.org/2001/04/xmldsig-more#sha384";
    private const string XadesSha512 = "http://www.w3.org/2001/04/xmlenc#sha512";

    // SK allows 1000..60000. HttpClient.Timeout is the caller's and needs to be above this.
    private const int PollTimeoutMs = 10000;

    private readonly HttpClient _httpClient;
    private readonly MobileIdOptions _options;
    private readonly string _baseUrl;

    /// <param name="httpClient">Injected so tests can replay recorded responses.</param>
    /// <param name="options">Endpoint and relying-party settings; defaults to SK's demo values.</param>
    public MobileIdClient(HttpClient httpClient, MobileIdOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(httpClient);

        _httpClient = httpClient;
        _options = options ?? MobileIdOptions.Demo;
        _baseUrl = _options.BaseUrl.TrimEnd('/');
    }

    /// <summary>
    /// Fetches the signer certificate for a phone number / national identity number pair
    /// (<c>POST /certificate</c>). The certificate must be known before
    /// <c>SignatureBuilder.Prepare</c> runs — the signature covers it.
    /// </summary>
    /// <exception cref="MobileIdAccountUnusableException">Not a Mobile-ID user, or not active.</exception>
    /// <exception cref="MobileIdProtocolException">The response did not match a documented shape.</exception>
    public async Task<X509Certificate2> GetSignerCertificateAsync(
        string phoneNumber,
        string nationalIdentityNumber,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(phoneNumber);
        ArgumentNullException.ThrowIfNull(nationalIdentityNumber);

        var request = new CertificateRequestBody(
            _options.RelyingPartyUuid, _options.RelyingPartyName, phoneNumber, nationalIdentityNumber);

        var response = await PostAsync(
            "/certificate",
            JsonSerializer.Serialize(request, MobileIdJsonContext.Default.CertificateRequestBody),
            MobileIdJsonContext.Default.CertificateResponseBody,
            cancellationToken).ConfigureAwait(false);

        // No Mobile-ID is 200 with result NOT_FOUND, so only the result field decides.
        switch (response.Result)
        {
            case "OK":
                break;
            case "NOT_FOUND" or "NOT_ACTIVE":
                throw new MobileIdAccountUnusableException(
                    $"Mobile-ID has no usable certificate for this phone number / national identity " +
                    $"number pair (result '{response.Result}').");
            default:
                throw new MobileIdProtocolException(
                    $"Mobile-ID certificate request returned result '{response.Result ?? "(none)"}', " +
                    "which is not a documented value.");
        }

        if (string.IsNullOrEmpty(response.Cert))
        {
            throw new MobileIdProtocolException(
                "Mobile-ID certificate request returned result OK but no certificate.");
        }

        try
        {
            return X509CertificateLoader.LoadCertificate(Convert.FromBase64String(response.Cert));
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException)
        {
            throw new MobileIdProtocolException("Mobile-ID returned a certificate that could not be parsed.", ex);
        }
    }

    /// <summary>
    /// Opens a signature session for <paramref name="digest"/> and long-polls until it resolves,
    /// returning the raw signature value. Verifies the returned signature against
    /// <paramref name="certificate"/> before handing it back.
    /// </summary>
    /// <param name="phoneNumber">The signer's phone number, with country code.</param>
    /// <param name="nationalIdentityNumber">The national identity number paired with it.</param>
    /// <param name="certificate">From <see cref="GetSignerCertificateAsync"/> — verifies the result.</param>
    /// <param name="digest">The bytes to sign — already hashed.</param>
    /// <param name="digestAlgorithm">
    /// A XAdES digest-method URI, as <c>IDigestSigner.SignDigestAsync</c> supplies it. Mapped to
    /// MID's own <c>hashType</c> enum (SHA256/SHA384/SHA512) by the same table
    /// <c>SmartIdClient</c> uses for the same three URIs.
    /// </param>
    /// <param name="verificationCode">
    /// Receives the verification code this client COMPUTES from the digest (see the class
    /// remarks), so the caller can show it to the user before they approve on the phone.
    /// </param>
    /// <param name="displayText">Shown on the phone while the user approves. Truncated to 100 characters.</param>
    /// <param name="cancellationToken">Cancels polling; the session itself keeps running at SK.</param>
    /// <exception cref="MobileIdUserCancelledException">The user declined on their phone.</exception>
    /// <exception cref="MobileIdTimeoutException">The user did not respond in time.</exception>
    /// <exception cref="MobileIdDeliveryException">The phone or SIM could not be reached.</exception>
    /// <exception cref="MobileIdSignatureForgedException">The returned signature does not verify.</exception>
    public async Task<byte[]> SignDigestAsync(
        string phoneNumber,
        string nationalIdentityNumber,
        X509Certificate2 certificate,
        byte[] digest,
        string digestAlgorithm,
        IProgress<string>? verificationCode = null,
        string displayText = "Sign document",
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(phoneNumber);
        ArgumentNullException.ThrowIfNull(nationalIdentityNumber);
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(digest);
        ArgumentNullException.ThrowIfNull(digestAlgorithm);
        ArgumentNullException.ThrowIfNull(displayText);

        var (hashType, hashAlgorithmName) = MapDigestAlgorithm(digestAlgorithm);

        // Before the session opens, the phone rings as soon as MID accepts the request.
        verificationCode?.Report(CalculateVerificationCode(digest));

        var request = new SignatureRequestBody(
            _options.RelyingPartyUuid,
            _options.RelyingPartyName,
            phoneNumber,
            nationalIdentityNumber,
            Convert.ToBase64String(digest),
            hashType,
            _options.Language,
            Truncate(displayText, DisplayTextMaxLength),
            DisplayTextFormat);

        var session = await PostAsync(
            "/signature",
            JsonSerializer.Serialize(request, MobileIdJsonContext.Default.SignatureRequestBody),
            MobileIdJsonContext.Default.SignatureResponseBody,
            cancellationToken).ConfigureAwait(false);

        if (string.IsNullOrEmpty(session.SessionId))
        {
            throw new MobileIdProtocolException("Mobile-ID signature request returned no sessionID.");
        }

        var status = await PollSessionAsync(session.SessionId, cancellationToken).ConfigureAwait(false);

        if (status.Result != "OK")
        {
            throw MapSessionResultToException(status.Result);
        }

        if (status.Signature is null)
        {
            throw new MobileIdProtocolException("Mobile-ID session reported result OK but no signature.");
        }

        byte[] signatureValue;
        try
        {
            signatureValue = Convert.FromBase64String(status.Signature.Value);
        }
        catch (FormatException ex)
        {
            throw new MobileIdProtocolException("Mobile-ID returned a signature value that is not base64.", ex);
        }

        return VerifyAndNormalize(certificate, digest, hashAlgorithmName, signatureValue);
    }

    /// <summary>
    /// The verification code shown to the user, derived from <paramref name="digest"/>.
    /// </summary>
    /// <remarks>
    /// SK's published algorithm, verbatim: "6 bits from the beginning of hash and 7 bits from the
    /// end of hash are taken. The resulting 13 bits are transformed into decimal number." That is
    /// 0000–8192, always four digits. This is NOT a server-supplied value for Mobile-ID — see the
    /// class remarks, and see SmartIdClient for the service where it is.
    /// </remarks>
    public static string CalculateVerificationCode(byte[] digest)
    {
        ArgumentNullException.ThrowIfNull(digest);
        if (digest.Length == 0)
        {
            throw new ArgumentException("A verification code cannot be derived from an empty digest.", nameof(digest));
        }

        // High 6 bits of the first byte above the low 7 bits of the last. SK's test vector is what
        // says it's the high 6, not the low 6.
        var code = ((digest[0] & 0xFC) << 5) | (digest[^1] & 0x7F);
        return code.ToString("D4", CultureInfo.InvariantCulture);
    }

    // GSM-7 is MID's default. UCS-2 would need a different limit too, so it's not a simple flag.
    // Not configurable for now.
    private const string DisplayTextFormat = "GSM-7";

    private async Task<SessionStatusBody> PollSessionAsync(string sessionId, CancellationToken cancellationToken)
    {
        // Long polling, MID holds the request for timeoutMs, so no delay between iterations.
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var status = await GetAsync(
                $"/signature/session/{Uri.EscapeDataString(sessionId)}?timeoutMs={PollTimeoutMs}",
                MobileIdJsonContext.Default.SessionStatusBody,
                cancellationToken).ConfigureAwait(false);

            switch (status.State)
            {
                case "COMPLETE":
                    return status;
                case "RUNNING":
                    continue;
                default:
                    throw new MobileIdProtocolException(
                        $"Mobile-ID session state '{status.State ?? "(none)"}' is not a documented value " +
                        "(RUNNING or COMPLETE).");
            }
        }
    }

    // The demo returns raw r||s, so the normal path is a pass-through. A DER signature is still
    // valid, so convert it here instead of letting it fail validation somewhere less obvious later.
    private static byte[] VerifyAndNormalize(
        X509Certificate2 certificate, byte[] digest, HashAlgorithmName hashAlgorithm, byte[] signatureValue)
    {
        using var ecdsa = certificate.GetECDsaPublicKey();
        if (ecdsa is not null)
        {
            if (ecdsa.VerifyHash(digest, signatureValue))
            {
                return signatureValue;
            }

            if (ecdsa.VerifyHash(digest, signatureValue, DSASignatureFormat.Rfc3279DerSequence))
            {
                return ConvertDerToRawSignature(signatureValue, ecdsa.KeySize);
            }

            throw new MobileIdSignatureForgedException(
                "The signature returned by the Mobile-ID session does not verify against the " +
                "certificate from the same flow (tried both raw r‖s and DER encodings).");
        }

        using var rsa = certificate.GetRSAPublicKey()
            ?? throw new NotSupportedException(
                $"Certificate '{certificate.Subject}' has neither an ECDSA nor an RSA public key.");

        if (!rsa.VerifyHash(digest, signatureValue, hashAlgorithm, RSASignaturePadding.Pkcs1))
        {
            throw new MobileIdSignatureForgedException(
                "The signature returned by the Mobile-ID session does not verify against the " +
                "certificate from the same flow.");
        }

        return signatureValue;
    }

    // DER SEQUENCE { r, s } to fixed-width r||s, each half padded to key size / 2.
    private static byte[] ConvertDerToRawSignature(byte[] derSignature, int keySizeBits)
    {
        var fieldSize = (keySizeBits + 7) / 8;
        var raw = new byte[fieldSize * 2];

        var reader = new AsnReader(derSignature, AsnEncodingRules.DER).ReadSequence();
        WriteBigEndian(reader.ReadInteger(), raw.AsSpan(0, fieldSize));
        WriteBigEndian(reader.ReadInteger(), raw.AsSpan(fieldSize, fieldSize));
        return raw;

        static void WriteBigEndian(BigInteger value, Span<byte> destination)
        {
            var bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
            if (bytes.Length > destination.Length)
            {
                throw new MobileIdProtocolException(
                    "Mobile-ID returned a DER signature whose components do not fit the certificate's key size.");
            }

            bytes.CopyTo(destination[(destination.Length - bytes.Length)..]);
        }
    }

    private async Task<TResponse> PostAsync<TResponse>(
        string relativePath, string requestJson, JsonTypeInfo<TResponse> responseTypeInfo, CancellationToken cancellationToken)
    {
        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, _baseUrl + relativePath)
        {
            Content = new StringContent(requestJson, Encoding.UTF8, "application/json"),
        };

        return await SendAsync(httpRequest, responseTypeInfo, cancellationToken).ConfigureAwait(false);
    }

    private async Task<TResponse> GetAsync<TResponse>(
        string relativePath, JsonTypeInfo<TResponse> responseTypeInfo, CancellationToken cancellationToken)
    {
        using var httpRequest = new HttpRequestMessage(HttpMethod.Get, _baseUrl + relativePath);
        return await SendAsync(httpRequest, responseTypeInfo, cancellationToken).ConfigureAwait(false);
    }

    private async Task<TResponse> SendAsync<TResponse>(
        HttpRequestMessage httpRequest, JsonTypeInfo<TResponse> responseTypeInfo, CancellationToken cancellationToken)
    {
        using var httpResponse = await _httpClient.SendAsync(httpRequest, cancellationToken).ConfigureAwait(false);
        var body = await httpResponse.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);

        // Status code first and separately. A 401 RP and a cancelled signature are different
        // problems.
        if (!httpResponse.IsSuccessStatusCode)
        {
            throw MapHttpFailureToException((int)httpResponse.StatusCode, body);
        }

        try
        {
            return JsonSerializer.Deserialize(body, responseTypeInfo)
                ?? throw new MobileIdProtocolException("Mobile-ID returned an empty response body.");
        }
        catch (JsonException ex)
        {
            throw new MobileIdProtocolException(
                $"Mobile-ID response body was not valid JSON: {Truncate(body, 500)}", ex);
        }
    }

    private static MobileIdException MapHttpFailureToException(int statusCode, string body) => statusCode switch
    {
        401 => new MobileIdRelyingPartyNotAuthorizedException(
            "Mobile-ID rejected the relying-party credentials or the source IP address (HTTP 401). " +
            "Demo credentials only work against the demo endpoint; production needs an SK contract."),
        _ => new MobileIdRequestFailedException(
            statusCode,
            $"Mobile-ID returned HTTP {statusCode}: {Truncate(body, 500)}"),
    };

    private static (string HashType, HashAlgorithmName HashAlgorithmName) MapDigestAlgorithm(string digestAlgorithmUri) =>
        digestAlgorithmUri switch
        {
            XadesSha256 => ("SHA256", HashAlgorithmName.SHA256),
            XadesSha384 => ("SHA384", HashAlgorithmName.SHA384),
            XadesSha512 => ("SHA512", HashAlgorithmName.SHA512),
            _ => throw new NotSupportedException($"Digest algorithm '{digestAlgorithmUri}' is not supported by Mobile-ID."),
        };

    // Every documented result has its own type. The default is only for results SK adds later, and
    // it keeps the raw value.
    private static MobileIdException MapSessionResultToException(string? result) => result switch
    {
        "USER_CANCELLED" =>
            new MobileIdUserCancelledException("The user cancelled the Mobile-ID signing request on their phone."),
        "TIMEOUT" =>
            new MobileIdTimeoutException(
                "The user did not confirm or refuse the Mobile-ID request within the service's time limit."),
        "NOT_MID_CLIENT" =>
            new MobileIdAccountUnusableException(
                "The user has no active Mobile-ID certificates and is not a Mobile-ID client (NOT_MID_CLIENT)."),
        "SIGNATURE_HASH_MISMATCH" =>
            new MobileIdSignatureHashMismatchException(
                "The hash the SIM signed is not the hash that was sent (SIGNATURE_HASH_MISMATCH) — the SIM's " +
                "configuration differs from the service provider's settings."),
        "PHONE_ABSENT" =>
            new MobileIdDeliveryException(result, "The phone is not reachable on the mobile network (PHONE_ABSENT)."),
        "DELIVERY_ERROR" =>
            new MobileIdDeliveryException(result, "The Mobile-ID request could not be delivered to the SIM (DELIVERY_ERROR)."),
        "SIM_ERROR" =>
            new MobileIdDeliveryException(result, "The SIM returned an invalid response (SIM_ERROR)."),
        null =>
            new MobileIdProtocolException("Mobile-ID session completed but reported no result."),
        _ =>
            new MobileIdSessionFailedException(result, $"Mobile-ID session ended with result '{result}', not OK."),
    };

    private static string Truncate(string value, int maxLength) =>
        value.Length <= maxLength ? value : value[..maxLength];
}

/// <summary>Endpoint and relying-party settings for <see cref="MobileIdClient"/>.</summary>
/// <param name="BaseUrl">MID REST base URL.</param>
/// <param name="RelyingPartyUuid">Relying-party UUID issued by SK (the demo one is public).</param>
/// <param name="RelyingPartyName">Relying-party name issued by SK.</param>
/// <param name="Language">
/// Language for the text shown on the phone: MID's own enum, <c>EST</c>, <c>ENG</c>, <c>RUS</c> or
/// <c>LIT</c>. Not validated here on purpose — SK's documented behaviour for a language that does
/// not match the phone's country code is to correct it to ENG silently, not to reject the request,
/// so a client-side check would be stricter than the service without being more correct.
/// </param>
public sealed record MobileIdOptions(
    string BaseUrl,
    string RelyingPartyUuid,
    string RelyingPartyName,
    string Language = "ENG")
{
    /// <summary>SK's demo environment.</summary>
    public static MobileIdOptions Demo { get; } = new(
        MobileIdClient.DemoBaseUrl,
        MobileIdClient.DemoRelyingPartyUuid,
        MobileIdClient.DemoRelyingPartyName);
}
