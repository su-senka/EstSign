using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;

namespace EstSign.SmartId;

/// <summary>
/// Smart-ID RP API v3 client: certificate fetch, signature session, long polling, verification
/// code.
/// </summary>
// Smart-ID RP API v3 client, checked against https://sid.demo.sk.ee/smart-id-rp/v3.
//
// 1. Works on a document number, not a semantics identifier. All three v3 routes that take an
// identifier (.../certificate-choice/notification/etsi/{id}, .../signature/notification/etsi/{id},
// .../signature/device-link/etsi/{id}) 404 on the demo, for both of SK's test account tables. The
// device-link flow gets to a session but never got past PROTOCOL_FAILURE, and SK's authCode
// examples contradict themselves (the HMAC input in each example is a copy of its expected output).
// What works: .../signature/certificate/{document-number} and
// .../signature/notification/document/{document-number}, with SK's test identifiers used directly
// as document numbers.
//
// So a new user with no document number on file can't be onboarded with this yet, that needs the
// device-link certificate choice.
//
// 2. Signing is RSA only, per the OpenAPI enum (rsassa-pss | sha{256,384,512}WithRSAEncryption) and
// the demo cert. We sign PKCS#1 v1.5 like the rest of the library. A non-RSA cert throws
// NotSupportedException, same as SignatureAlgorithmSelection.
//
// 3. The signing verification code comes back from the server (vc.value), it isn't computed here.
// That's the opposite of Mobile-ID and of Smart-ID authentication. We just pass it to the
// verificationCode callback.
//
// 4. interactions is required and is base64 of a JSON array, not a plain string. We send one
// displayTextAndPIN entry, truncated to displayText60's limit.
//
// SignDigestAsync verifies the returned signature against the cert before returning it and throws
// SmartIdSignatureForgedException if it doesn't verify. FinalizeAsync checks again anyway.
public sealed class SmartIdClient
{
    /// <summary>SK's Smart-ID demo RP API v3. Production needs an SK contract.</summary>
    public const string DemoBaseUrl = "https://sid.demo.sk.ee/smart-id-rp/v3/";

    /// <summary>SK's published demo relying-party UUID — public, not a secret.</summary>
    public const string DemoRelyingPartyUuid = "00000000-0000-4000-8000-000000000000";

    /// <summary>SK's published demo relying-party name.</summary>
    public const string DemoRelyingPartyName = "DEMO";

    /// <summary>SK's published demo test document number — works directly, no cert-choice needed. See the class remarks.</summary>
    public const string DemoTestDocumentNumber = "PNOEE-40404040009-MOCK-Q";

    private const string CertificateLevel = "QUALIFIED";
    private const string SignatureProtocol = "RAW_DIGEST_SIGNATURE";

    // Must match Core's XadesConstants.Algorithms, which is internal. Mapped to the RP API's
    // signatureAlgorithm names.
    private const string XadesSha256 = "http://www.w3.org/2001/04/xmlenc#sha256";
    private const string XadesSha384 = "http://www.w3.org/2001/04/xmldsig-more#sha384";
    private const string XadesSha512 = "http://www.w3.org/2001/04/xmlenc#sha512";

    private readonly HttpClient _httpClient;
    private readonly string _baseUrl;
    private readonly string _relyingPartyUuid;
    private readonly string _relyingPartyName;

    /// <param name="httpClient">Injected, never created here.</param>
    /// <param name="options">Relying-party credentials and base URL; demo values by default.</param>
    public SmartIdClient(HttpClient httpClient, SmartIdOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(httpClient);
        _httpClient = httpClient;
        _baseUrl = (options?.BaseUrl ?? DemoBaseUrl).TrimEnd('/') + "/";
        _relyingPartyUuid = options?.RelyingPartyUuid ?? DemoRelyingPartyUuid;
        _relyingPartyName = options?.RelyingPartyName ?? DemoRelyingPartyName;
    }

    /// <summary>
    /// Fetches the certificate for a document number — the certificate goes into
    /// <c>ds:KeyInfo</c> and <c>xades:SigningCertificate</c>, both of which the signature itself
    /// then covers, so this must happen BEFORE <c>SignatureBuilder.Prepare</c>.
    /// </summary>
    /// <param name="documentNumber">
    /// e.g. <see cref="DemoTestDocumentNumber"/> for a demo account. See the class remarks for why
    /// this takes a document number rather than resolving a semantics identifier in v0.1.
    /// </param>
    /// <exception cref="SmartIdDocumentUnusableException">The document/account cannot be used right now.</exception>
    /// <exception cref="SmartIdProtocolException">The response could not be parsed or understood.</exception>
    /// <param name="cancellationToken">Cancels the HTTP call.</param>
    public async Task<X509Certificate2> GetSignerCertificateAsync(
        string documentNumber,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(documentNumber);

        var requestBody = new CertificateRequestBody(_relyingPartyUuid, _relyingPartyName, CertificateLevel);
        var responseBody = await PostAsync(
            $"signature/certificate/{documentNumber}",
            JsonSerializer.Serialize(requestBody, SmartIdJsonContext.Default.CertificateRequestBody),
            SmartIdJsonContext.Default.CertificateResponseBody,
            cancellationToken).ConfigureAwait(false);

        if (responseBody.State != "OK")
        {
            throw new SmartIdDocumentUnusableException(
                $"Smart-ID certificate fetch for document number '{documentNumber}' returned state " +
                $"'{responseBody.State}', not OK.");
        }

        if (responseBody.Cert is null)
        {
            throw new SmartIdProtocolException(
                $"Smart-ID certificate fetch for document number '{documentNumber}' returned state OK but no cert.");
        }

        return X509CertificateLoader.LoadCertificate(Convert.FromBase64String(responseBody.Cert.Value));
    }

    /// <summary>
    /// Signature session plus long polling, returning the raw signature value. Every non-OK end
    /// result maps to its own exception type.
    /// </summary>
    /// <param name="documentNumber">The same document number passed to
    /// <see cref="GetSignerCertificateAsync"/>.</param>
    /// <param name="certificate">From <see cref="GetSignerCertificateAsync"/> — verifies the
    /// returned signature.</param>
    /// <param name="digest">The bytes to sign — already hashed.</param>
    /// <param name="digestAlgorithm">A digest algorithm URI from
    /// <c>XadesConstants.Algorithms</c>.</param>
    /// <param name="verificationCode">
    /// Out-of-band: show this to the user so they can check it against their phone before
    /// approving. Reported as the server sends it, not computed here.
    /// </param>
    /// <param name="displayText">Shown to the user in the Smart-ID app's consent screen. Truncated
    /// to 60 characters.</param>
    /// <param name="cancellationToken">Cancels polling; the session itself keeps running at
    /// SK.</param>
    /// <exception cref="SmartIdUserRefusedException">The user declined.</exception>
    /// <exception cref="SmartIdTimeoutException">The user did not respond in time.</exception>
    /// <exception cref="SmartIdWrongVerificationCodeException">The user picked the wrong
    /// verification code.</exception>
    /// <exception cref="SmartIdDocumentUnusableException">The account cannot be used right
    /// now.</exception>
    /// <exception cref="SmartIdSessionFailedException">Any other non-OK end result.</exception>
    /// <exception cref="SmartIdSignatureForgedException">
    /// The session reported OK but the signature does not verify against
    /// <paramref name="certificate"/>.
    /// </exception>
    /// <exception cref="SmartIdProtocolException">The response could not be parsed or
    /// understood.</exception>
    public async Task<byte[]> SignDigestAsync(
        string documentNumber,
        X509Certificate2 certificate,
        byte[] digest,
        string digestAlgorithm,
        IProgress<string>? verificationCode = null,
        string displayText = "Sign document",
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(documentNumber);
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(digest);
        ArgumentNullException.ThrowIfNull(digestAlgorithm);

        var (signatureAlgorithm, hashAlgorithmName) = MapDigestAlgorithm(digestAlgorithm);

        var interactions = JsonSerializer.SerializeToUtf8Bytes(
            new[] { new InteractionBody("displayTextAndPIN", Truncate(displayText, 60)) },
            SmartIdJsonContext.Default.InteractionBodyArray);
        var interactionsBase64 = Convert.ToBase64String(interactions);

        var requestBody = new SignatureRequestBody(
            _relyingPartyUuid,
            _relyingPartyName,
            CertificateLevel,
            SignatureProtocol,
            new SignatureProtocolParametersBody(Convert.ToBase64String(digest), signatureAlgorithm),
            interactionsBase64);

        var sessionResponse = await PostAsync(
            $"signature/notification/document/{documentNumber}",
            JsonSerializer.Serialize(requestBody, SmartIdJsonContext.Default.SignatureRequestBody),
            SmartIdJsonContext.Default.SignatureResponseBody,
            cancellationToken).ConfigureAwait(false);

        if (sessionResponse.Vc is not null)
        {
            verificationCode?.Report(sessionResponse.Vc.Value);
        }

        var status = await PollSessionAsync(sessionResponse.SessionId, cancellationToken).ConfigureAwait(false);

        var endResult = status.Result?.EndResult
            ?? throw new SmartIdProtocolException("Smart-ID session completed but reported no result.endResult.");

        if (endResult != "OK")
        {
            throw MapEndResultToException(endResult);
        }

        if (status.Signature is null)
        {
            throw new SmartIdProtocolException("Smart-ID session reported endResult OK but no signature.");
        }

        var signatureValue = Convert.FromBase64String(status.Signature.Value);

        using var rsa = certificate.GetRSAPublicKey()
            ?? throw new NotSupportedException(
                $"Certificate '{certificate.Subject}' has no RSA public key — Smart-ID signing is RSA-only. See the class remarks.");

        if (!rsa.VerifyHash(digest, signatureValue, hashAlgorithmName, RSASignaturePadding.Pkcs1))
        {
            throw new SmartIdSignatureForgedException(
                "The signature returned by the Smart-ID session does not verify against the certificate " +
                "from the same flow.");
        }

        return signatureValue;
    }

    private async Task<SessionStatusBody> PollSessionAsync(string sessionId, CancellationToken cancellationToken)
    {
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();

            using var httpRequest = new HttpRequestMessage(HttpMethod.Get, $"{_baseUrl}session/{sessionId}?timeoutMs=10000");
            using var httpResponse = await _httpClient.SendAsync(httpRequest, cancellationToken).ConfigureAwait(false);
            var body = await httpResponse.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);

            SessionStatusBody status;
            try
            {
                status = JsonSerializer.Deserialize(body, SmartIdJsonContext.Default.SessionStatusBody)
                    ?? throw new SmartIdProtocolException("Smart-ID session status response was empty.");
            }
            catch (JsonException ex)
            {
                throw new SmartIdProtocolException(
                    $"Smart-ID session status response was not valid JSON (HTTP {(int)httpResponse.StatusCode}).", ex);
            }

            if (status.State == "COMPLETE")
            {
                return status;
            }
        }
    }

    private async Task<TResponse> PostAsync<TResponse>(
        string relativePath, string requestJson, JsonTypeInfo<TResponse> responseTypeInfo, CancellationToken cancellationToken)
    {
        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, _baseUrl + relativePath)
        {
            Content = new StringContent(requestJson, Encoding.UTF8, "application/json"),
        };

        using var httpResponse = await _httpClient.SendAsync(httpRequest, cancellationToken).ConfigureAwait(false);
        var body = await httpResponse.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);

        try
        {
            return JsonSerializer.Deserialize(body, responseTypeInfo)
                ?? throw new SmartIdProtocolException(
                    $"Smart-ID response body was empty (HTTP {(int)httpResponse.StatusCode}).");
        }
        catch (JsonException ex)
        {
            throw new SmartIdProtocolException(
                $"Smart-ID response body was not valid JSON (HTTP {(int)httpResponse.StatusCode}): {Truncate(body, 500)}", ex);
        }
    }

    private static (string SignatureAlgorithm, HashAlgorithmName HashAlgorithmName) MapDigestAlgorithm(string digestAlgorithmUri) =>
        digestAlgorithmUri switch
        {
            XadesSha256 => ("sha256WithRSAEncryption", HashAlgorithmName.SHA256),
            XadesSha384 => ("sha384WithRSAEncryption", HashAlgorithmName.SHA384),
            XadesSha512 => ("sha512WithRSAEncryption", HashAlgorithmName.SHA512),
            _ => throw new NotSupportedException($"Digest algorithm '{digestAlgorithmUri}' is not supported by Smart-ID."),
        };

    private static SmartIdException MapEndResultToException(string endResult) => endResult switch
    {
        "USER_REFUSED" or "USER_REFUSED_INTERACTION" or "USER_REFUSED_CERT_CHOICE" =>
            new SmartIdUserRefusedException($"The user declined the Smart-ID request ({endResult})."),
        "TIMEOUT" =>
            new SmartIdTimeoutException("The user did not respond to the Smart-ID request in time."),
        "WRONG_VC" =>
            new SmartIdWrongVerificationCodeException("The user selected the wrong verification code."),
        "DOCUMENT_UNUSABLE" =>
            new SmartIdDocumentUnusableException("The Smart-ID account cannot be used right now."),
        _ =>
            new SmartIdSessionFailedException(endResult, $"Smart-ID session ended with '{endResult}', not OK."),
    };

    private static string Truncate(string value, int maxLength) =>
        value.Length <= maxLength ? value : value[..maxLength];
}

/// <summary>Relying-party credentials and endpoint for <see cref="SmartIdClient"/>.</summary>
/// <param name="BaseUrl">Defaults to <see cref="SmartIdClient.DemoBaseUrl"/>.</param>
/// <param name="RelyingPartyUuid">Defaults to SK's published demo UUID.</param>
/// <param name="RelyingPartyName">Defaults to SK's published demo name.</param>
public sealed record SmartIdOptions(
    string? BaseUrl = null,
    string? RelyingPartyUuid = null,
    string? RelyingPartyName = null);
