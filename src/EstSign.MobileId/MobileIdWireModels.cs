using System.Text.Json.Serialization;

namespace EstSign.MobileId;

// MID REST shapes, as the demo service sends them, checked against SK's README
// (https://github.com/SK-EID/MID).
//
// Errors per SK: 400 ("Required {parameterName} is missing"), 401
// ("Failed to authorize user"), 404 ("SessionID not found", sessions expire after ~5 min), 405 and
// 500, each with a plain `error` string.

internal sealed record CertificateRequestBody(
    [property: JsonPropertyName("relyingPartyUUID")] string RelyingPartyUuid,
    [property: JsonPropertyName("relyingPartyName")] string RelyingPartyName,
    [property: JsonPropertyName("phoneNumber")] string PhoneNumber,
    [property: JsonPropertyName("nationalIdentityNumber")] string NationalIdentityNumber);

/// <summary>
/// <c>POST /certificate</c>. Note the HTTP status is 200 even when the person is not a Mobile-ID
/// user at all — the verdict is in <c>result</c>, never in the status code.
/// </summary>
internal sealed record CertificateResponseBody(
    [property: JsonPropertyName("result")] string? Result,
    [property: JsonPropertyName("cert")] string? Cert,
    [property: JsonPropertyName("error")] string? Error);

internal sealed record SignatureRequestBody(
    [property: JsonPropertyName("relyingPartyUUID")] string RelyingPartyUuid,
    [property: JsonPropertyName("relyingPartyName")] string RelyingPartyName,
    [property: JsonPropertyName("phoneNumber")] string PhoneNumber,
    [property: JsonPropertyName("nationalIdentityNumber")] string NationalIdentityNumber,
    [property: JsonPropertyName("hash")] string Hash,
    [property: JsonPropertyName("hashType")] string HashType,
    [property: JsonPropertyName("language")] string Language,
    [property: JsonPropertyName("displayText")] string DisplayText,
    [property: JsonPropertyName("displayTextFormat")] string DisplayTextFormat);

internal sealed record SignatureResponseBody(
    [property: JsonPropertyName("sessionID")] string? SessionId,
    [property: JsonPropertyName("error")] string? Error);

/// <summary>
/// <c>GET /signature/session/{sessionID}</c>. A <c>RUNNING</c> response carries only
/// <c>state</c>; everything else appears once the state is <c>COMPLETE</c>.
/// </summary>
internal sealed record SessionStatusBody(
    [property: JsonPropertyName("state")] string? State,
    [property: JsonPropertyName("result")] string? Result,
    [property: JsonPropertyName("signature")] SessionSignatureBody? Signature,
    [property: JsonPropertyName("cert")] string? Cert,
    [property: JsonPropertyName("time")] string? Time,
    [property: JsonPropertyName("traceId")] string? TraceId,
    [property: JsonPropertyName("error")] string? Error);

/// <param name="Value">Base64. For an EC key this is raw <c>r‖s</c> — 64 bytes on P-256.</param>
/// <param name="Algorithm">
/// One of SK's six: <c>SHA{256,384,512}With{EC,RSA}Encryption</c>. SK's demo test number answers
/// <c>SHA256WithECEncryption</c>.
/// </param>
internal sealed record SessionSignatureBody(
    [property: JsonPropertyName("value")] string Value,
    [property: JsonPropertyName("algorithm")] string? Algorithm);

[JsonSerializable(typeof(CertificateRequestBody))]
[JsonSerializable(typeof(CertificateResponseBody))]
[JsonSerializable(typeof(SignatureRequestBody))]
[JsonSerializable(typeof(SignatureResponseBody))]
[JsonSerializable(typeof(SessionStatusBody))]
internal sealed partial class MobileIdJsonContext : JsonSerializerContext
{
}
