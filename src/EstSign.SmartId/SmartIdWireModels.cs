using System.Text.Json.Serialization;

namespace EstSign.SmartId;

// RP API v3 shapes as the demo actually accepts them. See SmartIdClient for what differs from the
// docs.
//
// The certificate request just doesn't declare signatureProtocol/interactions, System.Text.Json
// only writes what the record has.

internal sealed record CertificateRequestBody(
    [property: JsonPropertyName("relyingPartyUUID")] string RelyingPartyUuid,
    [property: JsonPropertyName("relyingPartyName")] string RelyingPartyName,
    [property: JsonPropertyName("certificateLevel")] string CertificateLevel);

internal sealed record CertificateResponseBody(
    [property: JsonPropertyName("state")] string State,
    [property: JsonPropertyName("cert")] SmartIdCertificateBody? Cert);

internal sealed record SmartIdCertificateBody(
    [property: JsonPropertyName("value")] string Value,
    [property: JsonPropertyName("certificateLevel")] string CertificateLevel);

internal sealed record SignatureRequestBody(
    [property: JsonPropertyName("relyingPartyUUID")] string RelyingPartyUuid,
    [property: JsonPropertyName("relyingPartyName")] string RelyingPartyName,
    [property: JsonPropertyName("certificateLevel")] string CertificateLevel,
    [property: JsonPropertyName("signatureProtocol")] string SignatureProtocol,
    [property: JsonPropertyName("signatureProtocolParameters")] SignatureProtocolParametersBody SignatureProtocolParameters,
    [property: JsonPropertyName("interactions")] string Interactions);

internal sealed record SignatureProtocolParametersBody(
    [property: JsonPropertyName("digest")] string Digest,
    [property: JsonPropertyName("signatureAlgorithm")] string SignatureAlgorithm);

internal sealed record SignatureResponseBody(
    [property: JsonPropertyName("sessionID")] string SessionId,
    [property: JsonPropertyName("vc")] VerificationCodeBody? Vc);

internal sealed record VerificationCodeBody(
    [property: JsonPropertyName("type")] string Type,
    [property: JsonPropertyName("value")] string Value);

/// <summary>
/// The <c>/v3/session/{sessionID}</c> response — fields present depend on <c>state</c> and on
/// which kind of session this was; all optional here for that reason. RUNNING carries only
/// <c>state</c>.
/// </summary>
internal sealed record SessionStatusBody(
    [property: JsonPropertyName("state")] string State,
    [property: JsonPropertyName("result")] SessionResultBody? Result,
    [property: JsonPropertyName("signature")] SessionSignatureBody? Signature,
    [property: JsonPropertyName("cert")] SmartIdCertificateBody? Cert);

internal sealed record SessionResultBody(
    [property: JsonPropertyName("endResult")] string EndResult,
    [property: JsonPropertyName("documentNumber")] string? DocumentNumber);

internal sealed record SessionSignatureBody(
    [property: JsonPropertyName("value")] string Value,
    [property: JsonPropertyName("signatureAlgorithm")] string? SignatureAlgorithm);

internal sealed record InteractionBody(
    [property: JsonPropertyName("type")] string Type,
    [property: JsonPropertyName("displayText60")] string DisplayText60);

[JsonSerializable(typeof(CertificateRequestBody))]
[JsonSerializable(typeof(CertificateResponseBody))]
[JsonSerializable(typeof(SignatureRequestBody))]
[JsonSerializable(typeof(SignatureResponseBody))]
[JsonSerializable(typeof(SessionStatusBody))]
[JsonSerializable(typeof(InteractionBody[]))]
internal sealed partial class SmartIdJsonContext : JsonSerializerContext
{
}
