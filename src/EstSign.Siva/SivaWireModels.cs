using System.Text.Json.Serialization;

namespace EstSign.Siva;

// What SiVa's /validate really sends, checked against a local SiVa. The docs at
// https://open-eid.github.io/SiVa/siva3/interfaces/ leave out the outer "validationReport" wrapper.
// These stay internal, SivaClient maps them to SivaValidationReport.
//
// 200, passing (trimmed):
//   { "validationReport": { "validationConclusion": {
//       "signatures": [ { "indication": "TOTAL-PASSED", "signatureFormat": "XAdES_BASELINE_LT" } ],
//       "signaturesCount": 1, "validSignaturesCount": 1 } } }
//   No subIndication or errors keys at all when it passes.
//
// 200, failing (tampered fixture):
//   "subIndication": "HASH_FAILURE",
//   "errors": [ { "content": "The reference data object is not intact!" } ]
//   errors/warnings are arrays of objects with "content", not strings.
//
// 400, request rejected, a different shape that isn't documented either:
//   { "requestErrors": [ { "key": "document", "message": "Document malformed or not matching documentType" } ] }
//   Check for this before assuming validationReport is there.

internal sealed record SivaRequest(
    [property: JsonPropertyName("document")] string Document,
    [property: JsonPropertyName("filename")] string Filename,
    [property: JsonPropertyName("signaturePolicy")] string SignaturePolicy);

/// <summary>The envelope: exactly one of <see cref="ValidationReport"/> / <see cref="RequestErrors"/> is present.</summary>
internal sealed record SivaRawResponse(
    [property: JsonPropertyName("validationReport")] SivaRawValidationReport? ValidationReport,
    [property: JsonPropertyName("requestErrors")] IReadOnlyList<SivaRawRequestError>? RequestErrors);

internal sealed record SivaRawValidationReport(
    [property: JsonPropertyName("validationConclusion")] SivaRawValidationConclusion ValidationConclusion);

internal sealed record SivaRawValidationConclusion(
    [property: JsonPropertyName("signatures")] IReadOnlyList<SivaRawSignature>? Signatures,
    [property: JsonPropertyName("signaturesCount")] int SignaturesCount,
    [property: JsonPropertyName("validSignaturesCount")] int ValidSignaturesCount);

internal sealed record SivaRawSignature(
    [property: JsonPropertyName("indication")] string Indication,
    [property: JsonPropertyName("subIndication")] string? SubIndication,
    [property: JsonPropertyName("signatureFormat")] string? SignatureFormat,
    [property: JsonPropertyName("errors")] IReadOnlyList<SivaRawContentItem>? Errors,
    [property: JsonPropertyName("warnings")] IReadOnlyList<SivaRawContentItem>? Warnings);

/// <summary>Shape shared by both "errors" and "warnings" entries: <c>{ "content": "..." }</c>.</summary>
internal sealed record SivaRawContentItem(
    [property: JsonPropertyName("content")] string Content);

internal sealed record SivaRawRequestError(
    [property: JsonPropertyName("key")] string? Key,
    [property: JsonPropertyName("message")] string? Message);

/// <summary>
/// Source-generated serialization context — no reflection-based (de)serialization, keeping this
/// project trimming/AOT clean.
/// </summary>
[JsonSerializable(typeof(SivaRequest))]
[JsonSerializable(typeof(SivaRawResponse))]
internal sealed partial class SivaJsonContext : JsonSerializerContext
{
}
