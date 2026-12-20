using System.Text.Json;
using System.Text.Json.Serialization;

namespace EstSign.Core.Signing;

/// <summary>
/// A signature that has been prepared but not yet signed: it carries the digest to sign and
/// everything needed to finish the job once a signature value comes back.
/// </summary>
// The "digest out, signature in" half-way state. It's what makes Smart-ID, Mobile-ID and Web eID
// work, and what SignedXml can't do (it wants the private key and hashes and signs in one call).
//
// Round-trips through JSON so a stateless server can Prepare in one request and Finalize in
// another, maybe on another machine.
//
// Constructor is internal. Only Prepare and FromJson should make one.
//
// JSON goes through PendingSignatureDto with a source-generated context, same as SivaWireModels, so
// no reflection and no binding to a non-public constructor. The real check is that finalizing after
// a JSON hop gives the same bytes as without one (PendingSignatureTests).
public sealed class PendingSignature
{
    private readonly byte[] _digestToSign;
    private readonly string _digestAlgorithm;
    private readonly string _signatureAlgorithm;
    private readonly byte[] _unsignedSignatureXml;

    internal PendingSignature(byte[] digestToSign, string digestAlgorithm, string signatureAlgorithm, byte[] unsignedSignatureXml)
    {
        _digestToSign = digestToSign;
        _digestAlgorithm = digestAlgorithm;
        _signatureAlgorithm = signatureAlgorithm;
        _unsignedSignatureXml = unsignedSignatureXml;
    }

    /// <summary>The digest the signer must sign — the hash of the canonicalized <c>ds:SignedInfo</c>.</summary>
    public byte[] DigestToSign => _digestToSign;

    /// <summary>
    /// Which hash produced <see cref="DigestToSign"/> (SHA-256/384/512). Smart-ID and Mobile-ID
    /// both need this told to them explicitly, so it is part of the contract, not an implicit
    /// assumption.
    /// </summary>
    public string DigestAlgorithm => _digestAlgorithm;

    /// <summary>
    /// The <c>ds:SignatureMethod</c> URI this signature will declare — determined at Prepare time
    /// by the signer certificate's key (RSA vs ECDSA) and the chosen digest.
    /// </summary>
    public string SignatureAlgorithm => _signatureAlgorithm;

    /// <summary>
    /// The unsigned XAdES document, with an empty <c>ds:SignatureValue</c> waiting to be filled.
    /// Carried as bytes so it survives the JSON hop unchanged.
    /// </summary>
    public byte[] UnsignedSignatureXml => _unsignedSignatureXml;

    /// <summary>Serializes to JSON for handoff across a request boundary.</summary>
    public string ToJson() =>
        JsonSerializer.Serialize(
            new PendingSignatureDto(_digestToSign, _digestAlgorithm, _signatureAlgorithm, _unsignedSignatureXml),
            PendingSignatureJsonContext.Default.PendingSignatureDto);

    /// <summary>Restores a <see cref="PendingSignature"/> from <see cref="ToJson"/> output.</summary>
    public static PendingSignature FromJson(string json)
    {
        ArgumentNullException.ThrowIfNull(json);

        var dto = JsonSerializer.Deserialize(json, PendingSignatureJsonContext.Default.PendingSignatureDto)
            ?? throw new ArgumentException("JSON did not deserialize to a PendingSignature.", nameof(json));

        return new PendingSignature(dto.DigestToSign, dto.DigestAlgorithm, dto.SignatureAlgorithm, dto.UnsignedSignatureXml);
    }
}

/// <summary>The wire shape for <see cref="PendingSignature.ToJson"/>/<see cref="PendingSignature.FromJson"/>.</summary>
// byte[] becomes base64 by default, no converter needed.
internal sealed record PendingSignatureDto(
    [property: JsonPropertyName("digestToSign")] byte[] DigestToSign,
    [property: JsonPropertyName("digestAlgorithm")] string DigestAlgorithm,
    [property: JsonPropertyName("signatureAlgorithm")] string SignatureAlgorithm,
    [property: JsonPropertyName("unsignedSignatureXml")] byte[] UnsignedSignatureXml);

[JsonSerializable(typeof(PendingSignatureDto))]
internal sealed partial class PendingSignatureJsonContext : JsonSerializerContext
{
}
