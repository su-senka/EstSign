namespace EstSign.Core.Signing;

/// <summary>
/// Optional inputs to a signature: signing time and the optional XAdES signer-role /
/// production-place properties.
/// </summary>
/// <param name="SigningTime">
/// The moment recorded in <c>xades:SigningTime</c>. Defaults to now, in UTC, when null.
/// Serialized WITHOUT milliseconds (<c>yyyy-MM-ddTHH:mm:ssZ</c>) to match digidoc4j.
/// </param>
/// <param name="SignerRoles">
/// Free-text claimed roles. Emitted as <c>xades:SignerRole/xades:ClaimedRoles</c>; the whole
/// element is omitted when empty — do not emit an empty container element.
/// </param>
/// <param name="ProductionPlace">
/// Where the signature was made. Emitted as <c>xades:SignatureProductionPlace</c>; omitted
/// entirely when null.
/// </param>
public sealed record SignatureOptions(
    DateTimeOffset? SigningTime = null,
    IReadOnlyList<string>? SignerRoles = null,
    ProductionPlace? ProductionPlace = null)
{
    /// <summary>Signing time to use, resolving the default. Truncated to whole seconds.</summary>
    // Truncated because digidoc4j writes whole seconds and the value has to survive parse/serialize
    // unchanged. Resolved once so everyone sees the same value.
    public DateTimeOffset ResolvedSigningTime =>
        Truncate(SigningTime ?? DateTimeOffset.UtcNow).ToUniversalTime();

    private static DateTimeOffset Truncate(DateTimeOffset value) =>
        new(value.Ticks - (value.Ticks % TimeSpan.TicksPerSecond), value.Offset);
}

/// <summary>
/// The optional <c>xades:SignatureProductionPlace</c>. Every member is optional on its own;
/// omit the elements for the ones left null rather than emitting empty ones.
/// </summary>
public sealed record ProductionPlace(
    string? City = null,
    string? StateOrProvince = null,
    string? PostalCode = null,
    string? CountryName = null);
