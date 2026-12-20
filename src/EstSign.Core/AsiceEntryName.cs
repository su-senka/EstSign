namespace EstSign.Core;

/// <summary>
/// Percent-encodes a data file's entry name for use as a <c>ds:Reference/@URI</c> in XAdES
/// signature XML — the encoding DigiDoc4/digidoc4j use, which is narrower than the raw RFC 3986
/// unreserved set.
/// </summary>
// Same as Uri.EscapeDataString except '~' is encoded as %7E, which is what digidoc4j writes. Pinned
// in ContainerEncodingTests against a real digidoc4j fixture
// (2xTST-datafile-with-special-characters-percentencoded-in-archive-manifest.asics).
//
// Only ds:Reference/@URI uses this, the zip entry keeps the real name.
internal static class AsiceEntryName
{
    public static string ToReferenceUri(string name) =>
        Uri.EscapeDataString(name).Replace("~", "%7E", StringComparison.Ordinal);
}
