using System.Numerics;

namespace EstSign.Core;

/// <summary>
/// Compares ASN.1-encoded nonces (OCSP, RFC 3161 timestamp) by numeric value rather than raw
/// bytes. DER INTEGER encoding pads a leading 0x00 byte whenever the first content byte's high
/// bit is set, to keep the value non-negative — so a responder can correctly echo back the exact
/// same nonce it was sent and still produce a byte array one longer than what was requested.
/// Seen live against SK's demo OCSP (aia.demo.sk.ee) and TSA (tsa.demo.sk.ee):
/// naive <c>ReadOnlySpan&lt;byte&gt;.SequenceEqual</c> intermittently (~50% of random nonces)
/// reported a mismatch even though the responder echoed the correct value.
/// </summary>
public static class NonceComparer
{
    /// <summary>
    /// Returns true if <paramref name="requested"/> and <paramref name="received"/> encode the
    /// same non-negative integer value, ignoring any difference in leading zero padding.
    /// </summary>
    public static bool NoncesEqual(ReadOnlySpan<byte> requested, ReadOnlySpan<byte> received)
    {
        var requestedValue = new BigInteger(requested, isUnsigned: true, isBigEndian: true);
        var receivedValue = new BigInteger(received, isUnsigned: true, isBigEndian: true);
        return requestedValue == receivedValue;
    }
}
