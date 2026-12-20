namespace EstSign.Core;

/// <summary>
/// Base type for signature-XML parse failures raised while reading a container's existing
/// signatures (<see cref="AsiceContainer.Signatures"/>) — a <c>META-INF/signatures*.xml</c> entry
/// that is not a well-formed XAdES signature. Parallel to <see cref="AsiceFormatException"/>, which
/// covers the surrounding zip container instead.
/// </summary>
// Public even though only internal parsing throws it: AsiceContainer.Signatures is public, so
// callers see it. Same as AsiceFormatException.
public abstract class XadesFormatException : EstSignException
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    protected XadesFormatException(string message) : base(message)
    {
    }
}

/// <summary>A signature entry is missing a required XAdES/XMLDSig element or attribute.</summary>
public sealed class MissingXadesElementException : XadesFormatException
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public MissingXadesElementException(string message) : base(message)
    {
    }
}

/// <summary>
/// A signature declares a canonicalization or signature algorithm this library cannot honour —
/// C14N 1.1 especially (no in-box .NET Transform implements it). Thrown
/// rather than silently falling back to exclusive C14N, which would verify a signature against
/// the wrong bytes — the single worst failure mode available in this domain.
/// </summary>
public sealed class UnsupportedSignatureAlgorithmException : XadesFormatException
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public UnsupportedSignatureAlgorithmException(string message) : base(message)
    {
    }
}
