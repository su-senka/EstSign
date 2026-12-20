namespace EstSign.Core.Ocsp;

/// <summary>
/// The OCSP responder's response could not be trusted or could not be parsed — a non-successful
/// responseStatus, an unsupported responseType, a missing responder certificate, a signature that
/// fails to verify, or a nonce that was not echoed back. Not a caller-error condition, so — same
/// reasoning as <c>TimestampException</c> — this is its own small root rather than a subtype of
/// <see cref="EstSign.Core.EstSignException"/>, which is scoped to caller errors only.
/// </summary>
public sealed class OcspException : Exception
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public OcspException(string message) : base(message)
    {
    }

    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    /// <param name="innerException">The lower-level failure this one is reporting.</param>
    public OcspException(string message, Exception innerException) : base(message, innerException)
    {
    }
}
