namespace EstSign.Core.Timestamping;

/// <summary>
/// The TSA's response could not be trusted — a malformed envelope, a non-granted PKIStatus, a
/// token that fails to decode, a signature/imprint that fails to verify, or a nonce that was not
/// echoed back. Not a caller-error condition, so unlike <see cref="AsiceFormatException"/> and its
/// siblings this is not a subtype of <see cref="EstSignException"/> — see that type's remarks on
/// why it is scoped to caller errors only.
/// </summary>
public sealed class TimestampException : Exception
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public TimestampException(string message) : base(message)
    {
    }

    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    /// <param name="innerException">The lower-level failure this one is reporting.</param>
    public TimestampException(string message, Exception innerException) : base(message, innerException)
    {
    }
}
