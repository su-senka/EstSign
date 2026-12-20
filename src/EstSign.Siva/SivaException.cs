namespace EstSign.Siva;

/// <summary>Base type for every exception <see cref="SivaClient"/> throws.</summary>
// EstSign.Siva doesn't depend on Core, so it has its own root instead of EstSignException.
public abstract class SivaException : Exception
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    protected SivaException(string message) : base(message)
    {
    }
}

/// <summary>
/// SiVa rejected the request itself (HTTP 400, body <c>{ "requestErrors": [...] }</c>) — a
/// caller error such as a filename with no recognizable extension, not a validation finding
/// about the container's signatures. Verified live: this shape is not documented at
/// https://open-eid.github.io/SiVa/siva3/interfaces/, only the success shape is.
/// </summary>
public sealed class SivaRequestException : SivaException
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public SivaRequestException(string message) : base(message)
    {
    }
}

/// <summary>
/// SiVa's response did not match either known shape (success or request-rejected) — a service
/// version mismatch or an unexpected error page, not a caller error.
/// </summary>
public sealed class SivaProtocolException : SivaException
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public SivaProtocolException(string message) : base(message)
    {
    }
}
