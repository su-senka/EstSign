namespace EstSign.SmartId;

/// <summary>
/// Base type for every exception <see cref="SmartIdClient"/> throws. Not a subtype of
/// <c>EstSign.Core.EstSignException</c>: same reasoning as
/// <c>TimestampException</c>/<c>OcspException</c> in EstSign.Core — a session that didn't complete
/// successfully isn't a caller-error condition, and this project deliberately takes no dependency
/// on EstSign.Core beyond <c>IDigestSigner</c> (see the .csproj remarks).
/// </summary>
public abstract class SmartIdException : Exception
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    protected SmartIdException(string message) : base(message)
    {
    }

    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    /// <param name="innerException">The lower-level failure this one is reporting.</param>
    protected SmartIdException(string message, Exception innerException) : base(message, innerException)
    {
    }
}

/// <summary>
/// The user declined the request — on the confirmation screen, on the interaction screen, or by
/// cancelling a multi-account device choice. Covers <c>USER_REFUSED</c>,
/// <c>USER_REFUSED_INTERACTION</c>, and <c>USER_REFUSED_CERT_CHOICE</c>.
/// </summary>
public sealed class SmartIdUserRefusedException : SmartIdException
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public SmartIdUserRefusedException(string message) : base(message)
    {
    }
}

/// <summary>The user did not respond (approve or decline) within the session's time limit.</summary>
public sealed class SmartIdTimeoutException : SmartIdException
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public SmartIdTimeoutException(string message) : base(message)
    {
    }
}

/// <summary>
/// The user was shown a multiple-choice verification code and picked the wrong one — a genuine
/// rejection signal (RFC-style anti-MITM check), not a transient failure worth retrying blindly.
/// </summary>
public sealed class SmartIdWrongVerificationCodeException : SmartIdException
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public SmartIdWrongVerificationCodeException(string message) : base(message)
    {
    }
}

/// <summary>
/// The account/certificate cannot be used right now (<c>DOCUMENT_UNUSABLE</c>) — e.g. a
/// timelocked or otherwise unavailable signing key. Distinct from a caller supplying a wrong
/// document number, which the RP API reports as an ordinary 404.
/// </summary>
public sealed class SmartIdDocumentUnusableException : SmartIdException
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public SmartIdDocumentUnusableException(string message) : base(message)
    {
    }
}

/// <summary>
/// The session completed with an <c>endResult</c> not otherwise modeled by a specific exception
/// type above (e.g. <c>PROTOCOL_FAILURE</c>, <c>SERVER_ERROR</c>,
/// <c>REQUIRED_INTERACTION_NOT_SUPPORTED_BY_APP</c>) — see <see cref="EndResult"/> for the exact
/// value SK's server reported.
/// </summary>
public sealed class SmartIdSessionFailedException : SmartIdException
{
    /// <param name="endResult">The raw end-result value the session reported.</param>
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public SmartIdSessionFailedException(string endResult, string message) : base(message) =>
        EndResult = endResult;

    /// <summary>The raw <c>result.endResult</c> value from the session status response.</summary>
    public string EndResult { get; }
}

/// <summary>
/// The session completed with <c>endResult: OK</c> but the returned signature does not verify
/// against the certificate from the same session. A security-relevant failure: never returned as a
/// plain false/null, always thrown.
/// </summary>
public sealed class SmartIdSignatureForgedException : SmartIdException
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public SmartIdSignatureForgedException(string message) : base(message)
    {
    }
}

/// <summary>
/// The RP API's response could not be parsed, or didn't match any documented shape — a service
/// version mismatch or unexpected error page, not a caller error and not a named end result.
/// </summary>
public sealed class SmartIdProtocolException : SmartIdException
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public SmartIdProtocolException(string message) : base(message)
    {
    }

    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    /// <param name="innerException">The lower-level failure this one is reporting.</param>
    public SmartIdProtocolException(string message, Exception innerException) : base(message, innerException)
    {
    }
}
