namespace EstSign.MobileId;

/// <summary>
/// Base type for every exception <see cref="MobileIdClient"/> throws. Not a subtype of
/// <c>EstSign.Core.EstSignException</c>: same reasoning as <c>SmartIdException</c>,
/// <c>TimestampException</c> and <c>OcspException</c> — a session that did not complete
/// successfully is not a caller-error condition.
/// </summary>
// Results from SK's README (https://github.com/SK-EID/MID):
//
//   POST /certificate           OK | NOT_FOUND
//                               NOT_ACTIVE isn't in the current table but is still mapped like
//                               NOT_FOUND. Anything unknown throws MobileIdProtocolException.
//   GET  /signature/session/:id OK | TIMEOUT | NOT_MID_CLIENT | USER_CANCELLED
//                               | SIGNATURE_HASH_MISMATCH | PHONE_ABSENT | DELIVERY_ERROR | SIM_ERROR
//
// HTTP on both: 400 bad parameter, 401 RP not authorized (credentials or source IP), 404 unknown or
// expired session (~5 min), 405, 500. Not being a Mobile-ID user is 200 + NOT_FOUND, not a 4xx.
//
// Don't reuse Smart-ID's exception set. PHONE_ABSENT, DELIVERY_ERROR and SIM_ERROR have no Smart-ID
// equivalent, and lumping them into "session failed" has people debugging a dead SIM as a network
// problem.
public abstract class MobileIdException : Exception
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    protected MobileIdException(string message) : base(message)
    {
    }

    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    /// <param name="innerException">The lower-level failure this one is reporting.</param>
    protected MobileIdException(string message, Exception innerException) : base(message, innerException)
    {
    }
}

/// <summary>
/// The account cannot be used for this request: the phone number/national identity pair is not a
/// Mobile-ID user (<c>NOT_FOUND</c>, <c>NOT_MID_CLIENT</c>) or the certificate is not active
/// (<c>NOT_ACTIVE</c>).
/// </summary>
public sealed class MobileIdAccountUnusableException : MobileIdException
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public MobileIdAccountUnusableException(string message) : base(message)
    {
    }
}

/// <summary>The user declined the signing request on their phone (<c>USER_CANCELLED</c>).</summary>
public sealed class MobileIdUserCancelledException : MobileIdException
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public MobileIdUserCancelledException(string message) : base(message)
    {
    }
}

/// <summary>The user did not respond within the session's time limit (<c>TIMEOUT</c>).</summary>
public sealed class MobileIdTimeoutException : MobileIdException
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public MobileIdTimeoutException(string message) : base(message)
    {
    }
}

/// <summary>
/// The phone could not be reached or the SIM could not complete the operation —
/// <c>PHONE_ABSENT</c>, <c>DELIVERY_ERROR</c>, <c>SIM_ERROR</c>. Distinct from a refusal: nobody
/// said no, the request never got there or the SIM failed. <see cref="Result"/> carries which.
/// </summary>
public sealed class MobileIdDeliveryException : MobileIdException
{
    /// <param name="result">The raw result value the session reported.</param>
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public MobileIdDeliveryException(string result, string message) : base(message) => Result = result;

    /// <summary>The raw <c>result</c> value from the session status response.</summary>
    public string Result { get; }
}

/// <summary>
/// <c>SIGNATURE_HASH_MISMATCH</c> — the hash the phone signed is not the hash that was sent. A
/// security-relevant failure, never a retry-and-hope condition.
/// </summary>
public sealed class MobileIdSignatureHashMismatchException : MobileIdException
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public MobileIdSignatureHashMismatchException(string message) : base(message)
    {
    }
}

/// <summary>
/// The session completed with <c>result: OK</c> but the returned signature does not verify against
/// the certificate from the same session — the Mobile-ID counterpart of
/// <c>SmartIdSignatureForgedException</c>. Always thrown, never returned as false.
/// </summary>
public sealed class MobileIdSignatureForgedException : MobileIdException
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public MobileIdSignatureForgedException(string message) : base(message)
    {
    }
}

/// <summary>
/// The session ended with a result SK documents no meaning for — almost certainly a value added to
/// the service after this client was written.
/// </summary>
/// <remarks>
/// Every result in SK's current table has its own type above; this exists so a NEW one surfaces by
/// name instead of being folded into the nearest-looking existing bucket. It is deliberately not a
/// catch-all for the documented failures — see this file's header for why that distinction matters.
/// </remarks>
public sealed class MobileIdSessionFailedException : MobileIdException
{
    /// <param name="result">The raw result value the session reported.</param>
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public MobileIdSessionFailedException(string result, string message) : base(message) => Result = result;

    /// <summary>The raw <c>result</c> value the session reported.</summary>
    public string Result { get; }
}

/// <summary>
/// HTTP 401: the relying-party UUID/name, or the source IP address, is not authorized for this
/// MID environment. A configuration problem on this side, not a signing failure — it will never
/// resolve by retrying.
/// </summary>
public sealed class MobileIdRelyingPartyNotAuthorizedException : MobileIdException
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public MobileIdRelyingPartyNotAuthorizedException(string message) : base(message)
    {
    }
}

/// <summary>
/// The service answered with an HTTP status that is not success and not 401 — 400 (a required
/// parameter is missing or malformed, e.g. a phone number without its country code), 404 (unknown
/// or expired sessionID), 405, 500.
/// </summary>
public sealed class MobileIdRequestFailedException : MobileIdException
{
    /// <param name="statusCode">The HTTP status the service answered with.</param>
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public MobileIdRequestFailedException(int statusCode, string message) : base(message) =>
        StatusCode = statusCode;

    /// <summary>The HTTP status code, so callers can distinguish 400 from 404 from 500.</summary>
    public int StatusCode { get; }
}

/// <summary>
/// The MID REST response could not be parsed, or did not match any documented shape — a service
/// change or an unexpected error page, not a caller error and not a named result.
/// </summary>
public sealed class MobileIdProtocolException : MobileIdException
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public MobileIdProtocolException(string message) : base(message)
    {
    }

    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    /// <param name="innerException">The lower-level failure this one is reporting.</param>
    public MobileIdProtocolException(string message, Exception innerException) : base(message, innerException)
    {
    }
}
