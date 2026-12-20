namespace EstSign.Core;

/// <summary>
/// Base type for every exception this library throws for a caller error. Two families derive
/// from it: <see cref="AsiceFormatException"/> and its subtypes, for a container that is not a
/// well-formed ASiC-E (raised by <see cref="AsiceContainer.Open"/>); and other caller-error
/// conditions such as <see cref="NonSeekableStreamException"/> and
/// <see cref="ContainerAlreadySignedException"/>, raised by <see cref="AsiceContainer.Save"/> and
/// <see cref="AsiceContainer.AddDataFile"/>. Validation never throws — it reports, via
/// <c>ValidationReport</c> — so this hierarchy covers programming errors by the
/// caller, not signature or trust failures.
/// </summary>
public abstract class EstSignException : Exception
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    protected EstSignException(string message) : base(message)
    {
    }
}

/// <summary>
/// <see cref="AsiceContainer.Save"/> was called with a stream that does not support seeking.
/// Over a non-seekable stream, <see cref="System.IO.Compression.ZipArchive"/> cannot back-patch
/// entry sizes up front and sets general-purpose flag bit 3 (the data descriptor) instead, which
/// breaks the ASiC-E "mimetype first, stored, no data descriptor" layout requirement.
/// </summary>
public sealed class NonSeekableStreamException : EstSignException
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public NonSeekableStreamException(string message) : base(message)
    {
    }
}

/// <summary>
/// <see cref="AsiceContainer.AddDataFile"/> was called on a container that already holds at
/// least one signature. Data files are immutable once any signature exists — a signature's
/// references cover the container's data files by digest, so adding another after the fact would
/// silently invalidate that guarantee without invalidating the signature itself.
/// </summary>
public sealed class ContainerAlreadySignedException : EstSignException
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public ContainerAlreadySignedException(string message) : base(message)
    {
    }
}
