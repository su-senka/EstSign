namespace EstSign.Core;

/// <summary>
/// Base type for all container-format validation errors raised by <see cref="AsiceContainer.Open"/>
/// — a container that is not a well-formed ASiC-E. For the other family of caller errors (a
/// non-seekable stream passed to <see cref="AsiceContainer.Save"/>, or adding a data file after a
/// signature exists), see <see cref="EstSignException"/>, this type's own base.
/// </summary>
public abstract class AsiceFormatException : EstSignException
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    protected AsiceFormatException(string message) : base(message)
    {
    }
}

/// <summary>The zip's first entry is not named "mimetype" (or is missing entirely).</summary>
public sealed class MimetypeNotFirstEntryException : AsiceFormatException
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public MimetypeNotFirstEntryException(string message) : base(message)
    {
    }
}

/// <summary>The "mimetype" entry is compressed instead of stored, which the ASiC-E layout forbids.</summary>
public sealed class MimetypeCompressedException : AsiceFormatException
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public MimetypeCompressedException(string message) : base(message)
    {
    }
}

/// <summary>The zip contains two entries with the same name.</summary>
public sealed class DuplicateEntryNameException : AsiceFormatException
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public DuplicateEntryNameException(string message) : base(message)
    {
    }
}

/// <summary>A data file entry name contains a character that is not valid in this container profile (e.g. ':').</summary>
public sealed class InvalidDataFileNameException : AsiceFormatException
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public InvalidDataFileNameException(string message) : base(message)
    {
    }
}
