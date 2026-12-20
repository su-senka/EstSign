using Xunit;

namespace EstSign.Core.Tests;

/// <summary>
/// The caller-error guards <see cref="AsiceContainer.Save"/> and
/// <see cref="AsiceContainer.AddDataFile"/> raise: <see cref="NonSeekableStreamException"/>,
/// <see cref="ContainerAlreadySignedException"/>, and duplicate names on write.
/// </summary>
public class ContainerGuardTests
{
    [Fact]
    public void Save_NonSeekableStream_ThrowsNonSeekableStreamException()
    {
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello asic-e"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");

        using var inner = new MemoryStream();
        using var nonSeekable = new NonSeekableStream(inner);

        Assert.Throws<NonSeekableStreamException>(() => container.Save(nonSeekable));
    }

    [Fact]
    public void AddDataFile_OnContainerWithSignature_ThrowsContainerAlreadySignedException()
    {
        // Uses ecdsa-lt.asice since it already has a signature.
        using var stream = File.OpenRead(RepoFixtures.Path("ecdsa-lt.asice"));
        var container = AsiceContainer.Open(stream);

        using var data = new MemoryStream("more"u8.ToArray());
        Assert.Throws<ContainerAlreadySignedException>(() => container.AddDataFile("more.txt", data, "text/plain"));
    }

    [Fact]
    public void AddDataFile_DuplicateName_ThrowsDuplicateEntryNameException()
    {
        var container = AsiceContainer.Create();
        using var first = new MemoryStream("hello"u8.ToArray());
        container.AddDataFile("data.txt", first, "text/plain");

        using var second = new MemoryStream("world"u8.ToArray());
        Assert.Throws<DuplicateEntryNameException>(() => container.AddDataFile("data.txt", second, "text/plain"));
    }

    /// <summary>
    /// Wraps a stream and reports <see cref="CanSeek"/> = false regardless of the inner stream's
    /// own capability, so <see cref="AsiceContainer.Save"/>'s seekability guard can be exercised
    /// without a real non-seekable I/O source (a network stream, a console, etc.) in a unit test.
    /// </summary>
    private sealed class NonSeekableStream(Stream inner) : Stream
    {
        public override bool CanRead => inner.CanRead;
        public override bool CanSeek => false;
        public override bool CanWrite => inner.CanWrite;
        public override long Length => inner.Length;

        public override long Position
        {
            get => inner.Position;
            set => throw new NotSupportedException("Stream does not support seeking.");
        }

        public override void Flush() => inner.Flush();
        public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException("Stream does not support seeking.");
        public override void SetLength(long value) => inner.SetLength(value);
        public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);
    }
}
