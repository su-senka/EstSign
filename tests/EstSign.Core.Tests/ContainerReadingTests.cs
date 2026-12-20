using System.IO.Compression;
using System.Text;
using Xunit;

namespace EstSign.Core.Tests;

/// <summary>
/// Opening real digidoc4j fixtures exposes their data files; opening a structurally malformed
/// container fails with a distinct, named error per case.
/// </summary>
public class ContainerReadingTests
{
    public static TheoryData<string, string> RealFixtures => new()
    {
        { "rsa-lt.asice", "test.txt" },
        { "ecdsa-lt.asice", "test.txt" },
        { "bdoc-lt-tm.bdoc", "test.txt" },
    };

    [Theory]
    [MemberData(nameof(RealFixtures))]
    public void Open_RealFixture_ExposesExpectedDataFile(string fixtureFileName, string expectedDataFileName)
    {
        using var stream = File.OpenRead(RepoFixtures.Path(fixtureFileName));

        var container = AsiceContainer.Open(stream);

        Assert.Contains(container.DataFiles, f => f.Name == expectedDataFileName);
    }

    [Fact]
    public void Open_MimetypeNotFirstEntry_ThrowsMimetypeNotFirstEntryException()
    {
        using var stream = BuildMalformedContainer(mimetypeFirst: false, compressMimetype: false, duplicateEntry: false, badDataFileName: false);

        Assert.Throws<MimetypeNotFirstEntryException>(() => AsiceContainer.Open(stream));
    }

    [Fact]
    public void Open_MimetypeCompressed_ThrowsMimetypeCompressedException()
    {
        using var stream = BuildMalformedContainer(mimetypeFirst: true, compressMimetype: true, duplicateEntry: false, badDataFileName: false);

        Assert.Throws<MimetypeCompressedException>(() => AsiceContainer.Open(stream));
    }

    [Fact]
    public void Open_DuplicateEntryNames_ThrowsDuplicateEntryNameException()
    {
        using var stream = BuildMalformedContainer(mimetypeFirst: true, compressMimetype: false, duplicateEntry: true, badDataFileName: false);

        Assert.Throws<DuplicateEntryNameException>(() => AsiceContainer.Open(stream));
    }

    [Fact]
    public void Open_ColonInDataFileName_ThrowsInvalidDataFileNameException()
    {
        using var stream = BuildMalformedContainer(mimetypeFirst: true, compressMimetype: false, duplicateEntry: false, badDataFileName: true);

        Assert.Throws<InvalidDataFileNameException>(() => AsiceContainer.Open(stream));
    }

    /// <summary>
    /// Builds a small synthetic zip covering exactly one malformation at a time, so each test
    /// exercises a single, distinct rejection reason rather than a fixture that happens to be
    /// broken in several ways at once.
    /// </summary>
    private static MemoryStream BuildMalformedContainer(bool mimetypeFirst, bool compressMimetype, bool duplicateEntry, bool badDataFileName)
    {
        var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            void WriteMimetype()
            {
                var entry = zip.CreateEntry("mimetype", compressMimetype ? CompressionLevel.Optimal : CompressionLevel.NoCompression);
                using var w = entry.Open();
                var bytes = Encoding.ASCII.GetBytes("application/vnd.etsi.asic-e+zip");
                w.Write(bytes, 0, bytes.Length);
            }

            void WriteDataFile(string name)
            {
                var entry = zip.CreateEntry(name, CompressionLevel.Optimal);
                using var w = entry.Open();
                var bytes = Encoding.UTF8.GetBytes("data");
                w.Write(bytes, 0, bytes.Length);
            }

            var dataFileName = badDataFileName ? "bad:name.txt" : "data.txt";

            if (!mimetypeFirst)
            {
                WriteDataFile(dataFileName);
                WriteMimetype();
            }
            else
            {
                WriteMimetype();
                WriteDataFile(dataFileName);
            }

            if (duplicateEntry)
            {
                WriteDataFile(dataFileName);
            }
        }

        ms.Position = 0;
        return ms;
    }
}
