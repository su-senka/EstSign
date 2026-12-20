using System.Text;
using System.Xml;
using Xunit;

namespace EstSign.Core.Tests;

/// <summary>
/// Byte-level checks on what AsiceContainer.Save writes: mimetype first, stored, no data
/// descriptor, no extra field.
/// </summary>
public class ContainerWritingTests
{
    private const string ExpectedMimeType = "application/vnd.etsi.asic-e+zip";

    private static byte[] CreateAndSaveMinimalContainer()
    {
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello asic-e"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");

        using var output = new MemoryStream();
        container.Save(output);
        return output.ToArray();
    }

    [Fact]
    public void FirstLocalFileHeader_HasZipLocalFileHeaderSignature()
    {
        var bytes = CreateAndSaveMinimalContainer();

        // offset 0-3 = 50 4B 03 04
        Assert.True(bytes.Length >= 4);
        Assert.Equal(new byte[] { 0x50, 0x4B, 0x03, 0x04 }, bytes[0..4]);
    }

    [Fact]
    public void FirstLocalFileHeader_GeneralPurposeFlagBit3IsClear()
    {
        var bytes = CreateAndSaveMinimalContainer();

        // offset 6-7: general purpose flag, bit 3 (0x0008) must be clear, no data descriptor.
        var flag = (ushort)(bytes[6] | (bytes[7] << 8));
        Assert.Equal(0, flag & 0x0008);
    }

    [Fact]
    public void FirstLocalFileHeader_CompressionMethodIsStored()
    {
        var bytes = CreateAndSaveMinimalContainer();

        // offset 8-9 = 00 00, stored.
        var compressionMethod = (ushort)(bytes[8] | (bytes[9] << 8));
        Assert.Equal(0, compressionMethod);
    }

    [Fact]
    public void FirstLocalFileHeader_ExtraFieldLengthIsZero()
    {
        var bytes = CreateAndSaveMinimalContainer();

        // offset 28-29 = 00 00, no extra field.
        var extraFieldLength = (ushort)(bytes[28] | (bytes[29] << 8));
        Assert.Equal(0, extraFieldLength);
    }

    [Fact]
    public void FirstEntry_IsNamedMimetype()
    {
        var bytes = CreateAndSaveMinimalContainer();

        // file name length at offset 26-27, name starts at offset 30.
        var nameLength = (ushort)(bytes[26] | (bytes[27] << 8));
        var name = Encoding.ASCII.GetString(bytes, 30, nameLength);
        Assert.Equal("mimetype", name);
    }

    [Fact]
    public void MimetypeEntry_ContentIsExactWithNoTrailingNewline()
    {
        using var archive = OpenAsZip(CreateAndSaveMinimalContainer());
        var entry = archive.GetEntry("mimetype");
        Assert.NotNull(entry);

        using var stream = entry!.Open();
        using var reader = new StreamReader(stream, Encoding.ASCII);
        var content = reader.ReadToEnd();

        Assert.Equal(ExpectedMimeType, content);
        Assert.DoesNotContain('\n', content);
        Assert.DoesNotContain('\r', content);
    }

    [Fact]
    public void Manifest_IsPresentAndWellFormedXml()
    {
        using var archive = OpenAsZip(CreateAndSaveMinimalContainer());
        var entry = archive.GetEntry("META-INF/manifest.xml");
        Assert.NotNull(entry);

        using var stream = entry!.Open();
        var doc = new XmlDocument();
        // Throws XmlException if malformed, so parsing is the assertion.
        doc.Load(stream);
        Assert.NotNull(doc.DocumentElement);
    }

    [Fact]
    public void Manifest_ListsTheAddedDataFile()
    {
        using var archive = OpenAsZip(CreateAndSaveMinimalContainer());
        var entry = archive.GetEntry("META-INF/manifest.xml");
        Assert.NotNull(entry);

        using var stream = entry!.Open();
        var doc = new XmlDocument();
        doc.Load(stream);
        var nsm = new XmlNamespaceManager(doc.NameTable);
        nsm.AddNamespace("manifest", "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0");

        var fileEntries = doc.SelectNodes("//manifest:file-entry[@manifest:full-path='data.txt']", nsm);
        Assert.NotNull(fileEntries);
        Assert.Single(fileEntries!.Cast<XmlNode>());
    }

    private static System.IO.Compression.ZipArchive OpenAsZip(byte[] bytes) =>
        new(new MemoryStream(bytes), System.IO.Compression.ZipArchiveMode.Read);
}
