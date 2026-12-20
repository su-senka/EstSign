using System.IO.Compression;
using System.Text.RegularExpressions;
using Xunit;

namespace EstSign.Core.Tests;

/// <summary>
/// Opening a signed fixture and saving it back out must not touch the signature XML at all —
/// every META-INF/signatures*.xml entry must be byte-identical to the original.
/// </summary>
public class ContainerRoundTripTests
{
    public static TheoryData<string> RealFixtures => new()
    {
        "rsa-lt.asice",
        "ecdsa-lt.asice",
        "bdoc-lt-tm.bdoc",
    };

    private static readonly Regex SignaturesEntryPattern = new(@"^META-INF/signatures.*\.xml$", RegexOptions.Compiled);

    [Theory]
    [MemberData(nameof(RealFixtures))]
    public void OpenThenSave_SignatureEntriesAreByteIdenticalToOriginal(string fixtureFileName)
    {
        var originalBytes = File.ReadAllBytes(RepoFixtures.Path(fixtureFileName));
        var originalSignatureEntries = ReadSignatureEntries(originalBytes);
        Assert.NotEmpty(originalSignatureEntries); // sanity: the fixture actually has a signature to protect

        using var input = new MemoryStream(originalBytes);
        var container = AsiceContainer.Open(input);

        using var output = new MemoryStream();
        container.Save(output);
        var roundTrippedSignatureEntries = ReadSignatureEntries(output.ToArray());

        Assert.Equal(originalSignatureEntries.Keys.OrderBy(k => k), roundTrippedSignatureEntries.Keys.OrderBy(k => k));
        foreach (var (name, originalContent) in originalSignatureEntries)
        {
            Assert.True(roundTrippedSignatureEntries.TryGetValue(name, out var roundTrippedContent),
                $"Round-tripped container is missing {name}");
            Assert.Equal(originalContent, roundTrippedContent);
        }
    }

    private static Dictionary<string, byte[]> ReadSignatureEntries(byte[] containerBytes)
    {
        using var zip = new ZipArchive(new MemoryStream(containerBytes), ZipArchiveMode.Read);
        var result = new Dictionary<string, byte[]>();
        foreach (var entry in zip.Entries)
        {
            if (!SignaturesEntryPattern.IsMatch(entry.FullName)) continue;
            using var s = entry.Open();
            using var ms = new MemoryStream();
            s.CopyTo(ms);
            result[entry.FullName] = ms.ToArray();
        }
        return result;
    }
}
