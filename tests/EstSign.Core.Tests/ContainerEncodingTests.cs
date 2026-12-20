using System.IO.Compression;
using System.Xml;
using EstSign.Core.Signing;
using Xunit;

namespace EstSign.Core.Tests;

/// <summary>
/// A data file with non-ASCII/special characters in its name must round-trip (zip entry name
/// unencoded), with its <c>ds:Reference/@URI</c> percent-encoded the way DigiDoc4/digidoc4j does
/// it once the container is signed.
///
/// The exact encoding was derived from a real digidoc4j fixture that covers exactly this case:
/// digidoc4j's digidoc4j/src/test/resources/testFiles/valid-containers/
/// 2xTST-datafile-with-special-characters-percentencoded-in-archive-manifest.asics
/// Its data file entry is literally named
///   1234567890 !#$%&amp;'()+,-.;=@[]^_`{}~ õäöü.txt
/// and its META-INF/ASiCArchiveManifest.xml (asic:DataObjectReference/@URI — the same reference-
/// URI convention digidoc4j uses for ds:Reference/@URI in signatures*.xml) encodes it as
///   1234567890%20%21%23%24%25%26%27%28%29%2B%2C-.%3B%3D%40%5B%5D%5E_%60%7B%7D%7E%20%C3%B5%C3%A4%C3%B6%C3%BC.txt
/// Compared byte-for-byte against .NET's Uri.EscapeDataString on the same input: identical
/// except for '~', which Uri.EscapeDataString leaves unreserved (per RFC 3986) but digidoc4j
/// percent-encodes as %7E anyway. Non-ASCII characters are percent-encoded per UTF-8 byte
/// (õ -> %C3%B5 etc.), which IS what Uri.EscapeDataString already does — confirmed by the match
/// on every other character in that fixture's name. The rule itself lives in production code as
/// <see cref="AsiceEntryName.ToReferenceUri"/>, not duplicated here.
/// </summary>
public class ContainerEncodingTests
{
    [Fact]
    public void DerivedEncoding_MatchesTheFixtureThatCoversIt()
    {
        // Pins AsiceEntryName.ToReferenceUri against the real fixture, without AsiceContainer.
        const string fixtureDataFileName = "1234567890 !#$%&'()+,-.;=@[]^_`{}~ õäöü.txt";
        const string fixtureExpectedUri = "1234567890%20%21%23%24%25%26%27%28%29%2B%2C-.%3B%3D%40%5B%5D%5E_%60%7B%7D%7E%20%C3%B5%C3%A4%C3%B6%C3%BC.txt";

        Assert.Equal(fixtureExpectedUri, AsiceEntryName.ToReferenceUri(fixtureDataFileName));
    }

    [Fact]
    public void DataFileWithNonAsciiName_ZipEntryNameSurvivesUnencoded()
    {
        // Container-only checks, no signature needed.
        const string dataFileName = "Ülevaade õ.txt";
        const string expectedReferenceUri = "%C3%9Clevaade%20%C3%B5.txt";

        var container = AsiceContainer.Create();
        using var data = new MemoryStream("sisu"u8.ToArray());
        container.AddDataFile(dataFileName, data, "text/plain");

        using var output = new MemoryStream();
        container.Save(output);
        output.Position = 0;

        using var zip = new ZipArchive(output, ZipArchiveMode.Read);

        // The zip entry keeps the real name.
        Assert.NotNull(zip.GetEntry(dataFileName));
        Assert.Equal(expectedReferenceUri, AsiceEntryName.ToReferenceUri(dataFileName));
    }

    [Fact]
    public async Task DataFileWithNonAsciiName_RoundTripsWithPercentEncodedReferenceUri()
    {
        // Signs first, so ToReferenceUri goes through its real caller, XadesXmlBuilder.
        const string dataFileName = "Ülevaade õ.txt";
        var expectedUri = AsiceEntryName.ToReferenceUri(dataFileName);

        var container = AsiceContainer.Create();
        using var data = new MemoryStream("sisu"u8.ToArray());
        container.AddDataFile(dataFileName, data, "text/plain");

        using var chain = TestPki.CreateRsaChain();
        await container.SignAsync(new X509DigestSigner(chain.Signer));

        using var output = new MemoryStream();
        container.Save(output);
        output.Position = 0;

        using var zip = new ZipArchive(output, ZipArchiveMode.Read);

        Assert.NotNull(zip.GetEntry(dataFileName));

        var signatureEntry = zip.Entries.FirstOrDefault(e => e.FullName.StartsWith("META-INF/signatures", StringComparison.Ordinal));
        Assert.NotNull(signatureEntry);

        var doc = new XmlDocument();
        using (var s = signatureEntry!.Open()) doc.Load(s);
        var nsm = new XmlNamespaceManager(doc.NameTable);
        nsm.AddNamespace("ds", "http://www.w3.org/2000/09/xmldsig#");

        var reference = doc.SelectSingleNode($"//ds:Reference[@URI='{expectedUri}']", nsm);
        Assert.NotNull(reference);
    }
}
