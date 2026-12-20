using System.IO.Compression;
using EstSign.Core.Xades;
using Xunit;

namespace EstSign.Core.Tests;

/// <summary>
/// The internal parse model directly (InternalsVisibleTo), for what
/// <see cref="ContainerSignature"/> doesn't expose: references, LT fields, and which malformations
/// are tolerated vs rejected.
/// </summary>
public class XadesSignatureTests
{
    [Fact]
    public void Parse_LtFixture_CapturesLtProfileFieldsWithoutValidatingThem()
    {
        var xml = ReadSignatureEntry("ecdsa-lt.asice");
        var signature = XadesSignature.Parse(xml);

        // Parsed, not judged, ContainerValidator does that. Presence is the assertion.
        Assert.NotNull(signature.SignatureTimestamp);
        Assert.NotEmpty(signature.SignatureTimestamp!);
        Assert.NotEmpty(signature.CertificateValues);
        Assert.NotEmpty(signature.OcspResponses);
    }

    [Fact]
    public async Task Parse_OwnBaselineBOutput_HasNoLtProfileFields()
    {
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");
        using var chain = TestPki.CreateRsaChain();
        await container.SignAsync(new EstSign.Core.Signing.X509DigestSigner(chain.Signer));

        using var output = new MemoryStream();
        container.Save(output);
        output.Position = 0;
        using var zip = new ZipArchive(output, ZipArchiveMode.Read);
        using var entryStream = zip.GetEntry("META-INF/signatures0.xml")!.Open();
        using var buffer = new MemoryStream();
        entryStream.CopyTo(buffer);

        var signature = XadesSignature.Parse(buffer.ToArray());

        Assert.Null(signature.SignatureTimestamp);
        Assert.Empty(signature.CertificateValues);
        Assert.Empty(signature.OcspResponses);
    }

    [Theory]
    [InlineData("rsa-lt.asice")] // data ds:Reference has Type=""
    [InlineData("ecdsa-lt.asice")] // data reference has no Type at all
    public void Parse_DataReferenceTypeAttribute_NormalizesEmptyAndAbsentToNull(string fixtureFileName)
    {
        var xml = ReadSignatureEntry(fixtureFileName);
        var signature = XadesSignature.Parse(xml);

        var dataReference = signature.References.Single(r => r.Type is null);
        Assert.Null(dataReference.Type);
        // The SignedProperties reference always has a real Type.
        Assert.Contains(signature.References, r => r.Type == XadesConstants.SignedPropertiesReferenceType);
    }

    [Fact]
    public void Parse_References_DigestsAreNonEmptyForEveryReference()
    {
        var xml = ReadSignatureEntry("ecdsa-lt.asice");
        var signature = XadesSignature.Parse(xml);

        Assert.Equal(2, signature.References.Count); // one data file + SignedProperties
        Assert.All(signature.References, r => Assert.NotEmpty(r.DigestValue));
    }

    [Fact]
    public void Parse_UnsupportedCanonicalizationAlgorithm_ThrowsUnsupportedSignatureAlgorithmException()
    {
        var xml = BuildMinimalSignatureXml(canonicalizationAlgorithm: "http://www.w3.org/2006/12/xml-c14n11");

        Assert.Throws<UnsupportedSignatureAlgorithmException>(() => XadesSignature.Parse(xml));
    }

    [Fact]
    public void Parse_MissingSigningTime_ThrowsMissingXadesElementException()
    {
        var xml = BuildMinimalSignatureXml(includeSigningTime: false);

        Assert.Throws<MissingXadesElementException>(() => XadesSignature.Parse(xml));
    }

    [Fact]
    public void Parse_MissingSignatureId_ThrowsMissingXadesElementException()
    {
        var xml = BuildMinimalSignatureXml(includeSignatureId: false);

        Assert.Throws<MissingXadesElementException>(() => XadesSignature.Parse(xml));
    }

    [Fact]
    public void Parse_NullArgument_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => XadesSignature.Parse(null!));
    }

    private static byte[] ReadSignatureEntry(string fixtureFileName)
    {
        using var zip = new ZipArchive(File.OpenRead(RepoFixtures.Path(fixtureFileName)), ZipArchiveMode.Read);
        var entry = zip.Entries.First(e => e.FullName.StartsWith("META-INF/signatures", StringComparison.Ordinal));
        using var entryStream = entry.Open();
        using var buffer = new MemoryStream();
        entryStream.CopyTo(buffer);
        return buffer.ToArray();
    }

    /// <summary>
    /// A minimal, hand-built (not XadesXmlBuilder-produced) signature document for exercising
    /// Parse's own required-element/algorithm checks in isolation — deliberately independent of
    /// production XML-building code, same spirit as CanonicalizerFixtureTests.
    /// </summary>
    private static byte[] BuildMinimalSignatureXml(
        string canonicalizationAlgorithm = "http://www.w3.org/2001/10/xml-exc-c14n#",
        bool includeSigningTime = true,
        bool includeSignatureId = true)
    {
        var idAttr = includeSignatureId ? " Id=\"sig-1\"" : "";
        var signingTime = includeSigningTime ? "<xades:SigningTime>2026-01-01T00:00:00Z</xades:SigningTime>" : "";

        var xml =
            $"""<asic:XAdESSignatures xmlns:asic="{XadesConstants.Namespaces.Asic}">""" +
            $"""<ds:Signature xmlns:ds="{XadesConstants.Namespaces.DSig}"{idAttr}>""" +
            "<ds:SignedInfo>" +
            $"""<ds:CanonicalizationMethod Algorithm="{canonicalizationAlgorithm}"/>""" +
            """<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>""" +
            """<ds:Reference URI="data.txt"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>YQ==</ds:DigestValue></ds:Reference>""" +
            "</ds:SignedInfo>" +
            "<ds:SignatureValue>YQ==</ds:SignatureValue>" +
            """<ds:KeyInfo><ds:X509Data><ds:X509Certificate>MIIB</ds:X509Certificate></ds:X509Data></ds:KeyInfo>""" +
            "<ds:Object>" +
            $"""<xades:QualifyingProperties xmlns:xades="{XadesConstants.Namespaces.Xades}" Target="#sig-1">""" +
            """<xades:SignedProperties Id="props-1"><xades:SignedSignatureProperties>""" +
            signingTime +
            "</xades:SignedSignatureProperties></xades:SignedProperties>" +
            "</xades:QualifyingProperties>" +
            "</ds:Object>" +
            "</ds:Signature>" +
            "</asic:XAdESSignatures>";

        return System.Text.Encoding.UTF8.GetBytes(xml);
    }
}
