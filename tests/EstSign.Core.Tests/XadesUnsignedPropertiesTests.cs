using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Text;
using System.Xml;
using EstSign.Core.Signing;
using EstSign.Core.Xades;
using Xunit;

namespace EstSign.Core.Tests;

/// <summary>
/// <c>xades:UnsignedProperties</c>/<c>SignatureTimeStamp</c>, which takes a signature from B to T.
/// </summary>
public class XadesUnsignedPropertiesTests
{
    private const string DsNs = "http://www.w3.org/2000/09/xmldsig#";
    private const string XadesNs = "http://uri.etsi.org/01903/v1.3.2#";

    [Fact]
    public void ComputeTimestampImprint_RealFixture_MatchesTheTokensOwnDeclaredMessageHash()
    {
        // The fixture's own token says what digest it covers (GetMessageHash). If we reproduce it
        // from the canonicalized SignatureValue, the imprint verifies offline.
        var doc = LoadRealSignatureDocument("ecdsa-lt.asice");

        var nsm = new XmlNamespaceManager(doc.NameTable);
        nsm.AddNamespace("xades", XadesNs);
        var tokenBase64 = doc.SelectSingleNode("//xades:EncapsulatedTimeStamp", nsm)!.InnerText;
        var tokenBytes = Convert.FromBase64String(tokenBase64);
        Assert.True(Rfc3161TimestampToken.TryDecode(tokenBytes, out var token, out _));

        var computedImprint = XadesUnsignedProperties.ComputeTimestampImprint(doc, XadesConstants.Algorithms.Sha256);

        Assert.Equal(token!.TokenInfo.GetMessageHash().ToArray(), computedImprint);
    }

    [Fact]
    public void ComputeTimestampImprint_MissingSignatureValue_Throws()
    {
        var doc = new XmlDocument();
        doc.LoadXml("<root/>");

        Assert.Throws<InvalidOperationException>(
            () => XadesUnsignedProperties.ComputeTimestampImprint(doc, XadesConstants.Algorithms.Sha256));
    }

    [Fact]
    public async Task AppendSignatureTimeStamp_InsertsExpectedStructure()
    {
        var doc = await BuildFinalizedBaselineBDocumentAsync();
        var tokenBytes = RandomNumberGenerator.GetBytes(64);

        XadesUnsignedProperties.AppendSignatureTimeStamp(doc, tokenBytes);

        var nsm = BuildNsm(doc);

        // UnsignedProperties is the second child of QualifyingProperties, right after
        // SignedProperties.
        var qualifyingPropertiesEl = (XmlElement)doc.SelectSingleNode("//xades:QualifyingProperties", nsm)!;
        Assert.Equal(2, qualifyingPropertiesEl.ChildNodes.Count);
        Assert.Equal("xades:SignedProperties", qualifyingPropertiesEl.ChildNodes[0]!.Name);
        Assert.Equal("xades:UnsignedProperties", qualifyingPropertiesEl.ChildNodes[1]!.Name);

        var signatureTimeStampEl = (XmlElement)doc.SelectSingleNode(
            "//xades:UnsignedProperties/xades:UnsignedSignatureProperties/xades:SignatureTimeStamp", nsm)!;
        Assert.StartsWith("TS-", signatureTimeStampEl.GetAttribute("Id"), StringComparison.Ordinal);

        var c14nMethodEl = (XmlElement)signatureTimeStampEl.SelectSingleNode("ds:CanonicalizationMethod", nsm)!;
        Assert.Equal(XadesConstants.Algorithms.ExcC14N, c14nMethodEl.GetAttribute("Algorithm"));

        var encapsulatedEl = (XmlElement)signatureTimeStampEl.SelectSingleNode("xades:EncapsulatedTimeStamp", nsm)!;
        Assert.StartsWith("ETS-", encapsulatedEl.GetAttribute("Id"), StringComparison.Ordinal);
        Assert.Equal(Convert.ToBase64String(tokenBytes), encapsulatedEl.InnerText);

        // TS- and ETS- share the guid, like the fixture.
        Assert.Equal(
            signatureTimeStampEl.GetAttribute("Id")[3..],
            encapsulatedEl.GetAttribute("Id")[4..]);
    }

    [Fact]
    public async Task AppendSignatureTimeStamp_CalledTwice_ThrowsOnSecondCall()
    {
        var doc = await BuildFinalizedBaselineBDocumentAsync();
        XadesUnsignedProperties.AppendSignatureTimeStamp(doc, [1, 2, 3]);

        Assert.Throws<InvalidOperationException>(
            () => XadesUnsignedProperties.AppendSignatureTimeStamp(doc, [4, 5, 6]));
    }

    [Fact]
    public void AppendSignatureTimeStamp_NoQualifyingProperties_Throws()
    {
        var doc = new XmlDocument();
        doc.LoadXml("<root/>");

        Assert.Throws<InvalidOperationException>(
            () => XadesUnsignedProperties.AppendSignatureTimeStamp(doc, [1, 2, 3]));
    }

    [Fact]
    public async Task AppendSignatureTimeStamp_DoesNotChangeSignatureValueCanonicalBytes()
    {
        // Adding UnsignedProperties mustn't change SignatureValue's canonical form, Canonicalizer
        // only looks at descendants.
        var doc = await BuildFinalizedBaselineBDocumentAsync();
        var nsm = BuildNsm(doc);
        var signatureValueEl = doc.SelectSingleNode("//ds:SignatureValue", nsm)!;
        var imprintBefore = Canonicalizer.CanonicalizeAndDigest(
            signatureValueEl, XadesConstants.Algorithms.ExcC14N, XadesConstants.Algorithms.Sha256);

        XadesUnsignedProperties.AppendSignatureTimeStamp(doc, [9, 9, 9]);

        var imprintAfter = Canonicalizer.CanonicalizeAndDigest(
            signatureValueEl, XadesConstants.Algorithms.ExcC14N, XadesConstants.Algorithms.Sha256);
        Assert.Equal(imprintBefore, imprintAfter);
    }

    [Fact]
    public async Task AppendValidationData_InsertsExpectedStructure()
    {
        var doc = await BuildFinalizedBaselineBDocumentAsync();
        XadesUnsignedProperties.AppendSignatureTimeStamp(doc, [1, 2, 3]);

        using var chain = TestPki.CreateRsaChain();
        var ocspResponseBytes = RandomNumberGenerator.GetBytes(32);

        XadesUnsignedProperties.AppendValidationData(doc, [chain.Signer, chain.Ca], ocspResponseBytes);

        var nsm = BuildNsm(doc);
        var unsignedSignaturePropertiesEl = (XmlElement)doc.SelectSingleNode(
            "//xades:UnsignedProperties/xades:UnsignedSignatureProperties", nsm)!;

        // SignatureTimeStamp, CertificateValues, RevocationValues, in that order, like the fixture.
        Assert.Equal(3, unsignedSignaturePropertiesEl.ChildNodes.Count);
        Assert.Equal("xades:SignatureTimeStamp", unsignedSignaturePropertiesEl.ChildNodes[0]!.Name);
        Assert.Equal("xades:CertificateValues", unsignedSignaturePropertiesEl.ChildNodes[1]!.Name);
        Assert.Equal("xades:RevocationValues", unsignedSignaturePropertiesEl.ChildNodes[2]!.Name);

        var certificateValuesEl = (XmlElement)unsignedSignaturePropertiesEl.ChildNodes[1]!;
        Assert.False(certificateValuesEl.HasAttribute("Id")); // no Id, same as the fixture
        var certEls = certificateValuesEl.SelectNodes("xades:EncapsulatedX509Certificate", nsm)!;
        Assert.Equal(2, certEls.Count);
        Assert.Equal(Convert.ToBase64String(chain.Signer.RawData), certEls[0]!.InnerText);
        Assert.Equal(Convert.ToBase64String(chain.Ca.RawData), certEls[1]!.InnerText);
        Assert.False(((XmlElement)certEls[0]!).HasAttribute("Id"));

        var encapsulatedOcspValueEl = (XmlElement)doc.SelectSingleNode(
            "//xades:RevocationValues/xades:OCSPValues/xades:EncapsulatedOCSPValue", nsm)!;
        Assert.Equal(Convert.ToBase64String(ocspResponseBytes), encapsulatedOcspValueEl.InnerText);
        Assert.False(encapsulatedOcspValueEl.HasAttribute("Id"));
    }

    [Fact]
    public async Task AppendValidationData_CalledTwice_ThrowsOnSecondCall()
    {
        var doc = await BuildFinalizedBaselineBDocumentAsync();
        XadesUnsignedProperties.AppendSignatureTimeStamp(doc, [1, 2, 3]);
        using var chain = TestPki.CreateRsaChain();

        XadesUnsignedProperties.AppendValidationData(doc, [chain.Signer], [4, 5, 6]);

        Assert.Throws<InvalidOperationException>(
            () => XadesUnsignedProperties.AppendValidationData(doc, [chain.Signer], [7, 8, 9]));
    }

    [Fact]
    public async Task AppendValidationData_WithoutSignatureTimeStampFirst_Throws()
    {
        // No AppendSignatureTimeStamp, so UnsignedSignatureProperties doesn't exist yet.
        var doc = await BuildFinalizedBaselineBDocumentAsync();
        using var chain = TestPki.CreateRsaChain();

        Assert.Throws<InvalidOperationException>(
            () => XadesUnsignedProperties.AppendValidationData(doc, [chain.Signer], [1, 2, 3]));
    }

    [Fact]
    public async Task AppendValidationData_EmptyCertificates_ThrowsArgumentException()
    {
        var doc = await BuildFinalizedBaselineBDocumentAsync();
        XadesUnsignedProperties.AppendSignatureTimeStamp(doc, [1, 2, 3]);

        Assert.Throws<ArgumentException>(
            () => XadesUnsignedProperties.AppendValidationData(doc, [], [1, 2, 3]));
    }

    private static async Task<XmlDocument> BuildFinalizedBaselineBDocumentAsync()
    {
        using var chain = TestPki.CreateRsaChain();
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello world"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");

        var signer = new X509DigestSigner(chain.Signer);
        var pending = SignatureBuilder.Prepare(container, chain.Signer);
        var signatureValue = await signer.SignDigestAsync(pending.DigestToSign, pending.DigestAlgorithm);
        var finishedXml = await SignatureBuilder.FinalizeAsync(pending, signatureValue);

        var doc = new XmlDocument { PreserveWhitespace = true };
        doc.LoadXml(Encoding.UTF8.GetString(finishedXml));
        return doc;
    }

    private static XmlDocument LoadRealSignatureDocument(string fixtureFileName)
    {
        using var zip = ZipFile.OpenRead(RepoFixtures.Path(fixtureFileName));
        var signatureEntry = zip.Entries.First(e => e.FullName.StartsWith("META-INF/signatures", StringComparison.Ordinal));
        using var stream = signatureEntry.Open();

        var doc = new XmlDocument { PreserveWhitespace = true };
        doc.Load(stream);
        return doc;
    }

    private static XmlNamespaceManager BuildNsm(XmlDocument doc)
    {
        var nsm = new XmlNamespaceManager(doc.NameTable);
        nsm.AddNamespace("ds", DsNs);
        nsm.AddNamespace("xades", XadesNs);
        return nsm;
    }
}
