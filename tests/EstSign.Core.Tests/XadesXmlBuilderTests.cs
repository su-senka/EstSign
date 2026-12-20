using System.IO.Compression;
using System.Security.Cryptography;
using System.Xml;
using EstSign.Core.Xades;
using EstSign.Core.Signing;
using Xunit;

namespace EstSign.Core.Tests;

/// <summary>
/// Structural equality against ecdsa-lt.asice (same elements, nesting and attribute presence, not
/// bytes), plus the digest, encoding and algorithm checks structure alone can't catch.
/// </summary>
public class XadesXmlBuilderTests
{
    private const string DsNs = "http://www.w3.org/2000/09/xmldsig#";

    [Theory]
    [InlineData("data.txt")]
    public void BuildUnsigned_ElementShapeIsASubsetOfTheRealFixtures(string dataFileName)
    {
        using var chain = TestPki.CreateEcdsaChain(System.Security.Cryptography.ECCurve.NamedCurves.nistP384);
        var dataFiles = new[] { new SignedDataFile(dataFileName, "text/plain", "hello"u8.ToArray()) };

        var built = XadesXmlBuilder.BuildUnsigned(dataFiles, chain.Signer, new SignatureOptions());
        var builtSignature = GetSignatureElement(built);
        var builtPaths = CollectElementPaths(builtSignature, "Signature");

        var realSignature = LoadRealSignatureElement("ecdsa-lt.asice");
        var realPaths = CollectElementPaths(realSignature, "Signature");

        // B is a subset of the real LT shape (no UnsignedProperties yet). Every path we write has
        // to exist at the same nesting in the real signature.
        var missing = builtPaths.Except(realPaths).ToList();
        Assert.True(missing.Count == 0, $"Paths present in the built document but not in the real fixture: {string.Join(", ", missing)}");
        Assert.DoesNotContain("Signature/Object/QualifyingProperties/SignedProperties/UnsignedProperties", builtPaths);
    }

    [Fact]
    public void BuildUnsigned_UsesSigningCertificate_NotSigningCertificateV2()
    {
        // SigningCertificate, not V2, see XadesConstants.
        using var chain = TestPki.CreateRsaChain();
        var dataFiles = new[] { new SignedDataFile("data.txt", "text/plain", "hello"u8.ToArray()) };

        var doc = XadesXmlBuilder.BuildUnsigned(dataFiles, chain.Signer, new SignatureOptions());
        var nsm = MakeNsm(doc);

        Assert.NotNull(doc.SelectSingleNode("//xades:SigningCertificate", nsm));
        Assert.Null(doc.SelectSingleNode("//xades:SigningCertificateV2", nsm));
    }

    [Fact]
    public void BuildUnsigned_DataReference_HasNoTransforms_SignedPropertiesReference_Does()
    {
        using var chain = TestPki.CreateRsaChain();
        var dataFiles = new[] { new SignedDataFile("data.txt", "text/plain", "hello"u8.ToArray()) };

        var doc = XadesXmlBuilder.BuildUnsigned(dataFiles, chain.Signer, new SignatureOptions());
        var nsm = MakeNsm(doc);

        var dataReference = (XmlElement)doc.SelectSingleNode("//ds:Reference[@URI='data.txt']", nsm)!;
        Assert.Null(dataReference.SelectSingleNode("ds:Transforms", nsm));

        var signedPropsReference = (XmlElement)doc.SelectSingleNode(
            $"//ds:Reference[@Type='{XadesConstants.SignedPropertiesReferenceType}']", nsm)!;
        Assert.NotNull(signedPropsReference.SelectSingleNode("ds:Transforms/ds:Transform", nsm));
    }

    [Fact]
    public void BuildUnsigned_DataReferenceDigest_MatchesShaOfContentBytes()
    {
        using var chain = TestPki.CreateRsaChain();
        var content = "some data file content"u8.ToArray();
        var dataFiles = new[] { new SignedDataFile("data.txt", "text/plain", content) };

        var doc = XadesXmlBuilder.BuildUnsigned(dataFiles, chain.Signer, new SignatureOptions());
        var nsm = MakeNsm(doc);

        var digestValueText = doc.SelectSingleNode("//ds:Reference[@URI='data.txt']/ds:DigestValue", nsm)!.InnerText;
        Assert.Equal(Convert.ToBase64String(SHA256.HashData(content)), digestValueText);
    }

    [Fact]
    public void BuildUnsigned_SignedPropertiesReferenceDigest_MatchesCanonicalizedSignedProperties()
    {
        using var chain = TestPki.CreateRsaChain();
        var dataFiles = new[] { new SignedDataFile("data.txt", "text/plain", "hello"u8.ToArray()) };

        var doc = XadesXmlBuilder.BuildUnsigned(dataFiles, chain.Signer, new SignatureOptions());
        var nsm = MakeNsm(doc);

        var signedProperties = (XmlElement)doc.SelectSingleNode("//xades:SignedProperties", nsm)!;
        var expectedDigest = Canonicalizer.CanonicalizeAndDigest(
            signedProperties, XadesConstants.Algorithms.ExcC14N, XadesConstants.Algorithms.Sha256);

        var signedPropsReference = (XmlElement)doc.SelectSingleNode(
            $"//ds:Reference[@Type='{XadesConstants.SignedPropertiesReferenceType}']", nsm)!;
        var actualDigestText = signedPropsReference.SelectSingleNode("ds:DigestValue", nsm)!.InnerText;

        Assert.Equal(Convert.ToBase64String(expectedDigest), actualDigestText);
    }

    [Theory]
    [InlineData(true)] // ECDSA
    [InlineData(false)] // RSA
    public void BuildUnsigned_SignatureMethod_MatchesSignerKeyType(bool useEcdsa)
    {
        using var chain = useEcdsa
            ? TestPki.CreateEcdsaChain(System.Security.Cryptography.ECCurve.NamedCurves.nistP384)
            : TestPki.CreateRsaChain();
        var dataFiles = new[] { new SignedDataFile("data.txt", "text/plain", "hello"u8.ToArray()) };

        var doc = XadesXmlBuilder.BuildUnsigned(dataFiles, chain.Signer, new SignatureOptions());
        var nsm = MakeNsm(doc);

        var algorithm = ((XmlElement)doc.SelectSingleNode("//ds:SignatureMethod", nsm)!).GetAttribute("Algorithm");
        Assert.Equal(useEcdsa ? XadesConstants.Algorithms.EcdsaSha384 : XadesConstants.Algorithms.RsaSha256, algorithm);
    }

    [Fact]
    public void BuildUnsigned_NonAsciiDataFileName_ReferenceUriIsPercentEncoded()
    {
        // Data reference URIs go through AsiceEntryName.ToReferenceUri.
        using var chain = TestPki.CreateRsaChain();
        const string dataFileName = "Ülevaade õ.txt";
        var dataFiles = new[] { new SignedDataFile(dataFileName, "text/plain", "hello"u8.ToArray()) };

        var doc = XadesXmlBuilder.BuildUnsigned(dataFiles, chain.Signer, new SignatureOptions());
        var nsm = MakeNsm(doc);

        var expectedUri = AsiceEntryName.ToReferenceUri(dataFileName);
        Assert.NotNull(doc.SelectSingleNode($"//ds:Reference[@URI='{expectedUri}']", nsm));
    }

    [Fact]
    public void BuildUnsigned_OptionalProductionPlaceAndSignerRole_OmittedWhenUnset()
    {
        using var chain = TestPki.CreateRsaChain();
        var dataFiles = new[] { new SignedDataFile("data.txt", "text/plain", "hello"u8.ToArray()) };

        var doc = XadesXmlBuilder.BuildUnsigned(dataFiles, chain.Signer, new SignatureOptions());
        var nsm = MakeNsm(doc);

        Assert.Null(doc.SelectSingleNode("//xades:SignatureProductionPlace", nsm));
        Assert.Null(doc.SelectSingleNode("//xades:SignerRole", nsm));
    }

    [Fact]
    public void BuildUnsigned_OptionalProductionPlaceAndSignerRole_PresentWhenSet()
    {
        using var chain = TestPki.CreateRsaChain();
        var dataFiles = new[] { new SignedDataFile("data.txt", "text/plain", "hello"u8.ToArray()) };
        var options = new SignatureOptions(
            SignerRoles: ["Accountant"],
            ProductionPlace: new ProductionPlace(City: "Tallinn", CountryName: "EE"));

        var doc = XadesXmlBuilder.BuildUnsigned(dataFiles, chain.Signer, options);
        var nsm = MakeNsm(doc);

        Assert.Equal("Tallinn", doc.SelectSingleNode("//xades:SignatureProductionPlace/xades:City", nsm)!.InnerText);
        Assert.Null(doc.SelectSingleNode("//xades:SignatureProductionPlace/xades:StateOrProvince", nsm));
        Assert.Equal("Accountant", doc.SelectSingleNode("//xades:SignerRole/xades:ClaimedRoles/xades:ClaimedRole", nsm)!.InnerText);
    }

    [Fact]
    public void BuildUnsigned_NoDataFiles_ThrowsArgumentException()
    {
        using var chain = TestPki.CreateRsaChain();

        Assert.Throws<ArgumentException>(() =>
            XadesXmlBuilder.BuildUnsigned([], chain.Signer, new SignatureOptions()));
    }

    [Fact]
    public void InsertSignatureValue_WritesBase64IntoSignatureValueElement()
    {
        using var chain = TestPki.CreateRsaChain();
        var dataFiles = new[] { new SignedDataFile("data.txt", "text/plain", "hello"u8.ToArray()) };
        var doc = XadesXmlBuilder.BuildUnsigned(dataFiles, chain.Signer, new SignatureOptions());
        var nsm = MakeNsm(doc);

        Assert.Equal(string.Empty, doc.SelectSingleNode("//ds:SignatureValue", nsm)!.InnerText);

        var fakeSignatureValue = new byte[] { 1, 2, 3, 4, 5 };
        XadesXmlBuilder.InsertSignatureValue(doc, fakeSignatureValue);

        Assert.Equal(Convert.ToBase64String(fakeSignatureValue), doc.SelectSingleNode("//ds:SignatureValue", nsm)!.InnerText);
    }

    private static XmlNamespaceManager MakeNsm(XmlDocument doc)
    {
        var nsm = new XmlNamespaceManager(doc.NameTable);
        nsm.AddNamespace(XadesConstants.Prefixes.DSig, XadesConstants.Namespaces.DSig);
        nsm.AddNamespace(XadesConstants.Prefixes.Xades, XadesConstants.Namespaces.Xades);
        nsm.AddNamespace(XadesConstants.Prefixes.Asic, XadesConstants.Namespaces.Asic);
        return nsm;
    }

    private static XmlElement GetSignatureElement(XmlDocument doc) =>
        doc.DocumentElement!.ChildNodes.Cast<XmlNode>().OfType<XmlElement>().First(e => e.LocalName == "Signature");

    private static XmlElement LoadRealSignatureElement(string fixtureFileName)
    {
        using var zip = new ZipArchive(File.OpenRead(RepoFixtures.Path(fixtureFileName)), ZipArchiveMode.Read);
        var entry = zip.Entries.First(e => e.FullName.StartsWith("META-INF/signatures", StringComparison.Ordinal));

        var doc = new XmlDocument { PreserveWhitespace = true };
        using (var stream = entry.Open())
        {
            doc.Load(stream);
        }

        var nsm = new XmlNamespaceManager(doc.NameTable);
        nsm.AddNamespace("ds", DsNs);
        return (XmlElement)doc.SelectSingleNode("//ds:Signature", nsm)!;
    }

    /// <summary>Every element's local-name path from <paramref name="root"/>, ignoring attributes and order.</summary>
    private static HashSet<string> CollectElementPaths(XmlElement root, string rootName)
    {
        var paths = new HashSet<string>(StringComparer.Ordinal) { rootName };
        void Visit(XmlNode node, string path)
        {
            foreach (var child in node.ChildNodes.Cast<XmlNode>().OfType<XmlElement>())
            {
                var childPath = $"{path}/{child.LocalName}";
                paths.Add(childPath);
                Visit(child, childPath);
            }
        }

        Visit(root, rootName);
        return paths;
    }
}
