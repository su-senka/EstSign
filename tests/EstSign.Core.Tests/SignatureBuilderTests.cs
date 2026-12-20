using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;
using EstSign.Core.Signing;
using EstSign.Core.Xades;
using Xunit;

namespace EstSign.Core.Tests;

/// <summary>
/// The digest Prepare returns equals a hash of the canonicalized SignedInfo computed independently,
/// straight through XmlDsigExcC14NTransform + SHA256/384.HashData without Canonicalizer, same as
/// CanonicalizerFixtureTests.
/// </summary>
public class SignatureBuilderTests
{
    private const string DsNs = "http://www.w3.org/2000/09/xmldsig#";

    public static TheoryData<bool, HashAlgorithmName, string, string> AlgorithmCases => new()
    {
        { false, HashAlgorithmName.SHA256, XadesConstants.Algorithms.RsaSha256, XadesConstants.Algorithms.Sha256 }, // RSA
        { true, HashAlgorithmName.SHA384, XadesConstants.Algorithms.EcdsaSha384, XadesConstants.Algorithms.Sha384 }, // ECDSA P-384
    };

    [Theory]
    [MemberData(nameof(AlgorithmCases))]
    public void Prepare_DigestToSign_MatchesIndependentlyComputedCanonicalizedSignedInfoDigest(
        bool useEcdsa, HashAlgorithmName hashAlgorithm, string expectedSignatureAlgorithm, string expectedDigestAlgorithm)
    {
        using var chain = useEcdsa
            ? TestPki.CreateEcdsaChain(ECCurve.NamedCurves.nistP384)
            : TestPki.CreateRsaChain();

        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello world"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");

        var pending = SignatureBuilder.Prepare(container, chain.Signer);

        Assert.Equal(expectedSignatureAlgorithm, pending.SignatureAlgorithm);
        Assert.Equal(expectedDigestAlgorithm, pending.DigestAlgorithm);

        // Re-derive it independently: re-parse the XML, canonicalize SignedInfo with
        // XmlDsigExcC14NTransform and hash it, no production code involved.
        var reparsed = new XmlDocument { PreserveWhitespace = true };
        reparsed.LoadXml(Encoding.UTF8.GetString(pending.UnsignedSignatureXml));
        var nsm = new XmlNamespaceManager(reparsed.NameTable);
        nsm.AddNamespace("ds", DsNs);
        var signedInfo = (XmlElement)reparsed.SelectSingleNode("//ds:SignedInfo", nsm)!;

        var detachedDoc = new XmlDocument { PreserveWhitespace = true };
        var imported = detachedDoc.ImportNode(signedInfo, deep: true);
        detachedDoc.AppendChild(imported);
        var transform = new XmlDsigExcC14NTransform();
        transform.LoadInput(detachedDoc);
        using var outputStream = (Stream)transform.GetOutput(typeof(Stream));
        using var canonicalBuffer = new MemoryStream();
        outputStream.CopyTo(canonicalBuffer);

        var expectedDigest = hashAlgorithm == HashAlgorithmName.SHA384
            ? SHA384.HashData(canonicalBuffer.ToArray())
            : SHA256.HashData(canonicalBuffer.ToArray());

        Assert.Equal(expectedDigest, pending.DigestToSign);
    }

    [Fact]
    public void Prepare_UnsignedSignatureXml_HasEmptySignatureValue()
    {
        using var chain = TestPki.CreateRsaChain();
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");

        var pending = SignatureBuilder.Prepare(container, chain.Signer);

        var doc = new XmlDocument { PreserveWhitespace = true };
        doc.LoadXml(Encoding.UTF8.GetString(pending.UnsignedSignatureXml));
        var nsm = new XmlNamespaceManager(doc.NameTable);
        nsm.AddNamespace("ds", DsNs);

        Assert.Equal(string.Empty, doc.SelectSingleNode("//ds:SignatureValue", nsm)!.InnerText);
    }

    [Fact]
    public void Prepare_ContainerWithNoDataFiles_ThrowsArgumentException()
    {
        using var chain = TestPki.CreateRsaChain();
        var container = AsiceContainer.Create();

        Assert.Throws<ArgumentException>(() => SignatureBuilder.Prepare(container, chain.Signer));
    }

    [Fact]
    public void Prepare_NullContainer_Throws()
    {
        using var chain = TestPki.CreateRsaChain();
        Assert.Throws<ArgumentNullException>(() => SignatureBuilder.Prepare(null!, chain.Signer));
    }
}
