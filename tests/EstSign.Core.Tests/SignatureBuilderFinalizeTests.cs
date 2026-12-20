using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;
using EstSign.Core.Signing;
using Xunit;

namespace EstSign.Core.Tests;

/// <summary>
/// A container signed with a local test key verifies offline, re-derived here rather than trusting
/// FinalizeAsync's own check.
/// </summary>
public class SignatureBuilderFinalizeTests
{
    private const string DsNs = "http://www.w3.org/2000/09/xmldsig#";

    public static TheoryData<bool, ECCurve?> AlgorithmCases => new()
    {
        { false, null }, // RSA
        { true, ECCurve.NamedCurves.nistP256 },
        { true, ECCurve.NamedCurves.nistP384 },
    };

    [Theory]
    [MemberData(nameof(AlgorithmCases))]
    public async Task FullSignFlow_VerifiesOfflineIndependently(bool useEcdsa, ECCurve? curve)
    {
        using var chain = useEcdsa ? TestPki.CreateEcdsaChain(curve!.Value) : TestPki.CreateRsaChain();
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello world"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");

        var signer = new X509DigestSigner(chain.Signer);
        var pending = SignatureBuilder.Prepare(container, chain.Signer);
        var signatureValue = await signer.SignDigestAsync(pending.DigestToSign, pending.DigestAlgorithm);
        var finishedXml = await SignatureBuilder.FinalizeAsync(pending, signatureValue);

        Assert.True(VerifyIndependently(finishedXml), "The finalized signature did not verify independently.");
    }

    [Fact]
    public async Task FinalizeAsync_WrongSignatureValue_ThrowsSignatureVerificationFailedException()
    {
        using var chain = TestPki.CreateRsaChain();
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello world"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");

        var pending = SignatureBuilder.Prepare(container, chain.Signer);
        var garbageSignatureValue = new byte[256]; // right length for RSA-2048, wrong content

        await Assert.ThrowsAsync<SignatureVerificationFailedException>(
            () => SignatureBuilder.FinalizeAsync(pending, garbageSignatureValue));
    }

    [Fact]
    public async Task FinalizeAsync_SignatureFromADifferentDigest_ThrowsSignatureVerificationFailedException()
    {
        // A real signature value over a different digest, the tampering case the exception's docs
        // describe.
        using var chain = TestPki.CreateRsaChain();
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello world"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");

        var pending = SignatureBuilder.Prepare(container, chain.Signer);
        var signer = new X509DigestSigner(chain.Signer);
        var wrongDigest = SHA256.HashData("a completely different message"u8.ToArray());
        var signatureOverWrongDigest = await signer.SignDigestAsync(wrongDigest, pending.DigestAlgorithm);

        await Assert.ThrowsAsync<SignatureVerificationFailedException>(
            () => SignatureBuilder.FinalizeAsync(pending, signatureOverWrongDigest));
    }

    [Fact]
    public async Task FinalizeAsync_NullArguments_Throw()
    {
        using var chain = TestPki.CreateRsaChain();
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");
        var pending = SignatureBuilder.Prepare(container, chain.Signer);

        await Assert.ThrowsAsync<ArgumentNullException>(() => SignatureBuilder.FinalizeAsync(null!, [1, 2, 3]));
        await Assert.ThrowsAsync<ArgumentNullException>(() => SignatureBuilder.FinalizeAsync(pending, null!));
    }

    /// <summary>
    /// Re-parses the finished XML from scratch and verifies ds:SignatureValue against the
    /// embedded certificate, using raw XmlDsigExcC14NTransform + SHA256/384.HashData directly —
    /// no call into Canonicalizer or any other production verification path.
    /// </summary>
    private static bool VerifyIndependently(byte[] finishedXmlBytes)
    {
        var doc = new XmlDocument { PreserveWhitespace = true };
        doc.LoadXml(Encoding.UTF8.GetString(finishedXmlBytes));
        var nsm = new XmlNamespaceManager(doc.NameTable);
        nsm.AddNamespace("ds", DsNs);

        var signedInfo = (XmlElement)doc.SelectSingleNode("//ds:SignedInfo", nsm)!;
        var signatureMethod = ((XmlElement)doc.SelectSingleNode("//ds:SignatureMethod", nsm)!).GetAttribute("Algorithm");
        var signatureValue = Convert.FromBase64String(doc.SelectSingleNode("//ds:SignatureValue", nsm)!.InnerText);
        var certificateBytes = Convert.FromBase64String(doc.SelectSingleNode("//ds:X509Certificate", nsm)!.InnerText);

        Assert.NotEmpty(signatureValue); // sanity: something got inserted

        using var certificate = X509CertificateLoader.LoadCertificate(certificateBytes);

        var detachedDoc = new XmlDocument { PreserveWhitespace = true };
        var imported = detachedDoc.ImportNode(signedInfo, deep: true);
        detachedDoc.AppendChild(imported);
        var transform = new XmlDsigExcC14NTransform();
        transform.LoadInput(detachedDoc);
        using var outputStream = (Stream)transform.GetOutput(typeof(Stream));
        using var canonicalBuffer = new MemoryStream();
        outputStream.CopyTo(canonicalBuffer);
        var canonicalBytes = canonicalBuffer.ToArray();

        return signatureMethod switch
        {
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" =>
                certificate.GetRSAPublicKey()!.VerifyData(canonicalBytes, signatureValue, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
            "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256" =>
                certificate.GetECDsaPublicKey()!.VerifyData(canonicalBytes, signatureValue, HashAlgorithmName.SHA256),
            "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384" =>
                certificate.GetECDsaPublicKey()!.VerifyData(canonicalBytes, signatureValue, HashAlgorithmName.SHA384),
            _ => throw new NotSupportedException($"Unexpected SignatureMethod: {signatureMethod}"),
        };
    }
}
