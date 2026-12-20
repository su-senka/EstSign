using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml;
using EstSign.Core.Xades;
using Xunit;

namespace EstSign.Core.Tests;

/// <summary>
/// Canonicalize <c>ds:SignedInfo</c> from a real fixture, digest it, and verify
/// <c>ds:SignatureValue</c> against the embedded cert. RSA PKCS#1 v1.5
/// (rsa-lt.asice) and ECDSA raw r||s (ecdsa-lt.asice).
/// </summary>
public class CanonicalizerFixtureTests
{
    private const string DsNs = "http://www.w3.org/2000/09/xmldsig#";

    public static TheoryData<string, HashAlgorithmName, string> RealFixtures => new()
    {
        { "rsa-lt.asice", HashAlgorithmName.SHA256, XadesConstants.Algorithms.Sha256 },
        { "ecdsa-lt.asice", HashAlgorithmName.SHA384, XadesConstants.Algorithms.Sha384 },
    };

    [Theory]
    [MemberData(nameof(RealFixtures))]
    public void CanonicalizedSignedInfoDigest_VerifiesAgainstEmbeddedCertificate(
        string fixtureFileName, HashAlgorithmName hashAlgorithm, string digestAlgorithmUri)
    {
        var (signedInfo, signatureValue, certificate) = LoadSignatureParts(fixtureFileName);

        var digest = Canonicalizer.CanonicalizeAndDigest(signedInfo, XadesConstants.Algorithms.ExcC14N, digestAlgorithmUri);

        var verified = certificate.GetRSAPublicKey() is { } rsa
            ? rsa.VerifyHash(digest, signatureValue, hashAlgorithm, RSASignaturePadding.Pkcs1)
            : certificate.GetECDsaPublicKey()!.VerifyHash(digest, signatureValue);

        Assert.True(verified, $"Signature over the canonicalized SignedInfo did not verify for {fixtureFileName}.");
    }

    [Fact]
    public void Canonicalize_UnsupportedAlgorithm_ThrowsNotSupportedException()
    {
        var (signedInfo, _, _) = LoadSignatureParts("ecdsa-lt.asice");

        Assert.Throws<NotSupportedException>(() =>
            Canonicalizer.Canonicalize(signedInfo, "http://www.w3.org/2006/12/xml-c14n11"));
    }

    [Fact]
    public void CanonicalizeAndDigest_UnsupportedDigestAlgorithm_ThrowsNotSupportedException()
    {
        var (signedInfo, _, _) = LoadSignatureParts("ecdsa-lt.asice");

        Assert.Throws<NotSupportedException>(() =>
            Canonicalizer.CanonicalizeAndDigest(signedInfo, XadesConstants.Algorithms.ExcC14N, "urn:not-a-real-digest"));
    }

    private static (XmlElement SignedInfo, byte[] SignatureValue, X509Certificate2 Certificate) LoadSignatureParts(
        string fixtureFileName)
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

        var signedInfo = (XmlElement)doc.SelectSingleNode("//ds:SignedInfo", nsm)!;
        var signatureValueText = doc.SelectSingleNode("//ds:SignatureValue", nsm)!.InnerText;
        var certificateText = doc.SelectSingleNode("//ds:KeyInfo//ds:X509Certificate", nsm)!.InnerText;

        var certificate = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(certificateText));

        return (signedInfo, Convert.FromBase64String(signatureValueText), certificate);
    }
}
