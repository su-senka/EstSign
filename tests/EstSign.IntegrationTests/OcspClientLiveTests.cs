using System.IO.Compression;
using System.Security.Cryptography.X509Certificates;
using System.Xml;
using EstSign.Core.Ocsp;
using Xunit;

namespace EstSign.IntegrationTests;

/// <summary>
/// Live round trip against SK's demo AIA responder. Requires
/// <c>SK_DEMO_OPT_IN=1</c>; otherwise skipped, not failed — see <see cref="SkDemoFactAttribute"/>.
/// The offline coverage of request building / response parsing / signature verification lives in
/// <c>EstSign.Core.Tests.OcspClientTests</c>, against recorded fixtures.
/// </summary>
public class OcspClientLiveTests
{
    [SkDemoFact]
    public async Task CheckAsync_AgainstDemoResponder_ReturnsGood()
    {
        // ecdsa-lt, rsa-lt's signer has no AIA (see tests/fixtures/README.md).
        var (signer, issuer) = ExtractSignerAndIssuer(RepoFixtures.Path("ecdsa-lt.asice"));
        using var _1 = signer;
        using var _2 = issuer;

        using var httpClient = new HttpClient();
        var client = new OcspClient(httpClient);

        // Found through AIA, no explicit responder URL.
        var result = await client.CheckAsync(signer, issuer);

        Assert.Equal(OcspCertificateStatus.Good, result.Status);
        Assert.NotEmpty(result.RawResponse);
    }

    private static (X509Certificate2 Signer, X509Certificate2 Issuer) ExtractSignerAndIssuer(string containerPath)
    {
        byte[] xmlBytes;
        using (var zip = ZipFile.OpenRead(containerPath))
        {
            var entry = zip.Entries.First(e => e.FullName.StartsWith("META-INF/signatures", StringComparison.Ordinal));
            using var s = entry.Open();
            using var ms = new MemoryStream();
            s.CopyTo(ms);
            xmlBytes = ms.ToArray();
        }

        var doc = new XmlDocument();
        using (var ms = new MemoryStream(xmlBytes)) doc.Load(ms);
        var nsm = new XmlNamespaceManager(doc.NameTable);
        nsm.AddNamespace("ds", "http://www.w3.org/2000/09/xmldsig#");
        nsm.AddNamespace("xades", "http://uri.etsi.org/01903/v1.3.2#");

        var signerB64 = doc.SelectSingleNode("//ds:X509Certificate", nsm)!.InnerText.Trim();
        var signer = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(signerB64));

        X509Certificate2? issuer = null;
        foreach (XmlElement encCert in doc.SelectNodes("//xades:EncapsulatedX509Certificate", nsm)!)
        {
            var cert = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(encCert.InnerText.Trim()));
            if (cert.Subject == signer.Issuer)
            {
                issuer = cert;
                break;
            }

            cert.Dispose();
        }

        return (signer, issuer ?? throw new InvalidOperationException("Issuer certificate not found among embedded xades:CertificateValues."));
    }
}
