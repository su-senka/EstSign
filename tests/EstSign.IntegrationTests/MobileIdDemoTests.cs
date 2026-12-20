using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using EstSign.Core;
using EstSign.Core.Ocsp;
using EstSign.Core.Timestamping;
using EstSign.MobileId;
using EstSign.Siva;
using Xunit;

namespace EstSign.IntegrationTests;

/// <summary>
/// A container signed end to end with SK's Mobile-ID demo number, timestamped, OCSP-checked, and
/// reported fully valid by local SiVa.
/// </summary>
/// <remarks>
/// First container signed with an external ECDSA key, Smart-ID is RSA only. So the asserts pin that
/// <c>EstSign.Core</c> picked the ECDSA signature method from the key type by itself, and that the
/// 64-byte raw <c>r||s</c> went into <c>ds:SignatureValue</c> as is. Core needed no changes for it.
/// </remarks>
public class MobileIdDemoTests
{
    [EndToEndFact]
    public async Task MobileIdSignedContainer_WithRealTimestampAndOcsp_SiVaReportsTotalPassed()
    {
        using var mobileIdHttpClient = new HttpClient();
        var mobileIdClient = new MobileIdClient(mobileIdHttpClient);
        using var signerCertificate = await mobileIdClient.GetSignerCertificateAsync(
            MobileIdClient.DemoTestPhoneNumber, MobileIdClient.DemoTestNationalIdentityNumber);

        // Same AIA discovery as SmartIdDemoTests. The MID demo cert has both AIA URIs and its responder
        // answers good, which is what makes this LT.
        var aia = signerCertificate.Extensions.OfType<X509AuthorityInformationAccessExtension>().Single();
        var caIssuerUri = Assert.Single(aia.EnumerateCAIssuersUris());
        using var issuerHttpClient = new HttpClient();
        using var issuerCertificate = X509CertificateLoader.LoadCertificate(await issuerHttpClient.GetByteArrayAsync(caIssuerUri));

        string? reportedVerificationCode = null;
        var signer = new MobileIdSigner(
            mobileIdClient,
            MobileIdClient.DemoTestPhoneNumber,
            MobileIdClient.DemoTestNationalIdentityNumber,
            signerCertificate)
        {
            VerificationCode = new Progress<string>(vc => reportedVerificationCode = vc),
            DisplayText = "EstSign demo",
        };

        var container = AsiceContainer.Create();
        using (var data = new MemoryStream("EstSign.NET demo - Mobile-ID signed, timestamped, and OCSP-validated."u8.ToArray()))
        {
            container.AddDataFile("hello.txt", data, "text/plain");
        }

        using var tsaHttpClient = new HttpClient();
        using var ocspHttpClient = new HttpClient();

        // SignAsync doesn't know this is a phone, or that it signs with EC.
        await container.SignAsync(
            signer,
            timestampClient: new Rfc3161TimestampClient(tsaHttpClient),
            ocspClient: new OcspClient(ocspHttpClient),
            issuerCertificate: issuerCertificate);

        Assert.NotNull(reportedVerificationCode);
        Assert.Equal(4, reportedVerificationCode!.Length);

        // Offline first, before asking SiVa.
        var localSignature = Assert.Single(container.Signatures);
        Assert.True(localSignature.VerifySignatureValue());
        Assert.NotNull(localSignature.SignatureTimestamp);
        Assert.Equal(2, localSignature.CertificateValues.Count);
        Assert.Single(localSignature.OcspResponses);

        // Algorithm picked by Core from the key type, nothing told it this signer is different.
        Assert.Equal("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256", localSignature.SignatureMethod);

        using var output = new MemoryStream();
        container.Save(output);
        var containerBytes = output.ToArray();

        // 64 bytes is raw r||s on P-256. DER would be ~70 and variable, and wouldn't validate.
        Assert.Equal(64, ExtractSignatureValue(containerBytes).Length);

        using var sivaHttpClient = new HttpClient();
        var siva = new SivaClient(sivaHttpClient);
        var report = await siva.ValidateAsync(containerBytes, "m4-demo.asice");

        var signature = Assert.Single(report.Signatures);

        Assert.Equal("XAdES_BASELINE_LT", signature.SignatureFormat);
        Assert.Equal(SivaSignatureReport.Indications.TotalPassed, signature.Indication);
        Assert.Null(signature.SubIndication);
        Assert.Empty(signature.Errors);
    }

    private static byte[] ExtractSignatureValue(byte[] containerBytes)
    {
        using var stream = new MemoryStream(containerBytes);
        using var zip = new System.IO.Compression.ZipArchive(stream, System.IO.Compression.ZipArchiveMode.Read);
        var entry = zip.Entries.Single(e => e.FullName.StartsWith("META-INF/signatures", StringComparison.Ordinal));
        using var entryStream = entry.Open();
        using var buffer = new MemoryStream();
        entryStream.CopyTo(buffer);

        var xml = Encoding.UTF8.GetString(buffer.ToArray());
        var match = Regex.Match(xml, "<ds:SignatureValue[^>]*>([^<]+)</ds:SignatureValue>");
        Assert.True(match.Success);
        return Convert.FromBase64String(match.Groups[1].Value);
    }
}
