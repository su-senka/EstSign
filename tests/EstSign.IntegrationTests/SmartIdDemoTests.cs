using System.Security.Cryptography.X509Certificates;
using EstSign.Core;
using EstSign.Core.Ocsp;
using EstSign.Core.Timestamping;
using EstSign.Siva;
using EstSign.SmartId;
using Xunit;

namespace EstSign.IntegrationTests;

/// <summary>
/// Smart-ID demo signs a file end to end and local SiVa reports it fully valid. A real Smart-ID
/// cert, a real RFC 3161 timestamp and a real OCSP response give a Baseline LT signature, where a
/// bare B container gets <c>TOTAL-FAILED</c>/<c>FORMAT_FAILURE</c> (see
/// <c>SivaValidationReport</c>'s remarks).
/// </summary>
public class SmartIdDemoTests
{
    [EndToEndFact]
    public async Task SmartIdSignedContainer_WithRealTimestampAndOcsp_SiVaReportsTotalPassed()
    {
        using var smartIdHttpClient = new HttpClient();
        var smartIdClient = new SmartIdClient(smartIdHttpClient);
        using var signerCertificate = await smartIdClient.GetSignerCertificateAsync(SmartIdClient.DemoTestDocumentNumber);

        // The issuer is needed for the CertID and for CertificateValues. It comes from the signer
        // cert's AIA CA Issuers URI like a real client would do it. TestPki certs don't have one.
        var aia = signerCertificate.Extensions.OfType<X509AuthorityInformationAccessExtension>().Single();
        var caIssuerUri = Assert.Single(aia.EnumerateCAIssuersUris());
        using var issuerHttpClient = new HttpClient();
        var issuerBytes = await issuerHttpClient.GetByteArrayAsync(caIssuerUri);
        using var issuerCertificate = X509CertificateLoader.LoadCertificate(issuerBytes);

        var signer = new SmartIdSigner(smartIdClient, SmartIdClient.DemoTestDocumentNumber, signerCertificate);

        var container = AsiceContainer.Create();
        using (var data = new MemoryStream("EstSign.NET demo - Smart-ID signed, timestamped, and OCSP-validated."u8.ToArray()))
        {
            container.AddDataFile("hello.txt", data, "text/plain");
        }

        using var tsaHttpClient = new HttpClient();
        var timestampClient = new Rfc3161TimestampClient(tsaHttpClient);
        using var ocspHttpClient = new HttpClient();
        var ocspClient = new OcspClient(ocspHttpClient);

        await container.SignAsync(
            signer,
            timestampClient: timestampClient,
            ocspClient: ocspClient,
            issuerCertificate: issuerCertificate);

        // Offline first, before asking SiVa.
        var localSignature = Assert.Single(container.Signatures);
        Assert.True(localSignature.VerifySignatureValue());
        Assert.NotNull(localSignature.SignatureTimestamp);
        Assert.Equal(2, localSignature.CertificateValues.Count);
        Assert.Single(localSignature.OcspResponses);

        using var output = new MemoryStream();
        container.Save(output);
        var containerBytes = output.ToArray();

        using var sivaHttpClient = new HttpClient();
        var siva = new SivaClient(sivaHttpClient);
        var report = await siva.ValidateAsync(containerBytes, "m3-demo.asice");

        var signature = Assert.Single(report.Signatures);

        Assert.Equal("XAdES_BASELINE_LT", signature.SignatureFormat);
        Assert.Equal(SivaSignatureReport.Indications.TotalPassed, signature.Indication);
        Assert.Null(signature.SubIndication);
        Assert.Empty(signature.Errors);
    }
}
