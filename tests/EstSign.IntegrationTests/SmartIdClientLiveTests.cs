using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EstSign.Core;
using EstSign.SmartId;
using Xunit;

namespace EstSign.IntegrationTests;

/// <summary>
/// Live round trip against SK's demo Smart-ID RP API. Requires
/// <c>SK_DEMO_OPT_IN=1</c>; otherwise skipped, not failed — see <see cref="SkDemoFactAttribute"/>.
/// The offline coverage of request construction / response parsing / exception mapping /
/// signature-forgery rejection lives in <c>EstSign.SmartId.Tests.SmartIdClientTests</c>.
/// </summary>
public class SmartIdClientLiveTests
{
    [SkDemoFact]
    public async Task GetSignerCertificateAsync_AgainstDemo_ReturnsUsableCertificate()
    {
        using var httpClient = new HttpClient();
        var client = new SmartIdClient(httpClient);

        using var certificate = await client.GetSignerCertificateAsync(SmartIdClient.DemoTestDocumentNumber);

        Assert.NotNull(certificate.GetRSAPublicKey());
        Assert.Contains("PNOEE-40404040009", certificate.Subject, StringComparison.Ordinal);
    }

    [SkDemoFact]
    public async Task SignDigestAsync_AgainstDemo_ReturnsVerifiedSignature()
    {
        using var httpClient = new HttpClient();
        var client = new SmartIdClient(httpClient);

        using var certificate = await client.GetSignerCertificateAsync(SmartIdClient.DemoTestDocumentNumber);
        var digest = SHA256.HashData("EstSign Smart-ID live integration test"u8);

        string? reportedVc = null;
        var signatureValue = await client.SignDigestAsync(
            SmartIdClient.DemoTestDocumentNumber, certificate, digest,
            "http://www.w3.org/2001/04/xmlenc#sha256",
            verificationCode: new Progress<string>(vc => reportedVc = vc));

        Assert.NotNull(reportedVc);
        // SignDigestAsync would have thrown if this didn't verify. Check anyway.
        using var rsa = certificate.GetRSAPublicKey()!;
        Assert.True(rsa.VerifyHash(digest, signatureValue, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }

    [SkDemoFact]
    public async Task SignAsync_WithSmartIdSigner_ProducesAContainerThatParsesAndVerifies()
    {
        using var httpClient = new HttpClient();
        var client = new SmartIdClient(httpClient);
        using var certificate = await client.GetSignerCertificateAsync(SmartIdClient.DemoTestDocumentNumber);

        var signer = new SmartIdSigner(client, SmartIdClient.DemoTestDocumentNumber, certificate);

        var container = AsiceContainer.Create();
        using (var data = new MemoryStream("EstSign - signed via Smart-ID demo."u8.ToArray()))
        {
            container.AddDataFile("hello.txt", data, "text/plain");
        }

        // SignAsync doesn't know it's talking to a Smart-ID session.
        await container.SignAsync(signer);

        var signature = Assert.Single(container.Signatures);
        Assert.True(signature.VerifySignatureValue());
        Assert.Equal(certificate.Thumbprint, signature.SignerCertificate.Thumbprint);

        using var output = new MemoryStream();
        container.Save(output);
        output.Position = 0;
        var reopened = AsiceContainer.Open(output);
        var reopenedSignature = Assert.Single(reopened.Signatures);
        Assert.True(reopenedSignature.VerifySignatureValue());
    }

    [SkDemoTheory]
    [InlineData("PNOEE-30403039917-MOCK-Q", typeof(SmartIdUserRefusedException))]
    [InlineData("PNOEE-30403039972-MOCK-Q", typeof(SmartIdWrongVerificationCodeException))]
    [InlineData("PNOEE-30403039983-MOCK-Q", typeof(SmartIdTimeoutException))]
    public async Task SignDigestAsync_AgainstDemoNegativeOutcomeAccounts_ThrowsExpectedException(
        string documentNumber, Type expectedExceptionType)
    {
        using var httpClient = new HttpClient();
        var client = new SmartIdClient(httpClient);
        using var certificate = await client.GetSignerCertificateAsync(documentNumber);
        var digest = SHA256.HashData("EstSign Smart-ID negative-path test"u8);

        var ex = await Assert.ThrowsAnyAsync<SmartIdException>(
            () => client.SignDigestAsync(documentNumber, certificate, digest, "http://www.w3.org/2001/04/xmlenc#sha256"));
        Assert.IsType(expectedExceptionType, ex);
    }
}
