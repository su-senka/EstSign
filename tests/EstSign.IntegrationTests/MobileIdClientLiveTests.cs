using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EstSign.MobileId;
using Xunit;

namespace EstSign.IntegrationTests;

/// <summary>
/// Live round trip against SK's demo Mobile-ID REST API. Requires
/// <c>SK_DEMO_OPT_IN=1</c>; otherwise skipped, not failed — see <see cref="SkDemoFactAttribute"/>.
/// Request construction, response parsing and the full result-to-exception mapping are covered
/// offline in <c>EstSign.MobileId.Tests.MobileIdClientTests</c>.
/// </summary>
/// <remarks>
/// SK's published test number auto-signs, so nothing here waits for a human to touch a phone.
/// </remarks>
public class MobileIdClientLiveTests
{
    private const string DigestAlgorithm = "http://www.w3.org/2001/04/xmlenc#sha256";

    [SkDemoFact]
    public async Task GetSignerCertificateAsync_AgainstDemo_ReturnsAnEcCertificateThatCanReachItsOwnResponder()
    {
        using var httpClient = new HttpClient();
        var client = new MobileIdClient(httpClient);

        using var certificate = await client.GetSignerCertificateAsync(
            MobileIdClient.DemoTestPhoneNumber, MobileIdClient.DemoTestNationalIdentityNumber);

        // EC, not RSA. Smart-ID is RSA only.
        Assert.NotNull(certificate.GetECDsaPublicKey());
        Assert.Null(certificate.GetRSAPublicKey());
        Assert.Contains(MobileIdClient.DemoTestNationalIdentityNumber, certificate.Subject, StringComparison.Ordinal);

        // The demo cert has both AIA URIs and the OCSP responder answered good for it (2026-09-24),
        // so the demo can be LT.
        var aia = Assert.Single(certificate.Extensions.OfType<X509AuthorityInformationAccessExtension>());
        Assert.NotEmpty(aia.EnumerateOcspUris());
        Assert.NotEmpty(aia.EnumerateCAIssuersUris());
    }

    [SkDemoFact]
    public async Task SignDigestAsync_AgainstDemo_ReturnsRawEcdsaSignatureThatVerifies()
    {
        using var httpClient = new HttpClient();
        var client = new MobileIdClient(httpClient);

        using var certificate = await client.GetSignerCertificateAsync(
            MobileIdClient.DemoTestPhoneNumber, MobileIdClient.DemoTestNationalIdentityNumber);
        var digest = SHA256.HashData("EstSign Mobile-ID live integration test"u8);

        string? reportedVc = null;
        var signatureValue = await client.SignDigestAsync(
            MobileIdClient.DemoTestPhoneNumber, MobileIdClient.DemoTestNationalIdentityNumber,
            certificate, digest, DigestAlgorithm,
            verificationCode: new Progress<string>(vc => reportedVc = vc),
            displayText: "EstSign live test");

        // Computed, not relayed, the signature response has no vc field.
        Assert.Equal(MobileIdClient.CalculateVerificationCode(digest), reportedVc);

        // 64 bytes of raw r||s on P-256.
        Assert.Equal(64, signatureValue.Length);

        // SignDigestAsync would have thrown if this didn't verify. Check anyway, don't take the
        // code under test's word for it.
        using var ecdsa = certificate.GetECDsaPublicKey()!;
        Assert.True(ecdsa.VerifyHash(digest, signatureValue));
    }
}
