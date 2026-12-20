using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EstSign.Core;
using EstSign.Core.Signing;
using EstSign.Core.Timestamping;
using EstSign.Siva;
using Xunit;

namespace EstSign.IntegrationTests;

/// <summary>
/// With a real SignatureTimeStamp, local SiVa's <c>signatureFormat</c> reads
/// <c>XAdES_BASELINE_T</c>, up from <c>XAdES_BASELINE_B</c> in <see cref="BaselineBDemoTests"/>.
/// </summary>
// Local key + real demo TSA timestamp. A real timestamp is enough to clear POLv4's FORMAT_FAILURE,
// SiVa now says INDETERMINATE / NO_CERTIFICATE_CHAIN_FOUND. It's trust and revocation data that
// need LT, not the format check.
public class BaselineTDemoTests
{
    [EndToEndFact]
    public async Task TestPkiSignedContainer_WithRealTimestamp_SiVaReportsBaselineT()
    {
        using var signerCertificate = CreateDemoSignerCertificate();

        var container = AsiceContainer.Create();
        using (var data = new MemoryStream("EstSign.NET Baseline T demo - signed and timestamped."u8.ToArray()))
        {
            container.AddDataFile("hello.txt", data, "text/plain");
        }

        using var tsaHttpClient = new HttpClient();
        var timestampClient = new Rfc3161TimestampClient(tsaHttpClient);
        await container.SignAsync(new X509DigestSigner(signerCertificate), timestampClient: timestampClient);

        // Offline first: the signature verifies and the token's imprint is SHA-256 over the
        // canonicalized SignatureValue element.
        var localSignature = Assert.Single(container.Signatures);
        Assert.True(localSignature.VerifySignatureValue());
        Assert.NotNull(localSignature.SignatureTimestamp);

        using var output = new MemoryStream();
        container.Save(output);
        var containerBytes = output.ToArray();

        using var sivaHttpClient = new HttpClient();
        var siva = new SivaClient(sivaHttpClient);
        var report = await siva.ValidateAsync(containerBytes, "m3-step2-demo.asice");

        var signature = Assert.Single(report.Signatures);

        // SiVa classifies it as T now.
        Assert.Equal("XAdES_BASELINE_T", signature.SignatureFormat);

        // No FORMAT_FAILURE any more, only the untrusted chain.
        Assert.Equal(SivaSignatureReport.Indications.Indeterminate, signature.Indication);
        Assert.Equal(SivaSignatureReport.SubIndications.NoCertificateChainFound, signature.SubIndication);

        // Only the untrusted chain complaint, no structural, hash or format errors.
        Assert.NotEmpty(signature.Errors);
        Assert.All(signature.Errors, error => Assert.True(
            error.Contains("not trusted", StringComparison.OrdinalIgnoreCase) ||
            error.Contains("trusted list", StringComparison.OrdinalIgnoreCase),
            $"Unexpected SiVa error (a real structural problem, not the known untrusted-chain one): {error}"));
    }

    /// <summary>Duplicated from BaselineBDemoTests — see that class for why this isn't shared.</summary>
    private static X509Certificate2 CreateDemoSignerCertificate()
    {
        using var caKey = RSA.Create(2048);
        var caRequest = new CertificateRequest(
            new X500DistinguishedName("CN=EstSign Demo Root CA, O=EstSign, C=EE"),
            caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var ca = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(1));

        using var leafKey = RSA.Create(2048);
        var leafRequest = new CertificateRequest(
            new X500DistinguishedName("CN=EstSign Demo Signer, O=EstSign, C=EE"),
            leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.NonRepudiation, true));

        using var issued = leafRequest.Create(
            ca, DateTimeOffset.UtcNow.AddMinutes(-5), new DateTimeOffset(ca.NotAfter.ToUniversalTime()),
            RandomNumberGenerator.GetBytes(16));
        return issued.CopyWithPrivateKey(leafKey);
    }
}
