using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EstSign.Core;
using EstSign.Core.Signing;
using EstSign.Siva;
using Xunit;

namespace EstSign.IntegrationTests;

/// <summary>
/// Sign a container with a local test key and validate it against local SiVa.
/// </summary>
// Signs with a local test key and asks SiVa. A bare Baseline B container doesn't come back
// INDETERMINATE / NO_CERTIFICATE_CHAIN_FOUND, it comes back:
//
//   indication     TOTAL-FAILED
//   subIndication  FORMAT_FAILURE
//   errors         "The signature does not correspond to the expected format(s)!"
//                  plus the untrusted chain errors
//
// That's POLv4 not allowing B (DSS FormatCheck, BBB_FC_IEFF), not a structural problem, see
// SivaValidationReport. So the test checks that the format is classified right and that nothing
// else is wrong, no hash or reference errors.
public class BaselineBDemoTests
{
    [IntegrationFact]
    public async Task TestPkiSignedContainer_SiVaClassifiesItCorrectly_WithNoStructuralErrors()
    {
        using var signerCertificate = CreateDemoSignerCertificate();

        var container = AsiceContainer.Create();
        using (var data = new MemoryStream("EstSign.NET demo - signed with a local test key."u8.ToArray()))
        {
            container.AddDataFile("hello.txt", data, "text/plain");
        }

        await container.SignAsync(new X509DigestSigner(signerCertificate));

        // Offline verify first, before asking SiVa.
        var localSignature = Assert.Single(container.Signatures);
        Assert.True(localSignature.VerifySignatureValue());

        using var output = new MemoryStream();
        container.Save(output);
        var containerBytes = output.ToArray();

        using var httpClient = new HttpClient();
        var siva = new SivaClient(httpClient);
        var report = await siva.ValidateAsync(containerBytes, "m2-demo.asice");

        var signature = Assert.Single(report.Signatures);

        // SiVa parses it and classifies it correctly.
        Assert.Equal("XAdES_BASELINE_B", signature.SignatureFormat);
        Assert.Equal(SivaSignatureReport.Indications.TotalFailed, signature.Indication);
        Assert.Equal(SivaSignatureReport.SubIndications.FormatFailure, signature.SubIndication);

        // Every error is one of the two expected ones, never a structural or hash problem.
        Assert.NotEmpty(signature.Errors);
        Assert.All(signature.Errors, error => Assert.True(
            error.Contains("does not correspond to the expected format", StringComparison.OrdinalIgnoreCase) ||
            error.Contains("not trusted", StringComparison.OrdinalIgnoreCase) ||
            error.Contains("trusted list", StringComparison.OrdinalIgnoreCase),
            $"Unexpected SiVa error (a real structural problem, not the known format/trust ones): {error}"));
    }

    /// <summary>
    /// A throwaway self-signed CA + leaf signer, generated fresh — the same construction
    /// tests/EstSign.Core.Tests/TestPki.cs uses, duplicated here rather than shared (that class
    /// lives in a different test project; see RepoFixtures.cs in this same directory for the
    /// established precedent of duplicating a small test-only helper instead of introducing a
    /// project reference between two test projects just to share it).
    /// </summary>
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

        // Clamp to the CA's NotAfter, a later UtcNow.AddYears(1) can land past it and Create throws
        // (same as TestPki).
        using var issued = leafRequest.Create(
            ca, DateTimeOffset.UtcNow.AddMinutes(-5), new DateTimeOffset(ca.NotAfter.ToUniversalTime()),
            RandomNumberGenerator.GetBytes(16));
        return issued.CopyWithPrivateKey(leafKey);
    }
}
