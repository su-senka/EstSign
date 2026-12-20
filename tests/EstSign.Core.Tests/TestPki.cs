using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace EstSign.Core.Tests;

/// <summary>
/// A locally-generated, throwaway test CA plus a leaf signer certificate. Generated fresh per
/// test run — nothing here is checked into source control.
/// </summary>
public sealed class TestCertificateChain : IDisposable
{
    public required X509Certificate2 Ca { get; init; }
    public required X509Certificate2 Signer { get; init; }

    public void Dispose()
    {
        Signer.Dispose();
        Ca.Dispose();
    }
}

/// <summary>Test-only PKI fixture. See <see cref="TestCertificateChain"/>.</summary>
public static class TestPki
{
    public static TestCertificateChain CreateRsaChain(int keySizeBits = 2048)
    {
        var ca = CreateSelfSignedCa(
            createRequest: () =>
            {
                var rsa = RSA.Create(keySizeBits);
                return (new CertificateRequest(
                        new X500DistinguishedName("CN=EstSign Test Root CA (RSA), O=EstSign Tests, C=EE"),
                        rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
                    (AsymmetricAlgorithm)rsa);
            });

        var signer = IssueLeafCert(ca,
            createRequest: () =>
            {
                var rsa = RSA.Create(keySizeBits);
                return (new CertificateRequest(
                        new X500DistinguishedName("CN=EstSign Test Signer (RSA), O=EstSign Tests, C=EE"),
                        rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
                    (AsymmetricAlgorithm)rsa);
            },
            copyPrivateKey: (issued, key) => issued.CopyWithPrivateKey((RSA)key));

        return new TestCertificateChain { Ca = ca, Signer = signer };
    }

    public static TestCertificateChain CreateEcdsaChain(ECCurve curve)
    {
        var curveName = curve.Oid?.FriendlyName ?? "EC";

        var ca = CreateSelfSignedCa(
            createRequest: () =>
            {
                var ecdsa = ECDsa.Create(curve);
                return (new CertificateRequest(
                        new X500DistinguishedName($"CN=EstSign Test Root CA (ECDSA {curveName}), O=EstSign Tests, C=EE"),
                        ecdsa, HashAlgorithmFor(curve)),
                    (AsymmetricAlgorithm)ecdsa);
            });

        var signer = IssueLeafCert(ca,
            createRequest: () =>
            {
                var ecdsa = ECDsa.Create(curve);
                return (new CertificateRequest(
                        new X500DistinguishedName($"CN=EstSign Test Signer (ECDSA {curveName}), O=EstSign Tests, C=EE"),
                        ecdsa, HashAlgorithmFor(curve)),
                    (AsymmetricAlgorithm)ecdsa);
            },
            copyPrivateKey: (issued, key) => issued.CopyWithPrivateKey((ECDsa)key));

        return new TestCertificateChain { Ca = ca, Signer = signer };
    }

    private static HashAlgorithmName HashAlgorithmFor(ECCurve curve)
    {
        // P-256 with SHA-256, P-384 with SHA-384, like ecdsa-lt.asice.
        if (curve.Oid?.Value == ECCurve.NamedCurves.nistP384.Oid.Value) return HashAlgorithmName.SHA384;
        return HashAlgorithmName.SHA256;
    }

    private static X509Certificate2 CreateSelfSignedCa(Func<(CertificateRequest Request, AsymmetricAlgorithm Key)> createRequest)
    {
        var (req, key) = createRequest();
        using var _ = key;
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));

        var notBefore = DateTimeOffset.UtcNow.AddMinutes(-5);
        var notAfter = DateTimeOffset.UtcNow.AddYears(1);
        return req.CreateSelfSigned(notBefore, notAfter);
    }

    private static X509Certificate2 IssueLeafCert(
        X509Certificate2 ca,
        Func<(CertificateRequest Request, AsymmetricAlgorithm Key)> createRequest,
        Func<X509Certificate2, AsymmetricAlgorithm, X509Certificate2> copyPrivateKey)
    {
        var (req, key) = createRequest();
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.NonRepudiation, true));

        var notBefore = DateTimeOffset.UtcNow.AddMinutes(-5);
        // Clamp to the CA's NotAfter. A second UtcNow.AddYears(1) can land a moment past it and
        // Create throws.
        var notAfter = new DateTimeOffset(ca.NotAfter.ToUniversalTime());
        var serial = RandomNumberGenerator.GetBytes(16);

        using var issued = req.Create(ca, notBefore, notAfter, serial);
        var withKey = copyPrivateKey(issued, key);
        key.Dispose();
        return withKey;
    }
}
