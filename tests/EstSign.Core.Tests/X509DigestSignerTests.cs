using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EstSign.Core.Signing;
using EstSign.Core.Xades;
using Xunit;

namespace EstSign.Core.Tests;

/// <summary>The local-key <see cref="IDigestSigner"/>.</summary>
public class X509DigestSignerTests
{
    [Fact]
    public void Constructor_CertificateWithNoPrivateKey_ThrowsCertificateHasNoPrivateKeyException()
    {
        using var chain = TestPki.CreateRsaChain();
        using var publicOnly = X509CertificateLoader.LoadCertificate(chain.Signer.Export(X509ContentType.Cert));

        Assert.Throws<CertificateHasNoPrivateKeyException>(() => new X509DigestSigner(publicOnly));
    }

    [Fact]
    public void Constructor_NullCertificate_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => new X509DigestSigner(null!));
    }

    [Fact]
    public void Certificate_ReturnsTheCertificatePassedIn()
    {
        using var chain = TestPki.CreateRsaChain();
        var signer = new X509DigestSigner(chain.Signer);

        Assert.Same(chain.Signer, signer.Certificate);
    }

    [Theory]
    [InlineData(false)] // RSA
    [InlineData(true)] // ECDSA P-384
    public async Task SignDigestAsync_ProducesASignatureThatVerifiesAgainstTheCertificatesPublicKey(bool useEcdsa)
    {
        using var chain = useEcdsa
            ? TestPki.CreateEcdsaChain(ECCurve.NamedCurves.nistP384)
            : TestPki.CreateRsaChain();
        var signer = new X509DigestSigner(chain.Signer);

        var input = "some digest input"u8.ToArray();
        var digestAlgorithm = useEcdsa ? XadesConstants.Algorithms.Sha384 : XadesConstants.Algorithms.Sha256;
        var digestToSign = useEcdsa ? SHA384.HashData(input) : SHA256.HashData(input);

        var signatureValue = await signer.SignDigestAsync(digestToSign, digestAlgorithm);

        var verified = useEcdsa
            ? chain.Signer.GetECDsaPublicKey()!.VerifyHash(digestToSign, signatureValue)
            : chain.Signer.GetRSAPublicKey()!.VerifyHash(digestToSign, signatureValue, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        Assert.True(verified);
    }

    [Fact]
    public async Task SignDigestAsync_NullDigest_Throws()
    {
        using var chain = TestPki.CreateRsaChain();
        var signer = new X509DigestSigner(chain.Signer);

        await Assert.ThrowsAsync<ArgumentNullException>(() => signer.SignDigestAsync(null!, XadesConstants.Algorithms.Sha256));
    }
}
