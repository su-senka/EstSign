using EstSign.Core.Signing;
using Xunit;

namespace EstSign.Core.Tests;

/// <summary>
/// The public <see cref="AsiceContainer.Signatures"/> / <see cref="ContainerSignature"/> facade:
/// every fixture parses and its signature math verifies, for digidoc4j's output and for
/// XadesXmlBuilder's.
/// </summary>
public class ContainerSignatureTests
{
    public static TheoryData<string> RealFixtures => new()
    {
        "rsa-lt.asice",
        "ecdsa-lt.asice",
        "bdoc-lt-tm.bdoc",
    };

    [Theory]
    [MemberData(nameof(RealFixtures))]
    public void Open_RealFixture_SignatureParsesAndVerifies(string fixtureFileName)
    {
        using var stream = File.OpenRead(RepoFixtures.Path(fixtureFileName));
        var container = AsiceContainer.Open(stream);

        var signature = Assert.Single(container.Signatures);

        Assert.NotEmpty(signature.SignatureId);
        Assert.NotNull(signature.SignerCertificate);
        Assert.NotEmpty(signature.SignatureMethod);
        Assert.True(signature.SigningTime > DateTimeOffset.MinValue);
        Assert.True(signature.VerifySignatureValue(), $"{fixtureFileName}'s signature should verify.");
    }

    [Fact]
    public void Open_TamperedDataFixture_SignatureValueStillVerifies()
    {
        // The tampered bit is in the data file, so SignedInfo/SignatureValue still verify.
        // VerifySignatureValue only checks that, the data digest is ContainerValidator's job.
        using var stream = File.OpenRead(RepoFixtures.Path("tampered-ecdsa-lt.asice"));
        var container = AsiceContainer.Open(stream);

        var signature = Assert.Single(container.Signatures);
        Assert.True(signature.VerifySignatureValue());
    }

    [Theory]
    [InlineData(false)] // RSA
    [InlineData(true)] // ECDSA P-384
    public async Task SignAsync_ThenReadBackViaSignatures_ParsesAndVerifies(bool useEcdsa)
    {
        using var chain = useEcdsa
            ? TestPki.CreateEcdsaChain(System.Security.Cryptography.ECCurve.NamedCurves.nistP384)
            : TestPki.CreateRsaChain();
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello world"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");
        await container.SignAsync(new X509DigestSigner(chain.Signer));

        var signature = Assert.Single(container.Signatures);

        Assert.Equal(chain.Signer.Thumbprint, signature.SignerCertificate.Thumbprint);
        Assert.True(signature.VerifySignatureValue());
    }

    [Fact]
    public async Task SignAsync_Twice_BothSignaturesParseAndVerify()
    {
        using var chainA = TestPki.CreateRsaChain();
        using var chainB = TestPki.CreateEcdsaChain(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");

        await container.SignAsync(new X509DigestSigner(chainA.Signer));
        await container.SignAsync(new X509DigestSigner(chainB.Signer));

        Assert.Equal(2, container.Signatures.Count);
        Assert.All(container.Signatures, s => Assert.True(s.VerifySignatureValue()));

        var thumbprints = container.Signatures.Select(s => s.SignerCertificate.Thumbprint).ToList();
        Assert.Contains(chainA.Signer.Thumbprint, thumbprints);
        Assert.Contains(chainB.Signer.Thumbprint, thumbprints);
    }

    [Fact]
    public async Task SignAsync_ThenSaveThenOpen_SignatureStillVerifies()
    {
        // Goes through Save/Open first, so the parser reads the preserved bytes and not the
        // XmlDocument SignAsync built.
        using var chain = TestPki.CreateRsaChain();
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");
        await container.SignAsync(new X509DigestSigner(chain.Signer));

        using var output = new MemoryStream();
        container.Save(output);
        output.Position = 0;

        var reopened = AsiceContainer.Open(output);
        var signature = Assert.Single(reopened.Signatures);
        Assert.True(signature.VerifySignatureValue());
    }
}
