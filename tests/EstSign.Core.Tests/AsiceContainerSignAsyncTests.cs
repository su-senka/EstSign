using System.IO.Compression;
using EstSign.Core.Signing;
using Xunit;

namespace EstSign.Core.Tests;

/// <summary>
/// <see cref="AsiceContainer.SignAsync"/>, the one-call wrapper around Prepare + sign +
/// FinalizeAsync.
/// </summary>
public class AsiceContainerSignAsyncTests
{
    [Fact]
    public async Task SignAsync_AddsExactlyOneSignature()
    {
        using var chain = TestPki.CreateRsaChain();
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");

        await container.SignAsync(new X509DigestSigner(chain.Signer));

        Assert.Single(container.Signatures);
    }

    [Fact]
    public async Task SignAsync_WritesASignaturesEntry_ReadableAfterSave()
    {
        using var chain = TestPki.CreateRsaChain();
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");

        await container.SignAsync(new X509DigestSigner(chain.Signer));

        using var output = new MemoryStream();
        container.Save(output);
        output.Position = 0;

        using var zip = new ZipArchive(output, ZipArchiveMode.Read);
        Assert.NotNull(zip.GetEntry("META-INF/signatures0.xml"));
    }

    [Fact]
    public async Task SignAsync_RoundTripsThroughSaveAndOpen()
    {
        using var chain = TestPki.CreateRsaChain();
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");
        await container.SignAsync(new X509DigestSigner(chain.Signer));

        using var output = new MemoryStream();
        container.Save(output);
        output.Position = 0;

        var reopened = AsiceContainer.Open(output);

        Assert.Single(reopened.Signatures);
        Assert.Contains(reopened.DataFiles, f => f.Name == "data.txt");
    }

    [Fact]
    public async Task SignAsync_TwiceOnTheSameContainer_ProducesTwoDistinctSignatureEntries()
    {
        using var chainA = TestPki.CreateRsaChain();
        using var chainB = TestPki.CreateEcdsaChain(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");

        await container.SignAsync(new X509DigestSigner(chainA.Signer));
        await container.SignAsync(new X509DigestSigner(chainB.Signer));

        Assert.Equal(2, container.Signatures.Count);

        using var output = new MemoryStream();
        container.Save(output);
        output.Position = 0;
        using var zip = new ZipArchive(output, ZipArchiveMode.Read);

        Assert.NotNull(zip.GetEntry("META-INF/signatures0.xml"));
        Assert.NotNull(zip.GetEntry("META-INF/signatures1.xml"));
    }

    [Fact]
    public async Task SignAsync_ThenAddDataFile_ThrowsContainerAlreadySignedException()
    {
        using var chain = TestPki.CreateRsaChain();
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");
        await container.SignAsync(new X509DigestSigner(chain.Signer));

        using var moreData = new MemoryStream("more"u8.ToArray());
        Assert.Throws<ContainerAlreadySignedException>(() => container.AddDataFile("more.txt", moreData, "text/plain"));
    }

    [Fact]
    public async Task SignAsync_NullSigner_Throws()
    {
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("hello"u8.ToArray());
        container.AddDataFile("data.txt", data, "text/plain");

        await Assert.ThrowsAsync<ArgumentNullException>(() => container.SignAsync(null!));
    }
}
