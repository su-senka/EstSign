using System.IO.Compression;
using System.Security.Cryptography;
using EstSign.Core.Signing;
using Xunit;

namespace EstSign.Core.Tests;

/// <summary>
/// Adding a second signature leaves the first signature file byte-identical, and both verify. Save
/// already writes stored entries as they are, so this mostly checks that SignAsync picks
/// <c>signatures1.xml</c> instead of colliding with <c>signatures0.xml</c>.
/// </summary>
public class SecondSignatureTests
{
    [Fact]
    public async Task AddingSecondSignature_LeavesFirstSignatureEntryByteIdentical()
    {
        using var chainA = TestPki.CreateRsaChain();
        using var chainB = TestPki.CreateEcdsaChain(ECCurve.NamedCurves.nistP256);

        var container = AsiceContainer.Create();
        using (var data = new MemoryStream("hello world"u8.ToArray()))
        {
            container.AddDataFile("data.txt", data, "text/plain");
        }

        await container.SignAsync(new X509DigestSigner(chainA.Signer));

        using var afterFirstSignature = new MemoryStream();
        container.Save(afterFirstSignature);
        var firstEntryBeforeSecondSignature = ReadZipEntry(afterFirstSignature.ToArray(), "META-INF/signatures0.xml");

        await container.SignAsync(new X509DigestSigner(chainB.Signer));

        using var afterSecondSignature = new MemoryStream();
        container.Save(afterSecondSignature);
        var savedBytes = afterSecondSignature.ToArray();
        var firstEntryAfterSecondSignature = ReadZipEntry(savedBytes, "META-INF/signatures0.xml");

        Assert.Equal(firstEntryBeforeSecondSignature, firstEntryAfterSecondSignature);

        // Re-parsed from the saved bytes, so Open() has to read the second entry back too.
        var reopened = AsiceContainer.Open(new MemoryStream(savedBytes));
        Assert.Equal(2, reopened.Signatures.Count);
        Assert.All(reopened.Signatures, s => Assert.True(s.VerifySignatureValue()));

        var signerThumbprints = reopened.Signatures.Select(s => s.SignerCertificate.Thumbprint).ToList();
        Assert.Contains(chainA.Signer.Thumbprint, signerThumbprints);
        Assert.Contains(chainB.Signer.Thumbprint, signerThumbprints);
    }

    [Fact]
    public async Task AddDataFile_AfterTwoSignaturesExist_StillThrowsContainerAlreadySignedException()
    {
        // ContainerAlreadySignedException fires on any signature entry, so one or two shouldn't
        // matter. ContainerGuardTests only covers one.
        using var chainA = TestPki.CreateRsaChain();
        using var chainB = TestPki.CreateEcdsaChain(ECCurve.NamedCurves.nistP256);

        var container = AsiceContainer.Create();
        using (var data = new MemoryStream("hello"u8.ToArray()))
        {
            container.AddDataFile("data.txt", data, "text/plain");
        }

        await container.SignAsync(new X509DigestSigner(chainA.Signer));
        await container.SignAsync(new X509DigestSigner(chainB.Signer));

        using var moreData = new MemoryStream("more"u8.ToArray());
        Assert.Throws<ContainerAlreadySignedException>(() => container.AddDataFile("more.txt", moreData, "text/plain"));
    }

    private static byte[] ReadZipEntry(byte[] containerBytes, string entryName)
    {
        using var zip = new ZipArchive(new MemoryStream(containerBytes), ZipArchiveMode.Read);
        var entry = zip.GetEntry(entryName) ?? throw new InvalidOperationException($"No entry named '{entryName}'.");
        using var entryStream = entry.Open();
        using var buffer = new MemoryStream();
        entryStream.CopyTo(buffer);
        return buffer.ToArray();
    }
}
