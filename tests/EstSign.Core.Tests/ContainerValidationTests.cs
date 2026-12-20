using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using EstSign.Core.Signing;
using EstSign.Core.Validation;
using Xunit;

namespace EstSign.Core.Tests;

/// <summary>
/// Offline validation: structure, the manifest against the zip, <c>ds:Reference</c> coverage both
/// ways, then crypto and time evidence.
/// </summary>
/// <remarks>
/// Every expected indication was measured against local SiVa first. The answers are in
/// <see cref="ContainerValidator"/>'s remarks, and <c>SivaFixtureValidationTests</c> re-asserts the
/// committed fixtures live, so if SiVa changes its mind that suite fails first. A missing file is
/// INDETERMINATE/SIGNED_DATA_NOT_FOUND, not TOTAL-FAILED, which is not what you'd guess.
///
/// Broken containers are built here from a real fixture, one defect each, like
/// <see cref="ContainerReadingTests"/>. Only the ones the interop suite POSTs to SiVa are on disk
/// (scripts/make-structural-fixtures.sh).
/// </remarks>
public class ContainerValidationTests
{
    private const string Fixture = "ecdsa-lt.asice";
    private const string SignatureEntry = "META-INF/signatures0.xml";

    // Profile spelled the way SiVa spells it, including the underscore in XAdES_BASELINE_LT_TM.
    public static TheoryData<string, string> RealFixtures => new()
    {
        { "rsa-lt.asice", SignatureFormats.BaselineLt },
        { "ecdsa-lt.asice", SignatureFormats.BaselineLt },
        { "bdoc-lt-tm.bdoc", SignatureFormats.BaselineLtTm },
    };

    [Theory]
    [MemberData(nameof(RealFixtures))]
    public void Validate_SoundFixture_IsIndeterminateWithNoErrors(string fixtureFileName, string expectedFormat)
    {
        var report = ValidateFixture(fixtureFileName);

        var signature = Assert.Single(report.Signatures);
        Assert.Empty(signature.Errors);
        Assert.Empty(report.ContainerErrors);
        Assert.Empty(report.ContainerWarnings);

        // Every check we own passes on all three.
        Assert.Equal(expectedFormat, signature.SignatureFormat);

        // INDETERMINATE, not TOTAL-PASSED, there's no trusted list. The warning says so.
        Assert.Equal(ValidationIndications.Indeterminate, signature.Indication);
        Assert.Equal(ValidationSubIndications.NoCertificateChainFound, signature.SubIndication);
        Assert.Contains(ContainerValidator.TrustNotEvaluatedWarning, signature.Warnings);
        Assert.False(report.AllSignaturesValid);
    }

    [Fact]
    public void Validate_SignedDataFileMissingFromZip_IsIndeterminateSignedDataNotFound()
    {
        // SiVa: INDETERMINATE / SIGNED_DATA_NOT_FOUND, "The reference data object has not been
        // found!".
        var report = ValidateFixture("missing-file-ecdsa-lt.asice");

        var signature = Assert.Single(report.Signatures);
        Assert.Equal(ValidationIndications.Indeterminate, signature.Indication);
        Assert.Equal(ValidationSubIndications.SignedDataNotFound, signature.SubIndication);
        Assert.Contains(signature.Errors, e => e.Contains("test.txt", StringComparison.Ordinal));

        // The orphan manifest row stays a warning, SiVa passes that.
        Assert.Contains(report.ContainerWarnings, w => w.Contains("test.txt", StringComparison.Ordinal));
    }

    [Fact]
    public void Validate_UnsignedDataFileAdded_IsTotalFailedFormatFailure()
    {
        // SiVa: TOTAL-FAILED / FORMAT_FAILURE, "Not all files are signed!".
        var report = ValidateFixture("extra-file-ecdsa-lt.asice");

        var signature = Assert.Single(report.Signatures);
        Assert.Equal(ValidationIndications.TotalFailed, signature.Indication);
        Assert.Equal(ValidationSubIndications.FormatFailure, signature.SubIndication);
        Assert.Contains(signature.Errors, e => e.Contains("unsigned.txt", StringComparison.Ordinal));
    }

    [Fact]
    public void Validate_ManifestEntryAbsent_IsTotalFailedAndReportedAtBothLevels()
    {
        // SiVa: TOTAL-FAILED / FORMAT_FAILURE, "The manifest file is absent!", reported on the
        // signature, so it shows up in both places.
        var report = Validate(RebuildFixture(dropEntry: "META-INF/manifest.xml"));

        var signature = Assert.Single(report.Signatures);
        Assert.Equal(ValidationIndications.TotalFailed, signature.Indication);
        Assert.Equal(ValidationSubIndications.FormatFailure, signature.SubIndication);
        Assert.Contains(signature.Errors, e => e.Contains("manifest.xml", StringComparison.Ordinal));
        Assert.Contains(report.ContainerErrors, e => e.Contains("manifest.xml", StringComparison.Ordinal));
    }

    [Fact]
    public void Validate_WrongMimetypeContent_WarnsWithoutMovingTheVerdict()
    {
        // SiVa passes this with a warning, so it's a warning here.
        var report = Validate(RebuildFixture(replace: ("mimetype", "application/zip"u8.ToArray())));

        var signature = Assert.Single(report.Signatures);
        Assert.Equal(ValidationIndications.Indeterminate, signature.Indication);
        Assert.Empty(signature.Errors);
        Assert.Contains(report.ContainerWarnings, w => w.Contains("application/zip", StringComparison.Ordinal));
    }

    [Fact]
    public void Validate_DataFileWithNoManifestRow_Warns()
    {
        // Open() falls back to application/octet-stream. The file is still signed, so only the
        // manifest finding shows up.
        var manifest = ManifestWithout("test.txt");

        var report = Validate(RebuildFixture(replace: ("META-INF/manifest.xml", manifest)));

        var signature = Assert.Single(report.Signatures);
        Assert.Empty(signature.Errors);
        Assert.Contains(report.ContainerWarnings, w =>
            w.Contains("test.txt", StringComparison.Ordinal) &&
            w.Contains("application/octet-stream", StringComparison.Ordinal));
    }

    [Fact]
    public void Validate_UnexpectedMetaInfEntry_Warns()
    {
        // Open() drops the entry and Save() wouldn't write it back, worth a warning even though
        // SiVa ignores it.
        var report = Validate(RebuildFixture(add: ("META-INF/stray.xml", "<stray/>"u8.ToArray())));

        var signature = Assert.Single(report.Signatures);
        Assert.Empty(signature.Errors);
        Assert.Contains(report.ContainerWarnings, w => w.Contains("META-INF/stray.xml", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Validate_DataFileNameNeedingPercentEncoding_CountsAsCovered()
    {
        // '~' is written as %7E (see ContainerEncodingTests), so comparing raw names would call
        // this file unsigned.
        const string dataFileName = "Ülevaade ~ õ.txt";

        var container = AsiceContainer.Create();
        using var data = new MemoryStream("sisu"u8.ToArray());
        container.AddDataFile(dataFileName, data, "text/plain");
        using var chain = TestPki.CreateRsaChain();
        await container.SignAsync(new X509DigestSigner(chain.Signer));

        var report = ContainerValidator.Validate(container);

        var signature = Assert.Single(report.Signatures);
        // Baseline B is the only finding, nothing about coverage.
        Assert.DoesNotContain(signature.Errors, e => e.Contains("is not signed", StringComparison.Ordinal));
        Assert.DoesNotContain(signature.Errors, e => e.Contains("references", StringComparison.Ordinal));
        Assert.Empty(report.ContainerErrors);
        // The manifest is generated on Save(), so validating before saving mustn't flag its rows as
        // missing.
        Assert.Empty(report.ContainerWarnings);
    }

    [Fact]
    public void Validate_UnsignedContainer_HasNoSignaturesAndDoesNotVacuouslyPass()
    {
        var container = AsiceContainer.Create();
        using var data = new MemoryStream("sisu"u8.ToArray());
        container.AddDataFile("test.txt", data, "text/plain");

        var report = ContainerValidator.Validate(container);

        Assert.Empty(report.Signatures);
        Assert.Empty(report.ContainerErrors);
        Assert.False(report.AllSignaturesValid);
    }

    [Fact]
    public void Validate_BytesThatAreNotAContainer_ReportsInsteadOfThrowing()
    {
        // Open() throws on this. SiVa answers with a 400 (SivaFixtureValidationTests), either way
        // it's a verdict, not a crash.
        using var stream = new MemoryStream([1, 2, 3]);

        var report = ContainerValidator.Validate(stream);

        Assert.Empty(report.Signatures);
        Assert.Single(report.ContainerErrors);
        Assert.False(report.AllSignaturesValid);
    }

    [Fact]
    public void Validate_MalformedSignatureEntry_ReportsInsteadOfThrowing()
    {
        // Signatures parses on access, so a bad signature entry would otherwise throw
        // mid-validation.
        var bytes = RebuildFixture(replace: ("META-INF/signatures0.xml", "<not-a-signature/>"u8.ToArray()));
        using var stream = new MemoryStream(bytes);

        var report = ContainerValidator.Validate(stream);

        Assert.Empty(report.Signatures);
        Assert.Contains(report.ContainerErrors, e => e.Contains("signature entry", StringComparison.Ordinal));
    }

    // Crypto. SiVa's answers for each defect are in ContainerValidator's comments.

    [Fact]
    public void Validate_TamperedDataFile_FailsTheReferenceDigestCheckSpecifically()
    {
        // One flipped bit in test.txt. SiVa: TOTAL-FAILED / HASH_FAILURE. It has to be the digest
        // check that fails, the signature still verifies since SignedInfo wasn't touched.
        var report = ValidateFixture("tampered-ecdsa-lt.asice");

        var signature = Assert.Single(report.Signatures);
        Assert.Equal(ValidationIndications.TotalFailed, signature.Indication);
        Assert.Equal(ValidationSubIndications.HashFailure, signature.SubIndication);
        var error = Assert.Single(signature.Errors);
        Assert.Contains("test.txt", error, StringComparison.Ordinal);
        Assert.DoesNotContain("ds:SignatureValue", error, StringComparison.Ordinal);
    }

    [Fact]
    public void Validate_TamperedSignatureValue_IsSigCryptoFailure()
    {
        // Nothing covers SignatureValue, so this isolates the signature check. SiVa: TOTAL-FAILED /
        // SIG_CRYPTO_FAILURE.
        var report = Validate(RebuildFixture(patchSignature: SignatureXml.FlipSignatureValueBit));

        var signature = Assert.Single(report.Signatures);
        Assert.Equal(ValidationIndications.TotalFailed, signature.Indication);
        Assert.Equal(ValidationSubIndications.SigCryptoFailure, signature.SubIndication);
        Assert.Contains(signature.Errors, e => e.Contains("ds:SignatureValue", StringComparison.Ordinal));
    }

    [Fact]
    public void Validate_KeyInfoCertificateSwapped_IsFormatFailureNamingTheCertDigest()
    {
        // KeyInfo has rsa-lt.asice's signer instead. SiVa: TOTAL-FAILED / FORMAT_FAILURE, "There is
        // no candidate for the signing certificate!", even though the signature is broken too,
        // which is why the cert check runs first.
        var otherCertificate = SignatureXml.CertificateOf("rsa-lt.asice");
        var report = Validate(RebuildFixture(patchSignature: xml => SignatureXml.ReplaceCertificate(xml, otherCertificate)));

        var signature = Assert.Single(report.Signatures);
        Assert.Equal(ValidationIndications.TotalFailed, signature.Indication);
        Assert.Equal(ValidationSubIndications.FormatFailure, signature.SubIndication);
        Assert.Contains(signature.Errors, e => e.Contains("xades:CertDigest", StringComparison.Ordinal));
        // The serial check has to catch the same swap independently.
        Assert.Contains(signature.Errors, e => e.Contains("xades:IssuerSerial", StringComparison.Ordinal));
        // And the signature doesn't verify against the swapped cert.
        Assert.Contains(signature.Errors, e => e.Contains("does not verify", StringComparison.Ordinal));
    }

    [Fact]
    public void Validate_TamperedSignedProperties_FailsThatReferencesDigest()
    {
        // SignedProperties is digested canonicalized, so changing the signing time breaks that
        // digest while SignedInfo and SignatureValue stay intact.
        var report = Validate(RebuildFixture(patchSignature: SignatureXml.ChangeSigningTime));

        var signature = Assert.Single(report.Signatures);
        Assert.Equal(ValidationIndications.TotalFailed, signature.Indication);
        Assert.Equal(ValidationSubIndications.HashFailure, signature.SubIndication);
        var error = Assert.Single(signature.Errors);
        Assert.Contains("SignedProperties", error, StringComparison.Ordinal);
    }

    [Fact]
    public void Validate_NoSigningCertificateAttribute_IsFormatFailure()
    {
        // Removing it breaks the SignedProperties digest too, so this pins the order: the cert
        // finding names the verdict.
        var report = Validate(RebuildFixture(patchSignature: SignatureXml.RemoveSigningCertificate));

        var signature = Assert.Single(report.Signatures);
        Assert.Equal(ValidationIndications.TotalFailed, signature.Indication);
        Assert.Equal(ValidationSubIndications.FormatFailure, signature.SubIndication);
        Assert.Contains(signature.Errors, e => e.Contains("xades:SigningCertificate", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("rsa")]
    [InlineData("ecdsa")]
    public async Task Validate_OwnFreshlySignedBaselineBContainer_PassesEveryCryptographicCheck(string keyType)
    {
        // Whatever XadesXmlBuilder writes has to pass the validator. Both key types, ECDSA is raw
        // r||s and RSA is PKCS#1 v1.5.
        using var chain = keyType == "rsa"
            ? TestPki.CreateRsaChain()
            : TestPki.CreateEcdsaChain(ECCurve.NamedCurves.nistP256);

        var container = AsiceContainer.Create();
        using var data = new MemoryStream("sisu"u8.ToArray());
        container.AddDataFile("test.txt", data, "text/plain");
        await container.SignAsync(new X509DigestSigner(chain.Signer));

        var report = ContainerValidator.Validate(container);

        var signature = Assert.Single(report.Signatures);

        // Baseline B is the only finding, so every crypto check passed.
        var error = Assert.Single(signature.Errors);
        Assert.Contains("Baseline B", error, StringComparison.Ordinal);
        Assert.Equal(SignatureFormats.BaselineB, signature.SignatureFormat);
        Assert.Equal(ValidationIndications.Indeterminate, signature.Indication);
        Assert.Equal(ValidationSubIndications.TryLater, signature.SubIndication);
    }

    // Time evidence. SiVa's answers and the two rules no fixture can exercise are in
    // ContainerValidator.

    [Fact]
    public void Validate_OcspResponseAboutAnotherCertificate_IsIndeterminateAndDegradesToBaselineT()
    {
        // Valid, signed, good OCSP response about someone else's cert. SiVa: INDETERMINATE /
        // CERTIFICATE_CHAIN_GENERAL_FAILURE, format drops to XAdES_BASELINE_T. We agree on
        // indication and format.
        var report = ValidateFixture("mismatched-ocsp-ecdsa-lt.asice");

        var signature = Assert.Single(report.Signatures);
        Assert.Equal(ValidationIndications.Indeterminate, signature.Indication);
        Assert.Equal(ValidationSubIndications.TryLater, signature.SubIndication);
        Assert.Equal(SignatureFormats.BaselineT, signature.SignatureFormat);
        Assert.Contains(signature.Errors, e => e.Contains("different certificate", StringComparison.Ordinal));

        // Nothing else changed, RevocationValues aren't covered by the signature or the timestamp.
        Assert.DoesNotContain(signature.Errors, e => e.Contains("digest", StringComparison.Ordinal));
        Assert.DoesNotContain(signature.Errors, e => e.Contains("imprint", StringComparison.Ordinal));
    }

    [Fact]
    public void Validate_TimestampTokenFromAnotherSignature_FailsTheImprintCheck()
    {
        // rsa-lt's token, real and signed but over a different SignatureValue. SiVa: TOTAL-FAILED
        // with no sub-indication, so null is what we expect.
        var foreignToken = SignatureXml.TimestampOf("rsa-lt.asice");
        var report = Validate(RebuildFixture(patchSignature: xml => SignatureXml.ReplaceTimestamp(xml, foreignToken)));

        var signature = Assert.Single(report.Signatures);
        Assert.Equal(ValidationIndications.TotalFailed, signature.Indication);
        Assert.Null(signature.SubIndication);
        Assert.Contains(signature.Errors, e => e.Contains("message imprint", StringComparison.Ordinal));
    }

    [Fact]
    public void Validate_TimeMarkProfile_IsNeverFailedForHavingNoTimestamp()
    {
        // Time-mark profile has no SignatureTimeStamp and SiVa passes it, so we mustn't fail it.
        var report = ValidateFixture("bdoc-lt-tm.bdoc");

        var signature = Assert.Single(report.Signatures);
        Assert.Equal(ValidationIndications.Indeterminate, signature.Indication);
        Assert.Empty(signature.Errors);
        Assert.Equal(SignatureFormats.BaselineLtTm, signature.SignatureFormat);
        Assert.Contains(ContainerValidator.TimeMarkNotEvaluatedWarning, signature.Warnings);
    }

    [Fact]
    public void Validate_FixtureOcspResponses_AreWellInsideTheFreshnessThreshold()
    {
        // No fixture can exercise freshness (every OCSP swap changes the cert too), so this just
        // pins the threshold. Real containers are 1-3 s off.
        Assert.Equal(15, ContainerValidator.OcspFreshnessThreshold.TotalMinutes);

        foreach (var fixtureFileName in new[] { "ecdsa-lt.asice", "rsa-lt.asice" })
        {
            var report = ValidateFixture(fixtureFileName);
            var signature = Assert.Single(report.Signatures);
            Assert.DoesNotContain(signature.Warnings, w => w.Contains("freshness threshold", StringComparison.Ordinal));
        }
    }

    private static ValidationReport ValidateFixture(string fixtureFileName) =>
        Validate(File.ReadAllBytes(RepoFixtures.Path(fixtureFileName)));

    private static ValidationReport Validate(byte[] containerBytes)
    {
        using var stream = new MemoryStream(containerBytes);
        return ContainerValidator.Validate(AsiceContainer.Open(stream));
    }

    /// <summary>
    /// Rebuilds <see cref="Fixture"/> with exactly one entry dropped, replaced or added, keeping
    /// every other entry's bytes and the mimetype-first/stored layout intact.
    /// </summary>
    private static byte[] RebuildFixture(
        string? dropEntry = null,
        (string Name, byte[] Content)? replace = null,
        (string Name, byte[] Content)? add = null,
        Func<string, string>? patchSignature = null)
    {
        if (patchSignature is not null)
        {
            var original = Encoding.UTF8.GetString(EntryBytes(Fixture, SignatureEntry));
            var patched = patchSignature(original);
            Assert.NotEqual(original, patched);
            replace = (SignatureEntry, Encoding.UTF8.GetBytes(patched));
        }

        using var source = new ZipArchive(File.OpenRead(RepoFixtures.Path(Fixture)), ZipArchiveMode.Read);
        var output = new MemoryStream();
        using (var zip = new ZipArchive(output, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var entry in source.Entries)
            {
                if (entry.FullName == dropEntry)
                {
                    continue;
                }

                var content = replace is { } r && r.Name == entry.FullName ? r.Content : ReadAll(entry);
                Write(zip, entry.FullName, content);
            }

            if (add is { } a)
            {
                Write(zip, a.Name, a.Content);
            }
        }

        return output.ToArray();

        static void Write(ZipArchive zip, string name, byte[] content)
        {
            // mimetype has to stay stored and first, or Open() rejects the rebuild and we'd be
            // testing the wrong thing.
            var level = name == "mimetype" ? CompressionLevel.NoCompression : CompressionLevel.Optimal;
            using var stream = zip.CreateEntry(name, level).Open();
            stream.Write(content, 0, content.Length);
        }

        static byte[] ReadAll(ZipArchiveEntry entry)
        {
            using var buffer = new MemoryStream();
            using var stream = entry.Open();
            stream.CopyTo(buffer);
            return buffer.ToArray();
        }
    }

    private static byte[] EntryBytes(string fixtureFileName, string entryName)
    {
        using var zip = new ZipArchive(File.OpenRead(RepoFixtures.Path(fixtureFileName)), ZipArchiveMode.Read);
        using var stream = zip.GetEntry(entryName)!.Open();
        using var buffer = new MemoryStream();
        stream.CopyTo(buffer);
        return buffer.ToArray();
    }

    /// <summary>
    /// One-defect edits to a real signature document, by string surgery rather than by
    /// re-serializing the XML: re-serializing would reformat the whole document and change every
    /// digest at once, which is exactly what these tests must not do.
    /// </summary>
    private static class SignatureXml
    {
        public static string FlipSignatureValueBit(string xml)
        {
            var match = Regex.Match(xml, @"(<ds:SignatureValue[^>]*>)([A-Za-z0-9+/=\s]+)(</ds:SignatureValue>)");
            Assert.True(match.Success);
            var value = Convert.FromBase64String(match.Groups[2].Value);
            value[0] ^= 0x01;
            return Replace(xml, match.Groups[2], Convert.ToBase64String(value));
        }

        public static string ReplaceCertificate(string xml, string base64Certificate)
        {
            var match = Regex.Match(xml, "(<ds:X509Certificate>)([^<]+)(</ds:X509Certificate>)");
            Assert.True(match.Success);
            return Replace(xml, match.Groups[2], base64Certificate);
        }

        public static string ChangeSigningTime(string xml)
        {
            var match = Regex.Match(xml, "(<xades:SigningTime>)([^<]+)(</xades:SigningTime>)");
            Assert.True(match.Success);
            return Replace(xml, match.Groups[2], "2020-01-01T00:00:00Z");
        }

        public static string RemoveSigningCertificate(string xml)
        {
            var match = Regex.Match(xml, "<xades:SigningCertificate>.*?</xades:SigningCertificate>", RegexOptions.Singleline);
            Assert.True(match.Success);
            return xml.Remove(match.Index, match.Length);
        }

        public static string TimestampOf(string fixtureFileName)
        {
            var xml = Encoding.UTF8.GetString(EntryBytes(fixtureFileName, SignatureEntry));
            var match = Regex.Match(xml, "<xades:EncapsulatedTimeStamp[^>]*>([^<]+)<");
            Assert.True(match.Success);
            return match.Groups[1].Value;
        }

        public static string ReplaceTimestamp(string xml, string base64Token)
        {
            var match = Regex.Match(xml, "(<xades:EncapsulatedTimeStamp[^>]*>)([^<]+)(</xades:EncapsulatedTimeStamp>)");
            Assert.True(match.Success);
            return Replace(xml, match.Groups[2], base64Token);
        }

        public static string CertificateOf(string fixtureFileName)
        {
            var xml = Encoding.UTF8.GetString(EntryBytes(fixtureFileName, SignatureEntry));
            var match = Regex.Match(xml, "<ds:X509Certificate>([^<]+)</ds:X509Certificate>");
            Assert.True(match.Success);
            return match.Groups[1].Value;
        }

        private static string Replace(string xml, Group group, string replacement) =>
            xml[..group.Index] + replacement + xml[(group.Index + group.Length)..];
    }

    /// <summary>The fixture's manifest with one file-entry row removed, by string surgery.</summary>
    private static byte[] ManifestWithout(string fullPath)
    {
        using var source = new ZipArchive(File.OpenRead(RepoFixtures.Path(Fixture)), ZipArchiveMode.Read);
        using var stream = source.GetEntry("META-INF/manifest.xml")!.Open();
        using var buffer = new MemoryStream();
        stream.CopyTo(buffer);

        var manifest = Encoding.UTF8.GetString(buffer.ToArray());
        var row = $"<manifest:file-entry manifest:full-path=\"{fullPath}\" manifest:media-type=\"text/plain\"/>";
        Assert.Contains(row, manifest);
        return Encoding.UTF8.GetBytes(manifest.Replace(row, "", StringComparison.Ordinal));
    }
}
