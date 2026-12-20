using System.IO.Compression;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;
using EstSign.Core.Ocsp;
using EstSign.Core.Signing;
using EstSign.Core.Timestamping;
using EstSign.Core.Xades;

namespace EstSign.Core;

/// <summary>
/// Reads and writes ASiC-E containers (Estonian .asice/.bdoc profile).
/// </summary>
// In-memory model of the whole zip, not a live handle. Open() reads every entry and closes the
// archive, Save() writes a fresh zip. ContainerRoundTripTests disposes the input stream before
// Save, so nothing may read from it lazily.
//
// State:
//   _mimetypeBytes   correct value for Create(), whatever was read for Open() (not checked here).
//   _manifestBytes   null for Create(), generated on Save. Open() keeps the raw bytes and Save
//                    writes them back as is, we don't rewrite what we didn't create.
//   _otherMetaInfEntryNames, _manifestEntryMissing
//                    things Open() notices but doesn't judge, for ContainerValidator.
//   _entries         data files and signature files in original order, classified by name. That
//                    is also why signature entries round-trip byte for byte without extra code.
//
// Entry names:
//   "mimetype"                        fixed first entry, not in _entries
//   "META-INF/manifest.xml"           manifest, not in _entries
//   "META-INF/signatures*.xml"        one per signature
//   anything else outside META-INF/   data file
//   anything ending in "/"            directory, skipped
//
// All three real fixtures have the same four entries in the same order (mimetype, manifest,
// test.txt, signatures0.xml) and the same mimetype string, the .bdoc too.
public sealed class AsiceContainer
{
    private const string MimeTypeContent = "application/vnd.etsi.asic-e+zip";
    private const string ManifestNamespace = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0";

    private static readonly byte[] MimeTypeBytes = Encoding.ASCII.GetBytes(MimeTypeContent);

    private byte[] _mimetypeBytes = MimeTypeBytes;
    private byte[]? _manifestBytes;
    private readonly List<Entry> _entries = new();
    private readonly List<string> _otherMetaInfEntryNames = new();
    private bool _manifestEntryMissing;

    private AsiceContainer()
    {
    }

    private sealed record Entry(string Name, byte[] Content, string? MediaType);

    /// <summary>Creates a new, empty container ready to receive data files via <see cref="AddDataFile"/>.</summary>
    public static AsiceContainer Create() => new();

    /// <summary>Opens and parses an existing ASiC-E container from a seekable stream.</summary>
    // Checks run in the order ContainerReadingTests expects. The raw header check
    // (name, then compression) runs before ZipArchive is opened.
    //
    // Not checked here on purpose, ContainerValidator reports these:
    // - mimetype content.
    // - manifest rows that are missing a data file, those fall back to application/octet-stream.
    // - other META-INF/* entries. The name is kept for the validator, but Save() doesn't write them
    //   back.
    public static AsiceContainer Open(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (!stream.CanSeek)
        {
            throw new NonSeekableStreamException(
                "AsiceContainer.Open requires a seekable stream: the mimetype-first check reads " +
                "raw bytes at a fixed offset, and ZipArchive needs random access to locate the " +
                "central directory.");
        }

        ValidateMimetypeIsFirstEntryAndStored(stream);

        stream.Position = 0;
        using var zip = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: true);

        // ZipArchive happily exposes duplicate names and GetEntry returns the first, so group
        // instead.
        var duplicateName = zip.Entries
            .GroupBy(e => e.FullName, StringComparer.Ordinal)
            .FirstOrDefault(g => g.Count() > 1)?.Key;
        if (duplicateName is not null)
        {
            throw new DuplicateEntryNameException($"The container has more than one entry named '{duplicateName}'.");
        }

        var mimetypeEntry = zip.GetEntry("mimetype")
            ?? throw new MimetypeNotFirstEntryException("The container has no \"mimetype\" entry.");

        var manifestEntry = zip.GetEntry("META-INF/manifest.xml");
        var manifestBytes = manifestEntry is null ? null : ReadAllBytes(manifestEntry);
        var mediaTypesByName = manifestBytes is null
            ? new Dictionary<string, string>(StringComparer.Ordinal)
            : ParseManifestMediaTypes(manifestBytes);

        // Manifest kept verbatim, see Save().
        var container = new AsiceContainer
        {
            _mimetypeBytes = ReadAllBytes(mimetypeEntry),
            _manifestBytes = manifestBytes,
            // Opened without a manifest (SiVa: TOTAL-FAILED/FORMAT_FAILURE) vs created, which a
            // null _manifestBytes can't tell apart.
            _manifestEntryMissing = manifestEntry is null,
        };

        foreach (var entry in zip.Entries)
        {
            var name = entry.FullName;
            if (name is "mimetype" or "META-INF/manifest.xml" || name.EndsWith('/'))
            {
                continue;
            }

            if (IsSignatureEntry(name))
            {
                container._entries.Add(new Entry(name, ReadAllBytes(entry), MediaType: null));
                continue;
            }

            if (!name.StartsWith("META-INF/", StringComparison.Ordinal))
            {
                ValidateDataFileName(name);
                var mediaType = mediaTypesByName.GetValueOrDefault(name, "application/octet-stream");
                container._entries.Add(new Entry(name, ReadAllBytes(entry), mediaType));
                continue;
            }

            // Not written back by Save(), but the validator needs the name.
            container._otherMetaInfEntryNames.Add(name);
        }

        return container;
    }

    // Reads the local header at offset 0. ZipArchive.Entries follows the central directory, not the
    // physical layout.
    private static void ValidateMimetypeIsFirstEntryAndStored(Stream stream)
    {
        stream.Position = 0;
        var header = new byte[30];
        if (!TryReadFully(stream, header) ||
            header[0] != 0x50 || header[1] != 0x4B || header[2] != 0x03 || header[3] != 0x04)
        {
            throw new MimetypeNotFirstEntryException(
                "The container is empty or its first entry is not a zip local file header.");
        }

        var nameLength = (ushort)(header[26] | (header[27] << 8));
        var nameBytes = new byte[nameLength];
        if (!TryReadFully(stream, nameBytes) || Encoding.ASCII.GetString(nameBytes) != "mimetype")
        {
            // Name before compression, so a compressed non-mimetype first entry reports the
            // ordering problem.
            throw new MimetypeNotFirstEntryException("The zip's first entry is not named \"mimetype\".");
        }

        var compressionMethod = (ushort)(header[8] | (header[9] << 8));
        if (compressionMethod != 0)
        {
            throw new MimetypeCompressedException(
                "The \"mimetype\" entry must be stored (uncompressed), per the ASiC-E layout requirement.");
        }
    }

    private static bool TryReadFully(Stream stream, byte[] buffer)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            var read = stream.Read(buffer, offset, buffer.Length - offset);
            if (read == 0)
            {
                return false;
            }

            offset += read;
        }

        return true;
    }

    private static byte[] ReadAllBytes(ZipArchiveEntry entry)
    {
        using var entryStream = entry.Open();
        using var buffer = new MemoryStream();
        entryStream.CopyTo(buffer);
        return buffer.ToArray();
    }

    // media-type by full-path, skipping the full-path="/" root row (that's the container's own
    // type, see GenerateManifest).
    private static Dictionary<string, string> ParseManifestMediaTypes(byte[] manifestBytes)
    {
        var doc = new XmlDocument();
        using (var ms = new MemoryStream(manifestBytes))
        {
            doc.Load(ms);
        }

        var nsm = new XmlNamespaceManager(doc.NameTable);
        nsm.AddNamespace("manifest", ManifestNamespace);

        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        var fileEntries = doc.SelectNodes("//manifest:file-entry", nsm);
        if (fileEntries is null)
        {
            return result;
        }

        foreach (XmlElement fileEntry in fileEntries)
        {
            var fullPath = fileEntry.GetAttribute("full-path", ManifestNamespace);
            if (fullPath is "" or "/")
            {
                continue;
            }

            result[fullPath] = fileEntry.GetAttribute("media-type", ManifestNamespace);
        }

        return result;
    }

    /// <summary>Adds a data file entry to the container.</summary>
    public void AddDataFile(string name, Stream content, string mimeType)
    {
        ArgumentNullException.ThrowIfNull(content);
        ArgumentNullException.ThrowIfNull(mimeType);
        ValidateDataFileName(name);

        if (_entries.Any(e => IsSignatureEntry(e.Name)))
        {
            throw new ContainerAlreadySignedException(
                $"Cannot add data file '{name}': the container already contains a signature. " +
                "Data files are immutable once signed.");
        }

        if (_entries.Any(e => e.Name == name))
        {
            throw new DuplicateEntryNameException($"A data file named '{name}' already exists in this container.");
        }

        using var buffer = new MemoryStream();
        content.CopyTo(buffer);
        _entries.Add(new Entry(name, buffer.ToArray(), mimeType));
    }

    /// <summary>The data files currently held by this container.</summary>
    public IReadOnlyList<DataFile> DataFiles =>
        _entries.Where(e => IsDataFileEntry(e.Name))
            .Select(e => new DataFile(e.Name, e.MediaType ?? "application/octet-stream"))
            .ToList();

    /// <summary>
    /// Every data file's name, media type, AND content bytes — what <c>SignatureBuilder.Prepare</c>
    /// needs to compute a <c>ds:Reference</c> digest over each file, which the public
    /// <see cref="DataFiles"/> projection deliberately doesn't expose. Internal rather than public: this
    /// is a signing-layer concern, not part of the container's own public shape — a plain tuple
    /// rather than reaching for a Xades-namespace type keeps AsiceContainer itself free of any
    /// dependency on the signing layer.
    /// <para>
    /// <c>ContainerValidator</c> reads the same tuples to re-compute those digests when checking a
    /// signature — deliberately the same accessor the builder used, so the two cannot disagree
    /// about which bytes a reference covers.
    /// </para>
    /// </summary>
    internal IReadOnlyList<(string Name, string MimeType, byte[] Content)> GetDataFilesForSigning() =>
        _entries.Where(e => IsDataFileEntry(e.Name))
            .Select(e => (e.Name, e.MediaType ?? "application/octet-stream", e.Content))
            .ToList();

    // For ContainerValidator. Open() is tolerant on purpose, it records what it saw and the
    // validator judges. Internal, not part of the container's public shape.

    /// <summary>The <c>mimetype</c> entry's bytes exactly as read; never compared by Open().</summary>
    internal byte[] MimetypeContent => _mimetypeBytes;

    /// <summary>What <see cref="MimetypeContent"/> is supposed to say.</summary>
    internal static string ExpectedMimetypeContent => MimeTypeContent;

    /// <summary>True when this container was opened and had no <c>META-INF/manifest.xml</c> entry.</summary>
    internal bool ManifestEntryMissing => _manifestEntryMissing;

    /// <summary>
    /// The data-file paths the manifest claims, excluding its <c>full-path="/"</c> root row —
    /// what Save() will actually write, so a created container reports its generated manifest's
    /// rows rather than an empty set.
    /// </summary>
    internal IReadOnlyList<string> ManifestFullPaths =>
        ParseManifestMediaTypes(_manifestBytes ?? GenerateManifest()).Keys.ToList();

    /// <summary>
    /// <c>META-INF/*</c> entries that are neither the manifest nor a signature file. Open() drops
    /// them from the model (and Save() therefore does not write them back — unchanged behaviour);
    /// their names are kept only so <c>ContainerValidator</c> can report them.
    /// </summary>
    internal IReadOnlyList<string> OtherMetaInfEntryNames => _otherMetaInfEntryNames;

    /// <summary>The signatures present in this container (empty for a freshly-created one).</summary>
    // Parsed on every access, no caching. A malformed entry throws XadesFormatException from here.
    public IReadOnlyList<ContainerSignature> Signatures =>
        _entries.Where(e => IsSignatureEntry(e.Name))
            .Select(e => new ContainerSignature(XadesSignature.Parse(e.Content)))
            .ToList();

    // Numbered from the existing count, so signing an opened container with signatures0.xml adds
    // signatures1.xml. Returns Task only, read Signatures for the result.
    /// <summary>
    /// One-call signing: prepares, signs the digest with <paramref name="signer"/>, finalizes, and
    /// adds the result to this container as a new <c>META-INF/signatures*.xml</c> entry.
    /// </summary>
    /// <param name="signer">Produces the signature value for the prepared digest.</param>
    /// <param name="options">Signing time, signer roles and production place; defaults when
    /// omitted.</param>
    /// <param name="timestampClient">
    /// When given, the signature is also timestamped — taking it from Baseline B to Baseline T —
    /// via a live call to <paramref name="timestampClient"/>. Omit it (the default) for a Baseline
    /// B signature.
    /// </param>
    /// <param name="ocspClient">
    /// When ALSO given (requires <paramref name="timestampClient"/> and
    /// <paramref name="issuerCertificate"/>), the signature is taken from Baseline T to Baseline LT via a
    /// live OCSP check. See <see cref="Signing.SignatureBuilder.FinalizeAsync"/>.
    /// </param>
    /// <param name="issuerCertificate">Required exactly when <paramref name="ocspClient"/> is
    /// given.</param>
    /// <param name="cancellationToken">Cancels the timestamp and OCSP calls, not a signature
    /// already made.</param>
    public async Task SignAsync(
        IDigestSigner signer,
        SignatureOptions? options = null,
        ITimestampClient? timestampClient = null,
        IOcspClient? ocspClient = null,
        X509Certificate2? issuerCertificate = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(signer);

        var pending = SignatureBuilder.Prepare(this, signer.Certificate, options);
        var signatureValue = await signer.SignDigestAsync(pending.DigestToSign, pending.DigestAlgorithm, cancellationToken)
            .ConfigureAwait(false);
        var signatureXml = await SignatureBuilder.FinalizeAsync(
                pending, signatureValue, timestampClient, ocspClient, issuerCertificate, cancellationToken)
            .ConfigureAwait(false);

        _entries.Add(new Entry(NextSignatureEntryName(), signatureXml, MediaType: null));
    }

    private string NextSignatureEntryName() =>
        $"META-INF/signatures{_entries.Count(e => IsSignatureEntry(e.Name))}.xml";

    /// <summary>Writes the container to a seekable stream in ASiC-E zip layout.</summary>
    public void Save(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (!stream.CanSeek)
        {
            throw new NonSeekableStreamException(
                "AsiceContainer.Save requires a seekable stream: ASiC-E's zip layout requires " +
                "entry sizes to be known up front, and ZipArchive falls back to a data descriptor " +
                "(general-purpose flag bit 3) over a non-seekable stream, which the profile forbids.");
        }

        using var zip = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true);

        WriteEntry(zip, "mimetype", _mimetypeBytes, CompressionLevel.NoCompression);
        WriteEntry(zip, "META-INF/manifest.xml", _manifestBytes ?? GenerateManifest(), CompressionLevel.Optimal);

        foreach (Entry entry in _entries)
        {
            WriteEntry(zip, entry.Name, entry.Content, CompressionLevel.Optimal);
        }
    }

    private static void WriteEntry(ZipArchive zip, string name, byte[] content, CompressionLevel level)
    {
        ZipArchiveEntry entry = zip.CreateEntry(name, level);
        using Stream entryStream = entry.Open();
        entryStream.Write(content, 0, content.Length);
    }

    // Shared by AddDataFile and Open so we never build a container we'd refuse to read back. Only
    // the colon rule plus the obvious path cases, no wider character policy.
    private static void ValidateDataFileName(string name)
    {
        if (string.IsNullOrEmpty(name))
        {
            throw new InvalidDataFileNameException("Data file name must not be empty.");
        }

        if (name.Contains(':'))
        {
            throw new InvalidDataFileNameException($"Data file name '{name}' must not contain ':'.");
        }

        if (name.StartsWith('/') || name.Split('/').Contains(".."))
        {
            throw new InvalidDataFileNameException(
                $"Data file name '{name}' must not be an absolute path or contain a '..' segment.");
        }
    }

    private static bool IsSignatureEntry(string name) =>
        name.StartsWith("META-INF/signatures", StringComparison.Ordinal) &&
        name.EndsWith(".xml", StringComparison.Ordinal);

    private static bool IsDataFileEntry(string name) =>
        !string.Equals(name, "mimetype", StringComparison.Ordinal) &&
        !name.StartsWith("META-INF/", StringComparison.Ordinal) &&
        !name.EndsWith('/');

    // Same shape as ecdsa-lt.asice's manifest, including the full-path="/" root row with the
    // container mimetype. Only used for created containers, opened ones keep their manifest.
    private byte[] GenerateManifest()
    {
        var doc = new XmlDocument();
        doc.AppendChild(doc.CreateXmlDeclaration("1.0", "UTF-8", "no"));

        var root = doc.CreateElement("manifest", "manifest", ManifestNamespace);
        doc.AppendChild(root);
        SetManifestAttribute(doc, root, "version", "1.2");

        AppendFileEntry(doc, root, "/", MimeTypeContent);
        foreach (var entry in _entries.Where(e => IsDataFileEntry(e.Name)))
        {
            AppendFileEntry(doc, root, entry.Name, entry.MediaType ?? "application/octet-stream");
        }

        using var buffer = new MemoryStream();
        var settings = new XmlWriterSettings { Encoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false) };
        using (var writer = XmlWriter.Create(buffer, settings))
        {
            doc.Save(writer);
        }

        return buffer.ToArray();
    }

    private static void AppendFileEntry(XmlDocument doc, XmlElement root, string fullPath, string mediaType)
    {
        var entry = doc.CreateElement("manifest", "file-entry", ManifestNamespace);
        SetManifestAttribute(doc, entry, "full-path", fullPath);
        SetManifestAttribute(doc, entry, "media-type", mediaType);
        root.AppendChild(entry);
    }

    private static void SetManifestAttribute(XmlDocument doc, XmlElement element, string localName, string value)
    {
        var attribute = doc.CreateAttribute("manifest", localName, ManifestNamespace);
        attribute.Value = value;
        element.SetAttributeNode(attribute);
    }
}

/// <summary>A single data file held by an <see cref="AsiceContainer"/>.</summary>
public sealed record DataFile(string Name, string MimeType);

/// <summary>
/// A single signature held by an <see cref="AsiceContainer"/>. A thin public facade over the
/// internal <see cref="XadesSignature"/> parse result — exposes what a caller generally wants (who
/// signed, when, whether the math checks out), not a 1:1 mirror of the XML. Validation against
/// trust/revocation/referenced-data-matching is <see cref="Validation.ContainerValidator"/>'s job —
/// this type only ever reports signature MATH, never a trust verdict.
/// </summary>
public sealed class ContainerSignature
{
    private readonly XadesSignature _xades;

    internal ContainerSignature(XadesSignature xades) => _xades = xades;

    /// <summary>
    /// The parsed model behind this facade. Internal: <c>ContainerValidator</c> needs the
    /// <c>ds:Reference</c> list, which this type deliberately does not expose publicly — a caller
    /// who wants a verdict should ask the validator, not re-implement one.
    /// </summary>
    internal XadesSignature Xades => _xades;

    /// <summary><c>ds:Signature/@Id</c>.</summary>
    public string SignatureId => _xades.SignatureId;

    /// <summary><c>xades:SigningTime</c>.</summary>
    public DateTimeOffset SigningTime => _xades.SigningTime;

    /// <summary>The certificate that produced this signature, from <c>ds:KeyInfo</c>.</summary>
    public X509Certificate2 SignerCertificate => _xades.SignerCertificate;

    /// <summary><c>ds:SignatureMethod/@Algorithm</c> — which algorithm/key-type signed this.</summary>
    public string SignatureMethod => _xades.SignatureMethod;

    /// <summary>
    /// The raw RFC 3161 token DER bytes from <c>xades:EncapsulatedTimeStamp</c>, or null for a
    /// Baseline-B-only signature that was never timestamped. Not judged here — verifying the
    /// token's own imprint/signature/trust is <see cref="Validation.ContainerValidator"/>'s job.
    /// </summary>
    public byte[]? SignatureTimestamp => _xades.SignatureTimestamp;

    /// <summary>
    /// Raw DER certificates from <c>xades:CertificateValues</c>, or empty for a signature that
    /// isn't yet Baseline LT. Not judged here — see <see cref="SignatureTimestamp"/>'s remarks.
    /// </summary>
    public IReadOnlyList<byte[]> CertificateValues => _xades.CertificateValues;

    /// <summary>
    /// Raw OCSP response bytes from <c>xades:RevocationValues/xades:OCSPValues</c>, or empty for a
    /// signature that isn't yet Baseline LT. Not judged here — see
    /// <see cref="SignatureTimestamp"/>'s remarks.
    /// </summary>
    public IReadOnlyList<byte[]> OcspResponses => _xades.OcspResponses;

    /// <summary>
    /// Re-canonicalizes <c>ds:SignedInfo</c> and verifies <c>ds:SignatureValue</c> against
    /// <see cref="SignerCertificate"/>. Signature math only — says nothing about trust, revocation, or
    /// whether the referenced data actually matches (that is
    /// <see cref="Validation.ContainerValidator"/>).
    /// </summary>
    public bool VerifySignatureValue() => _xades.VerifySignatureValue();
}
