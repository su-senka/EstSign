using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;
using EstSign.Core.Ocsp;
using EstSign.Core.Timestamping;
using EstSign.Core.Xades;

namespace EstSign.Core.Signing;

/// <summary>
/// The two-phase signing entry point: <see cref="Prepare"/> hands out a digest,
/// <see cref="FinalizeAsync"/> takes the signature value back.
/// </summary>
// Two phases.
//
// Prepare:
// 1. Refuse a container with no data files.
// 2. XadesXmlBuilder.BuildUnsigned, which also embeds the SignedProperties digest, so SignedInfo
// comes back final except for SignatureValue.
// 3. Canonicalize SignedInfo and hash it with SignatureAlgorithmSelection's choice, the same one
// the builder used for SignatureMethod.
// 4. Return that digest and the unsigned document as a PendingSignature.
//
// Finalize inserts the value, verifies it offline before returning anything, then adds the
// timestamp and OCSP if asked. Timestamp first, the policy wants OCSP after it and close to it.
//
// Prepare takes a certificate, never a key. The key lives on someone's phone or card. Only
// X509DigestSigner holds one.
public static class SignatureBuilder
{
    /// <summary>
    /// Phase one: builds the unsigned XAdES signature over the container's data files and returns
    /// the digest to be signed. Requires no private key.
    /// </summary>
    /// <exception cref="ArgumentException">The container has no data files.</exception>
    public static PendingSignature Prepare(
        AsiceContainer container,
        X509Certificate2 signerCertificate,
        SignatureOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(container);
        ArgumentNullException.ThrowIfNull(signerCertificate);

        var rawDataFiles = container.GetDataFilesForSigning();
        if (rawDataFiles.Count == 0)
        {
            throw new ArgumentException("The container has no data files to sign.", nameof(container));
        }

        var dataFiles = rawDataFiles
            .Select(f => new SignedDataFile(f.Name, f.MimeType, f.Content))
            .ToList();

        var unsignedDocument = XadesXmlBuilder.BuildUnsigned(dataFiles, signerCertificate, options ?? new SignatureOptions());

        var (signatureMethodUri, digestAlgorithmUri, _) = SignatureAlgorithmSelection.SelectFor(signerCertificate);

        var nsm = new XmlNamespaceManager(unsignedDocument.NameTable);
        nsm.AddNamespace(XadesConstants.Prefixes.DSig, XadesConstants.Namespaces.DSig);
        var signedInfoEl = unsignedDocument.SelectSingleNode("//ds:SignedInfo", nsm)
            ?? throw new InvalidOperationException("XadesXmlBuilder.BuildUnsigned did not produce a ds:SignedInfo element.");

        var digestToSign = Canonicalizer.CanonicalizeAndDigest(signedInfoEl, XadesConstants.Algorithms.ExcC14N, digestAlgorithmUri);

        return new PendingSignature(digestToSign, digestAlgorithmUri, signatureMethodUri, SerializeDocument(unsignedDocument));
    }

    /// <summary>
    /// Phase two: inserts <paramref name="signatureValue"/>, verifies it, and returns the finished
    /// signature XML ready to be added to a container. When <paramref name="timestampClient"/> is
    /// given, also fetches and embeds a SignatureTimeStamp (Baseline T); when
    /// <paramref name="ocspClient"/> is ALSO given (it requires <paramref name="timestampClient"/> — Baseline
    /// LT builds on Baseline T, never on its own), fetches and embeds a CertificateValues /
    /// RevocationValues pair after the timestamp (Baseline LT — the validation policy requires the
    /// OCSP response to be produced after the timestamp and close to it, see
    /// <see cref="XadesUnsignedProperties"/>'s remarks). Omit both (the default) for a Baseline B
    /// signature.
    /// </summary>
    /// <param name="pending">What <see cref="Prepare"/> returned, possibly after a JSON round
    /// trip.</param>
    /// <param name="signatureValue">The raw signature over
    /// <c>PendingSignature.DigestToSign</c>.</param>
    /// <param name="timestampClient">When given, takes the signature from Baseline B to T.</param>
    /// <param name="ocspClient">When also given, takes it from T to LT. Requires an issuer.</param>
    /// <param name="issuerCertificate">
    /// Required exactly when <paramref name="ocspClient"/> is given: the certificate that issued
    /// the signer's own certificate — needed both to build the OCSP request's CertID and to embed
    /// alongside the OCSP responder's certificate in CertificateValues.
    /// </param>
    /// <param name="cancellationToken">Cancels the timestamp and OCSP calls.</param>
    /// <exception cref="SignatureVerificationFailedException">
    /// The inserted signature value does not verify against
    /// <see cref="PendingSignature.DigestToSign"/> and the certificate embedded in
    /// <see cref="PendingSignature.UnsignedSignatureXml"/>. Handing back a signature nobody checked, in
    /// a security library, is how a crypto bug reaches a public post, so this is not optional.
    /// </exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="ocspClient"/> was given without <paramref name="timestampClient"/> or
    /// without <paramref name="issuerCertificate"/>.
    /// </exception>
    /// <exception cref="TimestampException">
    /// <paramref name="timestampClient"/> was given and its TSA's response could not be trusted.
    /// </exception>
    /// <exception cref="OcspException">
    /// <paramref name="ocspClient"/> was given and its responder's response could not be trusted,
    /// or reported anything other than <see cref="OcspCertificateStatus.Good"/> for the signer
    /// certificate — this method refuses to build an LT signature on a non-good status.
    /// </exception>
    // Async because of the timestamp and OCSP calls.
    public static async Task<byte[]> FinalizeAsync(
        PendingSignature pending,
        byte[] signatureValue,
        ITimestampClient? timestampClient = null,
        IOcspClient? ocspClient = null,
        X509Certificate2? issuerCertificate = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(pending);
        ArgumentNullException.ThrowIfNull(signatureValue);

        if (ocspClient is not null && timestampClient is null)
        {
            throw new ArgumentException(
                "ocspClient requires timestampClient — Baseline LT builds on Baseline T, never on its own.",
                nameof(ocspClient));
        }

        if (ocspClient is not null && issuerCertificate is null)
        {
            throw new ArgumentException(
                "ocspClient requires issuerCertificate — needed both to build the OCSP request and " +
                "to embed in CertificateValues.",
                nameof(ocspClient));
        }

        cancellationToken.ThrowIfCancellationRequested();

        var document = new XmlDocument { PreserveWhitespace = true };
        document.LoadXml(Encoding.UTF8.GetString(pending.UnsignedSignatureXml));

        XadesXmlBuilder.InsertSignatureValue(document, signatureValue);

        using var signerCertificate = ExtractSignerCertificate(document);

        // SignatureValue is a sibling of SignedInfo, so inserting it doesn't change SignedInfo's
        // canonical bytes, DigestToSign is still right.
        VerifySignatureValue(signerCertificate, pending.DigestToSign, pending.DigestAlgorithm, signatureValue);

        if (timestampClient is not null)
        {
            // Always SHA-256. ecdsa-lt.asice is signed with SHA-384 and its timestamp imprint is
            // still SHA-256.
            var imprint = XadesUnsignedProperties.ComputeTimestampImprint(document, XadesConstants.Algorithms.Sha256);
            var timestamp = await timestampClient.GetTimestampAsync(imprint, HashAlgorithmName.SHA256, cancellationToken)
                .ConfigureAwait(false);
            XadesUnsignedProperties.AppendSignatureTimeStamp(document, timestamp.RawToken);
        }

        if (ocspClient is not null)
        {
            var ocspResult = await ocspClient.CheckAsync(signerCertificate, issuerCertificate!, cancellationToken: cancellationToken)
                .ConfigureAwait(false);

            if (ocspResult.Status != OcspCertificateStatus.Good)
            {
                throw new OcspException(
                    $"OCSP responder reported '{ocspResult.Status}' for the signer certificate " +
                    $"'{signerCertificate.Subject}' — refusing to build a Baseline LT signature on it.");
            }

            XadesUnsignedProperties.AppendValidationData(
                document,
                [ocspResult.ResponderCertificate, issuerCertificate!],
                ocspResult.RawResponse);
        }

        return SerializeDocument(document);
    }

    private static X509Certificate2 ExtractSignerCertificate(XmlDocument document)
    {
        var nsm = new XmlNamespaceManager(document.NameTable);
        nsm.AddNamespace(XadesConstants.Prefixes.DSig, XadesConstants.Namespaces.DSig);

        var certificateText = document.SelectSingleNode("//ds:X509Certificate", nsm)?.InnerText
            ?? throw new InvalidOperationException("Document has no ds:X509Certificate to verify the signature against.");

        return X509CertificateLoader.LoadCertificate(Convert.FromBase64String(certificateText));
    }

    private static void VerifySignatureValue(X509Certificate2 certificate, byte[] digest, string digestAlgorithm, byte[] signatureValue)
    {
        var hashAlgorithmName = DigestAlgorithms.ToHashAlgorithmName(digestAlgorithm);

        var verified = certificate.GetRSAPublicKey() is { } rsa
            ? rsa.VerifyHash(digest, signatureValue, hashAlgorithmName, RSASignaturePadding.Pkcs1)
            : certificate.GetECDsaPublicKey() is { } ecdsa
                ? ecdsa.VerifyHash(digest, signatureValue)
                : throw new NotSupportedException(
                    $"Certificate '{certificate.Subject}' has neither an RSA nor an ECDSA public key.");

        if (!verified)
        {
            throw new SignatureVerificationFailedException(
                "The signature value does not verify against the embedded certificate and computed " +
                "digest. Either the wrong key signed the digest, or something was tampered with " +
                "between Prepare and FinalizeAsync.");
        }
    }

    // No BOM, same as GenerateManifest.
    private static byte[] SerializeDocument(XmlDocument document)
    {
        using var buffer = new MemoryStream();
        var settings = new XmlWriterSettings { Encoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false) };
        using (var writer = XmlWriter.Create(buffer, settings))
        {
            document.Save(writer);
        }

        return buffer.ToArray();
    }
}
