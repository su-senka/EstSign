using System.Security.Cryptography.X509Certificates;
using System.Xml;

namespace EstSign.Core.Xades;

/// <summary>
/// Builds <c>xades:UnsignedProperties</c> — the SignatureTimeStamp that makes a signature Baseline
/// T, and the CertificateValues/RevocationValues that make it Baseline LT.
/// </summary>
// Unsigned properties: B -> T -> LT. Shape from ecdsa-lt.asice (digidoc4j). UnsignedProperties
// comes after SignedProperties:
//
//   xades:QualifyingProperties          Target=#id-<hex>
//     xades:SignedProperties            Id=xades-id-<hex>
//     xades:UnsignedProperties
//       xades:UnsignedSignatureProperties
//         xades:SignatureTimeStamp          Id=TS-<guid>        -> Baseline T
//           ds:CanonicalizationMethod       Algorithm=...xml-exc-c14n#
//           xades:EncapsulatedTimeStamp     Id=ETS-<guid>       RFC 3161 token, base64 DER
//         xades:CertificateValues                               -> Baseline LT
//           xades:EncapsulatedX509Certificate                   one per cert passed in
//         xades:RevocationValues
//           xades:OCSPValues
//             xades:EncapsulatedOCSPValue                       OCSP response as received, base64
//
// None of the LT elements have an Id. The fixture carries six certs (TSA and responder chains),
// FinalizeAsync passes two: the responder cert and the signer's issuer.
//
// Element order matters. SiVa rejects the whole document when the schema order is wrong, so check
// against the fixture, not memory.
//
// The timestamp imprint is SHA-256 over the canonicalized ds:SignatureValue element (tag, xmlns:ds
// and Id included), not over the signature bytes. Checked against the fixture:
//
//     token imprint                   m/YEHqspm5UnJk4dncXD3F5QG2RmFvAEW3pRmK+pU84=
//     SHA256(canonicalized element)   m/YEHqspm5UnJk4dncXD3F5QG2RmFvAEW3pRmK+pU84=   match
//     SHA256(raw signature bytes)     Q/7eE+iK3ZFOJcGKDh6v2x7//zzZTRZtK+Zvj5pXnm8=   no match
//
// The CanonicalizationMethod child has to name the algorithm actually used.
//
// Timestamp first, then OCSP. The policy wants producedAt after the timestamp and close to it (the
// fixture has 3 s), and getting it backwards fails with an unhelpful message.
//
// LT only counts when the OCSP response is about this signer. DSS still says T if the response is
// valid but for another cert. So you need a real SK cert (Smart-ID or Mobile-ID) to see LT at all,
// TestPki certs have no AIA and no responder.
internal static class XadesUnsignedProperties
{
    /// <summary>
    /// Appends <c>xades:UnsignedProperties</c> with a SignatureTimeStamp to a signed document,
    /// taking it from Baseline B to Baseline T.
    /// </summary>
    /// <param name="signedDocument">A document whose <c>ds:SignatureValue</c> is already filled in.</param>
    /// <param name="timestampToken">The raw RFC 3161 token DER — see <c>TimestampResult.RawToken</c>.</param>
    /// <exception cref="InvalidOperationException">
    /// The document has no <c>xades:QualifyingProperties</c>, or already has an
    /// <c>xades:UnsignedProperties</c> — this method is meant to be called at most once, before
    /// <see cref="AppendValidationData"/>.
    /// </exception>
    public static void AppendSignatureTimeStamp(XmlDocument signedDocument, byte[] timestampToken)
    {
        ArgumentNullException.ThrowIfNull(signedDocument);
        ArgumentNullException.ThrowIfNull(timestampToken);

        var nsm = BuildNamespaceManager(signedDocument);

        var qualifyingPropertiesEl = signedDocument.SelectSingleNode("//xades:QualifyingProperties", nsm) as XmlElement
            ?? throw new InvalidOperationException(
                "Document has no xades:QualifyingProperties element — was it built by XadesXmlBuilder.BuildUnsigned?");

        if (signedDocument.SelectSingleNode("//xades:UnsignedProperties", nsm) is not null)
        {
            throw new InvalidOperationException(
                "Document already has an xades:UnsignedProperties element — AppendSignatureTimeStamp " +
                "must be called at most once, and before AppendValidationData.");
        }

        // After SignedProperties, which is the only child so far, so AppendChild is enough.
        var unsignedPropertiesEl = CreateElement(signedDocument, XadesConstants.Prefixes.Xades, "UnsignedProperties");
        qualifyingPropertiesEl.AppendChild(unsignedPropertiesEl);

        var unsignedSignaturePropertiesEl = CreateElement(signedDocument, XadesConstants.Prefixes.Xades, "UnsignedSignatureProperties");
        unsignedPropertiesEl.AppendChild(unsignedSignaturePropertiesEl);

        // TS-/ETS- share one dashed GUID, like the fixture (not the 32-hex token XadesXmlBuilder
        // uses).
        var timestampGuid = Guid.NewGuid().ToString();

        var signatureTimeStampEl = CreateElement(signedDocument, XadesConstants.Prefixes.Xades, "SignatureTimeStamp");
        signatureTimeStampEl.SetAttribute("Id", "TS-" + timestampGuid);
        unsignedSignaturePropertiesEl.AppendChild(signatureTimeStampEl);

        var c14nMethodEl = CreateElement(signedDocument, XadesConstants.Prefixes.DSig, "CanonicalizationMethod");
        c14nMethodEl.SetAttribute("Algorithm", XadesConstants.Algorithms.ExcC14N);
        signatureTimeStampEl.AppendChild(c14nMethodEl);

        var encapsulatedTimeStampEl = CreateElement(signedDocument, XadesConstants.Prefixes.Xades, "EncapsulatedTimeStamp");
        encapsulatedTimeStampEl.SetAttribute("Id", "ETS-" + timestampGuid);
        encapsulatedTimeStampEl.InnerText = Convert.ToBase64String(timestampToken);
        signatureTimeStampEl.AppendChild(encapsulatedTimeStampEl);
    }

    /// <summary>
    /// Appends CertificateValues and RevocationValues, taking a Baseline T signature to Baseline
    /// LT. Must be called AFTER <see cref="AppendSignatureTimeStamp"/> — see the
    /// ordering note above.
    /// </summary>
    /// <param name="signedDocument">The signature document the validation data is appended to.</param>
    /// <param name="certificates">The responder certificate and the issuer chain.</param>
    /// <param name="ocspResponse">The OCSP response bytes exactly as received; never re-encoded.</param>
    /// <exception cref="InvalidOperationException">
    /// <see cref="AppendSignatureTimeStamp"/> has not been called yet, or this method already has been.
    /// </exception>
    public static void AppendValidationData(
        XmlDocument signedDocument,
        IReadOnlyList<X509Certificate2> certificates,
        byte[] ocspResponse)
    {
        ArgumentNullException.ThrowIfNull(signedDocument);
        ArgumentNullException.ThrowIfNull(certificates);
        ArgumentNullException.ThrowIfNull(ocspResponse);
        if (certificates.Count == 0)
        {
            throw new ArgumentException("At least one certificate is required.", nameof(certificates));
        }

        var nsm = BuildNamespaceManager(signedDocument);

        // Only there after AppendSignatureTimeStamp, which is what enforces timestamp first.
        var unsignedSignaturePropertiesEl = signedDocument.SelectSingleNode(
                "//xades:UnsignedProperties/xades:UnsignedSignatureProperties", nsm) as XmlElement
            ?? throw new InvalidOperationException(
                "Document has no xades:UnsignedSignatureProperties — call AppendSignatureTimeStamp first.");

        if (signedDocument.SelectSingleNode("//xades:CertificateValues", nsm) is not null)
        {
            throw new InvalidOperationException(
                "Document already has an xades:CertificateValues element — AppendValidationData " +
                "must be called at most once.");
        }

        // After the SignatureTimeStamp. No Ids anywhere, see above.
        var certificateValuesEl = CreateElement(signedDocument, XadesConstants.Prefixes.Xades, "CertificateValues");
        unsignedSignaturePropertiesEl.AppendChild(certificateValuesEl);
        foreach (var certificate in certificates)
        {
            var certEl = CreateElement(signedDocument, XadesConstants.Prefixes.Xades, "EncapsulatedX509Certificate");
            certEl.InnerText = Convert.ToBase64String(certificate.RawData);
            certificateValuesEl.AppendChild(certEl);
        }

        var revocationValuesEl = CreateElement(signedDocument, XadesConstants.Prefixes.Xades, "RevocationValues");
        unsignedSignaturePropertiesEl.AppendChild(revocationValuesEl);
        var ocspValuesEl = CreateElement(signedDocument, XadesConstants.Prefixes.Xades, "OCSPValues");
        revocationValuesEl.AppendChild(ocspValuesEl);
        var encapsulatedOcspValueEl = CreateElement(signedDocument, XadesConstants.Prefixes.Xades, "EncapsulatedOCSPValue");
        encapsulatedOcspValueEl.InnerText = Convert.ToBase64String(ocspResponse);
        ocspValuesEl.AppendChild(encapsulatedOcspValueEl);
    }

    /// <summary>
    /// Computes the SignatureTimeStamp's message imprint: the digest of the canonicalized
    /// <c>ds:SignatureValue</c> element. See the verified note above for why it is the ELEMENT and
    /// not the signature bytes.
    /// </summary>
    /// <param name="digestAlgorithm">
    /// A digest algorithm URI from <see cref="XadesConstants.Algorithms"/>. A VALIDATOR passes
    /// whatever the token itself declares, not this library's own choice. Callers building an
    /// actual Baseline-T signature must pass <see cref="XadesConstants.Algorithms.Sha256"/> — the
    /// real fixture's imprint is SHA-256 regardless of the signature's own signing algorithm (see
    /// the verified note above); this method stays agnostic to that choice so it can be pinned in
    /// one place by the caller instead of assumed here.
    /// </param>
    /// <param name="signatureScope">
    /// The document being built (the signing path), or ONE <c>ds:Signature</c> element (the
    /// validation path — a container may hold several signatures and each has its own imprint, so
    /// the search is relative to this node, never absolute from the document root).
    /// </param>
    public static byte[] ComputeTimestampImprint(XmlNode signatureScope, string digestAlgorithm)
    {
        ArgumentNullException.ThrowIfNull(signatureScope);
        ArgumentNullException.ThrowIfNull(digestAlgorithm);

        var document = signatureScope as XmlDocument ?? signatureScope.OwnerDocument
            ?? throw new ArgumentException("Node belongs to no document.", nameof(signatureScope));
        var nsm = BuildNamespaceManager(document);
        var signatureValueEl = signatureScope.SelectSingleNode(".//ds:SignatureValue", nsm)
            ?? throw new InvalidOperationException(
                "Document has no ds:SignatureValue element — was it built by XadesXmlBuilder.BuildUnsigned?");

        return Canonicalizer.CanonicalizeAndDigest(signatureValueEl, XadesConstants.Algorithms.ExcC14N, digestAlgorithm);
    }

    private static XmlNamespaceManager BuildNamespaceManager(XmlDocument document)
    {
        var nsm = new XmlNamespaceManager(document.NameTable);
        nsm.AddNamespace(XadesConstants.Prefixes.DSig, XadesConstants.Namespaces.DSig);
        nsm.AddNamespace(XadesConstants.Prefixes.Xades, XadesConstants.Namespaces.Xades);
        return nsm;
    }

    private static XmlElement CreateElement(XmlDocument document, string prefix, string localName)
    {
        var namespaceUri = prefix switch
        {
            XadesConstants.Prefixes.DSig => XadesConstants.Namespaces.DSig,
            XadesConstants.Prefixes.Xades => XadesConstants.Namespaces.Xades,
            _ => throw new ArgumentOutOfRangeException(nameof(prefix), prefix, "Unrecognized namespace prefix."),
        };

        return document.CreateElement(prefix, localName, namespaceUri);
    }
}
