using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml;
using EstSign.Core.Signing;

namespace EstSign.Core.Xades;

/// <summary>
/// Builds the <c>asic:XAdESSignatures</c> document for a new signature: SignedInfo, the data
/// object references, and the XAdES SignedProperties.
/// </summary>
// Builds the unsigned XAdES document by hand (XmlDocument, never SignedXml, see Canonicalizer).
// The shape matches tests/fixtures/ecdsa-lt.asice:
//
//   asic:XAdESSignatures
//     ds:Signature                      Id=id-<hex>
//       ds:SignedInfo
//         ds:CanonicalizationMethod     Algorithm=...xml-exc-c14n#
//         ds:SignatureMethod            Algorithm=...ecdsa-sha384 | ...rsa-sha256
//         ds:Reference                  Id=r-id-<hex>-1  URI=<percent-encoded data file name>
//           ds:DigestMethod             Algorithm=...xmlenc#sha256
//           ds:DigestValue              <SHA-256 of the zip entry bytes>
//         ds:Reference                  Type=...01903#SignedProperties  URI=#xades-id-<hex>
//           ds:Transforms               <- only this reference has transforms
//             ds:Transform              Algorithm=...xml-exc-c14n#
//           ds:DigestMethod             Algorithm=...xmlenc#sha256
//           ds:DigestValue
//       ds:SignatureValue               Id=value-id-<hex>  <- empty, Finalize fills it
//       ds:KeyInfo
//         ds:X509Data
//           ds:X509Certificate          <signer cert, base64 DER>
//       ds:Object
//         xades:QualifyingProperties    Target=#id-<hex>
//           xades:SignedProperties      Id=xades-id-<hex>
//             xades:SignedSignatureProperties
//               xades:SigningTime       UTC, no milliseconds
//               xades:SigningCertificate          <- 1.3.2 form, not V2 (see XadesConstants)
//                 xades:Cert
//                   xades:CertDigest    SHA-256 over the signer cert's DER
//                   xades:IssuerSerial
//               [xades:SignatureProductionPlace]  <- only when set
//               [xades:SignerRole]                <- only when set
//             xades:SignedDataObjectProperties
//               xades:DataObjectFormat  ObjectReference=#<data reference Id>, one per file
//                 xades:MimeType
//
// Every DigestMethod is SHA-256 regardless of key type. SignatureMethod depends on the key, see
// SignatureAlgorithmSelection.
//
// The data reference URI goes through AsiceEntryName.ToReferenceUri, the zip entry keeps the real
// name. Its digest is over the raw entry bytes.
//
// When this returns, SignedInfo is final except for SignatureValue, so SignatureBuilder.Prepare
// only has to canonicalize and hash SignedInfo.
internal static class XadesXmlBuilder
{
    /// <summary>
    /// Builds the complete unsigned signature document: everything except the
    /// <c>ds:SignatureValue</c> content, which Finalize fills in once the signature value comes
    /// back from the signer. Every digest that does not depend on the signature value itself —
    /// data references, the SignedProperties reference, the signing certificate's digest — is
    /// already computed and embedded.
    /// </summary>
    /// <param name="dataFiles">Name, media type and content bytes for every data file being signed.</param>
    /// <param name="signerCertificate">Public-key-only is enough — nothing here needs a private key.</param>
    /// <param name="options">Signing time, optional SignerRole / ProductionPlace.</param>
    public static XmlDocument BuildUnsigned(
        IReadOnlyList<SignedDataFile> dataFiles,
        X509Certificate2 signerCertificate,
        SignatureOptions options)
    {
        ArgumentNullException.ThrowIfNull(dataFiles);
        ArgumentNullException.ThrowIfNull(signerCertificate);
        ArgumentNullException.ThrowIfNull(options);

        if (dataFiles.Count == 0)
        {
            throw new ArgumentException("At least one data file is required to build a signature.", nameof(dataFiles));
        }

        // One random token drives every Id, same shape as the fixtures (see
        // XadesConstants.IdPrefixes).
        var idToken = Guid.NewGuid().ToString("N");
        var signatureId = XadesConstants.IdPrefixes.Signature + idToken;
        var signedPropertiesId = XadesConstants.IdPrefixes.SignedProperties + idToken;
        var signatureValueId = XadesConstants.IdPrefixes.SignatureValue + idToken;

        var (signatureMethodUri, _, _) = SignatureAlgorithmSelection.SelectFor(signerCertificate);

        var doc = new XmlDocument { PreserveWhitespace = true };
        var root = CreateElement(doc, XadesConstants.Prefixes.Asic, "XAdESSignatures", XadesConstants.Namespaces.Asic);
        doc.AppendChild(root);

        var signatureEl = CreateElement(doc, XadesConstants.Prefixes.DSig, "Signature", XadesConstants.Namespaces.DSig);
        signatureEl.SetAttribute("Id", signatureId);
        root.AppendChild(signatureEl);

        var signedInfoEl = CreateElement(doc, XadesConstants.Prefixes.DSig, "SignedInfo", XadesConstants.Namespaces.DSig);
        signatureEl.AppendChild(signedInfoEl);

        var c14nMethodEl = CreateElement(doc, XadesConstants.Prefixes.DSig, "CanonicalizationMethod", XadesConstants.Namespaces.DSig);
        c14nMethodEl.SetAttribute("Algorithm", XadesConstants.Algorithms.ExcC14N);
        signedInfoEl.AppendChild(c14nMethodEl);

        var signatureMethodEl = CreateElement(doc, XadesConstants.Prefixes.DSig, "SignatureMethod", XadesConstants.Namespaces.DSig);
        signatureMethodEl.SetAttribute("Algorithm", signatureMethodUri);
        signedInfoEl.AppendChild(signatureMethodEl);

        var dataReferenceIds = new string[dataFiles.Count];
        for (var i = 0; i < dataFiles.Count; i++)
        {
            var dataFile = dataFiles[i];
            var referenceId = $"{XadesConstants.IdPrefixes.DataReference}{idToken}-{i + 1}";
            dataReferenceIds[i] = referenceId;

            var referenceEl = CreateElement(doc, XadesConstants.Prefixes.DSig, "Reference", XadesConstants.Namespaces.DSig);
            referenceEl.SetAttribute("Id", referenceId);
            referenceEl.SetAttribute("URI", AsiceEntryName.ToReferenceUri(dataFile.Name));
            AppendDigestElements(doc, referenceEl, SHA256.HashData(dataFile.Content));
            signedInfoEl.AppendChild(referenceEl);
        }

        var signedPropertiesEl = BuildSignedProperties(
            doc, signedPropertiesId, dataFiles, dataReferenceIds, signerCertificate, options);

        // Built here but attached at the end: the schema wants ds:Object last (SignedInfo,
        // SignatureValue, KeyInfo?, Object*). SiVa rejects the whole document otherwise.
        // Canonicalizing SignedProperties before it's attached is fine, Canonicalize only looks at
        // descendants.
        var qualifyingPropertiesEl = CreateElement(doc, XadesConstants.Prefixes.Xades, "QualifyingProperties", XadesConstants.Namespaces.Xades);
        qualifyingPropertiesEl.SetAttribute("Target", "#" + signatureId);
        var signatureObjectEl = CreateElement(doc, XadesConstants.Prefixes.DSig, "Object", XadesConstants.Namespaces.DSig);
        signatureObjectEl.AppendChild(qualifyingPropertiesEl);
        qualifyingPropertiesEl.AppendChild(signedPropertiesEl);

        var signedPropertiesDigest = Canonicalizer.CanonicalizeAndDigest(
            signedPropertiesEl, XadesConstants.Algorithms.ExcC14N, XadesConstants.Algorithms.Sha256);

        var signedPropertiesReferenceEl = CreateElement(doc, XadesConstants.Prefixes.DSig, "Reference", XadesConstants.Namespaces.DSig);
        signedPropertiesReferenceEl.SetAttribute("Type", XadesConstants.SignedPropertiesReferenceType);
        signedPropertiesReferenceEl.SetAttribute("URI", "#" + signedPropertiesId);
        var transformsEl = CreateElement(doc, XadesConstants.Prefixes.DSig, "Transforms", XadesConstants.Namespaces.DSig);
        var transformEl = CreateElement(doc, XadesConstants.Prefixes.DSig, "Transform", XadesConstants.Namespaces.DSig);
        transformEl.SetAttribute("Algorithm", XadesConstants.Algorithms.ExcC14N);
        transformsEl.AppendChild(transformEl);
        signedPropertiesReferenceEl.AppendChild(transformsEl);
        AppendDigestElements(doc, signedPropertiesReferenceEl, signedPropertiesDigest);
        // After the data references, same order as the fixtures.
        signedInfoEl.AppendChild(signedPropertiesReferenceEl);

        // Empty until Finalize fills it via InsertSignatureValue.
        var signatureValueEl = CreateElement(doc, XadesConstants.Prefixes.DSig, "SignatureValue", XadesConstants.Namespaces.DSig);
        signatureValueEl.SetAttribute("Id", signatureValueId);
        signatureEl.AppendChild(signatureValueEl);

        var keyInfoEl = CreateElement(doc, XadesConstants.Prefixes.DSig, "KeyInfo", XadesConstants.Namespaces.DSig);
        var x509DataEl = CreateElement(doc, XadesConstants.Prefixes.DSig, "X509Data", XadesConstants.Namespaces.DSig);
        var x509CertificateEl = CreateElement(doc, XadesConstants.Prefixes.DSig, "X509Certificate", XadesConstants.Namespaces.DSig);
        x509CertificateEl.InnerText = Convert.ToBase64String(signerCertificate.RawData);
        x509DataEl.AppendChild(x509CertificateEl);
        keyInfoEl.AppendChild(x509DataEl);
        signatureEl.AppendChild(keyInfoEl);

        // Object last, see above.
        signatureEl.AppendChild(signatureObjectEl);

        return doc;
    }

    /// <summary>
    /// Inserts the signature value into an unsigned document's <c>ds:SignatureValue</c>.
    /// Kept separate from <see cref="BuildUnsigned"/> precisely because the two halves happen in
    /// different processes in the two-phase flow.
    /// </summary>
    public static void InsertSignatureValue(XmlDocument document, byte[] signatureValue)
    {
        ArgumentNullException.ThrowIfNull(document);
        ArgumentNullException.ThrowIfNull(signatureValue);

        var nsm = new XmlNamespaceManager(document.NameTable);
        nsm.AddNamespace(XadesConstants.Prefixes.DSig, XadesConstants.Namespaces.DSig);
        var signatureValueEl = document.SelectSingleNode("//ds:SignatureValue", nsm) as XmlElement
            ?? throw new InvalidOperationException("Document has no ds:SignatureValue element — was it built by XadesXmlBuilder.BuildUnsigned?");

        signatureValueEl.InnerText = Convert.ToBase64String(signatureValue);
    }

    private static XmlElement BuildSignedProperties(
        XmlDocument doc,
        string signedPropertiesId,
        IReadOnlyList<SignedDataFile> dataFiles,
        string[] dataReferenceIds,
        X509Certificate2 signerCertificate,
        SignatureOptions options)
    {
        var signedPropertiesEl = CreateElement(doc, XadesConstants.Prefixes.Xades, "SignedProperties", XadesConstants.Namespaces.Xades);
        signedPropertiesEl.SetAttribute("Id", signedPropertiesId);

        var signedSignaturePropertiesEl = CreateElement(doc, XadesConstants.Prefixes.Xades, "SignedSignatureProperties", XadesConstants.Namespaces.Xades);
        signedPropertiesEl.AppendChild(signedSignaturePropertiesEl);

        var signingTimeEl = CreateElement(doc, XadesConstants.Prefixes.Xades, "SigningTime", XadesConstants.Namespaces.Xades);
        signingTimeEl.InnerText = options.ResolvedSigningTime.ToString("yyyy-MM-ddTHH:mm:ssZ");
        signedSignaturePropertiesEl.AppendChild(signingTimeEl);

        signedSignaturePropertiesEl.AppendChild(BuildSigningCertificate(doc, signerCertificate));

        if (options.ProductionPlace is { } place)
        {
            signedSignaturePropertiesEl.AppendChild(BuildSignatureProductionPlace(doc, place));
        }

        if (options.SignerRoles is { Count: > 0 } roles)
        {
            signedSignaturePropertiesEl.AppendChild(BuildSignerRole(doc, roles));
        }

        var signedDataObjectPropertiesEl = CreateElement(doc, XadesConstants.Prefixes.Xades, "SignedDataObjectProperties", XadesConstants.Namespaces.Xades);
        signedPropertiesEl.AppendChild(signedDataObjectPropertiesEl);

        for (var i = 0; i < dataFiles.Count; i++)
        {
            var dataObjectFormatEl = CreateElement(doc, XadesConstants.Prefixes.Xades, "DataObjectFormat", XadesConstants.Namespaces.Xades);
            dataObjectFormatEl.SetAttribute("ObjectReference", "#" + dataReferenceIds[i]);
            var mimeTypeEl = CreateElement(doc, XadesConstants.Prefixes.Xades, "MimeType", XadesConstants.Namespaces.Xades);
            mimeTypeEl.InnerText = dataFiles[i].MimeType;
            dataObjectFormatEl.AppendChild(mimeTypeEl);
            signedDataObjectPropertiesEl.AppendChild(dataObjectFormatEl);
        }

        return signedPropertiesEl;
    }

    private static XmlElement BuildSigningCertificate(XmlDocument doc, X509Certificate2 signerCertificate)
    {
        // 1.3.2 SigningCertificate, not V2. See XadesConstants.
        var signingCertificateEl = CreateElement(doc, XadesConstants.Prefixes.Xades, "SigningCertificate", XadesConstants.Namespaces.Xades);
        var certEl = CreateElement(doc, XadesConstants.Prefixes.Xades, "Cert", XadesConstants.Namespaces.Xades);
        signingCertificateEl.AppendChild(certEl);

        var certDigestEl = CreateElement(doc, XadesConstants.Prefixes.Xades, "CertDigest", XadesConstants.Namespaces.Xades);
        AppendDigestElements(doc, certDigestEl, SHA256.HashData(signerCertificate.RawData));
        certEl.AppendChild(certDigestEl);

        var issuerSerialEl = CreateElement(doc, XadesConstants.Prefixes.Xades, "IssuerSerial", XadesConstants.Namespaces.Xades);
        var issuerNameEl = CreateElement(doc, XadesConstants.Prefixes.DSig, "X509IssuerName", XadesConstants.Namespaces.DSig);
        issuerNameEl.InnerText = FormatIssuerName(signerCertificate.IssuerName);
        issuerSerialEl.AppendChild(issuerNameEl);

        var serialNumberEl = CreateElement(doc, XadesConstants.Prefixes.DSig, "X509SerialNumber", XadesConstants.Namespaces.DSig);
        // GetSerialNumber() is little-endian. This is a decimal string, not DER.
        serialNumberEl.InnerText = new BigInteger(signerCertificate.GetSerialNumber(), isUnsigned: true, isBigEndian: false).ToString();
        issuerSerialEl.AppendChild(serialNumberEl);

        certEl.AppendChild(issuerSerialEl);
        return signingCertificateEl;
    }

    // Comma separated with no space, CN first, like the digidoc4j fixtures ("CN=TEST of
    // ESTEID2018,2.5.4.97=#0c0e...,O=SK ID Solutions AS,C=EE"). X500DistinguishedName puts ", " in
    // between, and SiVa fails that with FORMAT_FAILURE. No RFC 2253 value escaping, none of the
    // certs we deal with need it.
    private static string FormatIssuerName(X500DistinguishedName issuerName) =>
        string.Join(",", issuerName.EnumerateRelativeDistinguishedNames()
            .Select(rdn => $"{RdnTypeName(rdn)}={rdn.GetSingleElementValue()}"));

    private static string RdnTypeName(X500RelativeDistinguishedName rdn)
    {
        var oid = rdn.GetSingleElementType();
        return string.IsNullOrEmpty(oid.FriendlyName) ? oid.Value ?? oid.FriendlyName ?? string.Empty : oid.FriendlyName;
    }

    private static XmlElement BuildSignatureProductionPlace(XmlDocument doc, ProductionPlace place)
    {
        var el = CreateElement(doc, XadesConstants.Prefixes.Xades, "SignatureProductionPlace", XadesConstants.Namespaces.Xades);
        AppendOptionalTextElement(doc, el, "City", place.City);
        AppendOptionalTextElement(doc, el, "StateOrProvince", place.StateOrProvince);
        AppendOptionalTextElement(doc, el, "PostalCode", place.PostalCode);
        AppendOptionalTextElement(doc, el, "CountryName", place.CountryName);
        return el;
    }

    private static XmlElement BuildSignerRole(XmlDocument doc, IReadOnlyList<string> roles)
    {
        var signerRoleEl = CreateElement(doc, XadesConstants.Prefixes.Xades, "SignerRole", XadesConstants.Namespaces.Xades);
        var claimedRolesEl = CreateElement(doc, XadesConstants.Prefixes.Xades, "ClaimedRoles", XadesConstants.Namespaces.Xades);
        signerRoleEl.AppendChild(claimedRolesEl);

        foreach (var role in roles)
        {
            var claimedRoleEl = CreateElement(doc, XadesConstants.Prefixes.Xades, "ClaimedRole", XadesConstants.Namespaces.Xades);
            claimedRoleEl.InnerText = role;
            claimedRolesEl.AppendChild(claimedRoleEl);
        }

        return signerRoleEl;
    }

    private static void AppendOptionalTextElement(XmlDocument doc, XmlElement parent, string localName, string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return;
        }

        var el = CreateElement(doc, XadesConstants.Prefixes.Xades, localName, XadesConstants.Namespaces.Xades);
        el.InnerText = text;
        parent.AppendChild(el);
    }

    private static void AppendDigestElements(XmlDocument doc, XmlElement parent, byte[] digest)
    {
        var digestMethodEl = CreateElement(doc, XadesConstants.Prefixes.DSig, "DigestMethod", XadesConstants.Namespaces.DSig);
        digestMethodEl.SetAttribute("Algorithm", XadesConstants.Algorithms.Sha256);
        parent.AppendChild(digestMethodEl);

        var digestValueEl = CreateElement(doc, XadesConstants.Prefixes.DSig, "DigestValue", XadesConstants.Namespaces.DSig);
        digestValueEl.InnerText = Convert.ToBase64String(digest);
        parent.AppendChild(digestValueEl);
    }

    private static XmlElement CreateElement(XmlDocument doc, string prefix, string localName, string namespaceUri) =>
        doc.CreateElement(prefix, localName, namespaceUri);
}

/// <summary>
/// A data file as the signature sees it: its container entry name, its declared media type, and
/// its bytes (which the data object reference digests directly).
/// </summary>
internal sealed record SignedDataFile(string Name, string MimeType, byte[] Content);

/// <summary>
/// Picks <c>ds:SignatureMethod</c> and the digest algorithm actually fed to the signer from the
/// signer certificate's key — the one decision <see cref="XadesXmlBuilder.BuildUnsigned"/> and
/// <c>SignatureBuilder</c> both need, kept in one place so they can't silently disagree.
/// </summary>
// RSA is PKCS#1 v1.5, not PSS, on purpose. See XadesConstants.Algorithms.RsaSha256.
internal static class SignatureAlgorithmSelection
{
    public static (string SignatureMethodUri, string DigestAlgorithmUri, HashAlgorithmName HashAlgorithmName) SelectFor(
        X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);

        if (certificate.GetRSAPublicKey() is not null)
        {
            return (XadesConstants.Algorithms.RsaSha256, XadesConstants.Algorithms.Sha256, HashAlgorithmName.SHA256);
        }

        if (certificate.GetECDsaPublicKey() is { } ecdsa)
        {
            // P-384 gets SHA-384 like ecdsa-lt.asice, anything else SHA-256.
            return ecdsa.KeySize == 384
                ? (XadesConstants.Algorithms.EcdsaSha384, XadesConstants.Algorithms.Sha384, HashAlgorithmName.SHA384)
                : (XadesConstants.Algorithms.EcdsaSha256, XadesConstants.Algorithms.Sha256, HashAlgorithmName.SHA256);
        }

        throw new NotSupportedException(
            $"Signer certificate '{certificate.Subject}' has neither an RSA nor an ECDSA public key.");
    }
}
