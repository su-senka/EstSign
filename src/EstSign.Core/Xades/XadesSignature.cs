using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;

namespace EstSign.Core.Xades;

/// <summary>
/// An existing XAdES signature parsed into an immutable model.
/// </summary>
// Parses one signatures*.xml entry. Tests run it against both digidoc4j's fixtures and
// XadesXmlBuilder's output.
//
// Tolerated, because real fixtures vary:
// - Type="" on a data reference (rsa-lt), Type missing (ecdsa-lt), or a real value
//   (SignedProperties ref). Never required, never compared to "".
// - SignatureTimeStamp, CertificateValues, RevocationValues are parsed but not judged here,
//   ContainerValidator does that.
// - SignaturePolicyIdentifier (BDOC time-mark only) isn't modeled.
// - Element order and unknown optional elements, everything is found by XPath.
//
// Rejected with a XadesFormatException subtype: a missing required element, or a c14n/signature
// algorithm we can't do.
//
// Parses the raw entry bytes AsiceContainer keeps, without re-serializing, so Save() still writes
// the original bytes.
internal sealed class XadesSignature
{
    private readonly XmlElement _signedInfoElement;
    private readonly XmlElement _signatureElement;

    private XadesSignature(
        string signatureId,
        DateTimeOffset signingTime,
        X509Certificate2 signerCertificate,
        string canonicalizationMethod,
        string signatureMethod,
        byte[] signatureValue,
        IReadOnlyList<XadesReference> references,
        byte[] rawXml,
        XmlElement signedInfoElement,
        XmlElement signatureElement,
        XadesSigningCertificateReference? signingCertificateReference,
        bool hasSignaturePolicyIdentifier,
        byte[]? signatureTimestamp,
        IReadOnlyList<byte[]> certificateValues,
        IReadOnlyList<byte[]> ocspResponses)
    {
        SignatureId = signatureId;
        SigningTime = signingTime;
        SignerCertificate = signerCertificate;
        CanonicalizationMethod = canonicalizationMethod;
        SignatureMethod = signatureMethod;
        SignatureValue = signatureValue;
        References = references;
        RawXml = rawXml;
        _signedInfoElement = signedInfoElement;
        _signatureElement = signatureElement;
        SigningCertificateReference = signingCertificateReference;
        HasSignaturePolicyIdentifier = hasSignaturePolicyIdentifier;
        SignatureTimestamp = signatureTimestamp;
        CertificateValues = certificateValues;
        OcspResponses = ocspResponses;
    }

    public string SignatureId { get; }
    public DateTimeOffset SigningTime { get; }

    /// <summary>The certificate that produced this signature, from <c>ds:KeyInfo</c>.</summary>
    // X509CertificateLoader takes exactly one DER/PEM cert. The old byte[] constructor also took
    // PKCS#7/PKCS#12 blobs from untrusted input.
    public X509Certificate2 SignerCertificate { get; }

    public string CanonicalizationMethod { get; }
    public string SignatureMethod { get; }
    public byte[] SignatureValue { get; }
    public IReadOnlyList<XadesReference> References { get; }

    /// <summary>The entry's raw bytes, byte-identical to what <see cref="AsiceContainer"/> stores.</summary>
    public byte[] RawXml { get; }

    /// <summary>
    /// What <c>xades:SigningCertificate/xades:Cert</c> claims about the certificate that signed —
    /// null when the signature carries no such attribute at all. Parsed, NOT judged:
    /// ContainerValidator compares it against <see cref="SignerCertificate"/>, and a signature
    /// missing this attribute is a validation finding rather than a parse error, same split as
    /// everything else in this class.
    /// </summary>
    public XadesSigningCertificateReference? SigningCertificateReference { get; }

    /// <summary>
    /// Resolves a same-document <c>ds:Reference/@URI</c> (<c>#some-id</c>) to the element that
    /// carries that <c>Id</c> — in practice <c>xades:SignedProperties</c>. Returns null when
    /// nothing in this signature has the id.
    /// </summary>
    // GetElementById needs a DTD declaring the Id attribute, which signatures don't have, so walk
    // the elements. Also avoids escaping the id into an XPath.
    public XmlElement? ResolveSameDocumentReference(string uri)
    {
        ArgumentNullException.ThrowIfNull(uri);
        if (!uri.StartsWith('#'))
        {
            return null;
        }

        var id = uri[1..];
        return _signatureElement.SelectNodes(".//*")!
            .Cast<XmlNode>()
            .OfType<XmlElement>()
            .FirstOrDefault(el => string.Equals(el.GetAttribute("Id"), id, StringComparison.Ordinal));
    }

    /// <summary>
    /// Whether the signed properties carry <c>xades:SignaturePolicyIdentifier</c> — the marker that
    /// separates the BDOC time-mark profile (LT-TM: no timestamp, trust anchored in the OCSP nonce)
    /// from a plain Baseline-B signature that simply has no timestamp. ContainerValidator needs the
    /// distinction to classify a profile.
    /// </summary>
    public bool HasSignaturePolicyIdentifier { get; }

    /// <summary>
    /// The message imprint this signature's <c>xades:SignatureTimeStamp</c> must attest: the
    /// digest of THIS signature's canonicalized <c>ds:SignatureValue</c> element.
    /// </summary>
    /// <param name="digestAlgorithm">
    /// What the token declares, not what this library would have chosen — see
    /// <see cref="XadesUnsignedProperties.ComputeTimestampImprint"/>.
    /// </param>
    public byte[] ComputeTimestampImprint(string digestAlgorithm) =>
        XadesUnsignedProperties.ComputeTimestampImprint(_signatureElement, digestAlgorithm);

    // LT members, parsed but not judged here. Null/empty for Baseline B.
    public byte[]? SignatureTimestamp { get; }
    public IReadOnlyList<byte[]> CertificateValues { get; }
    public IReadOnlyList<byte[]> OcspResponses { get; }

    /// <summary>
    /// Parses one <c>asic:XAdESSignatures</c> document (the bytes of a single
    /// <c>META-INF/signatures*.xml</c> entry).
    /// </summary>
    /// <exception cref="MissingXadesElementException">A required element or attribute is absent.</exception>
    /// <exception cref="UnsupportedSignatureAlgorithmException">
    /// The signature declares a canonicalization algorithm other than exclusive C14N (C14N 1.1,
    /// most likely — no fixture has ever been observed to use it; see Canonicalizer's remarks).
    /// </exception>
    public static XadesSignature Parse(byte[] signatureXml)
    {
        ArgumentNullException.ThrowIfNull(signatureXml);

        var document = new XmlDocument { PreserveWhitespace = true };
        using (var stream = new MemoryStream(signatureXml))
        {
            document.Load(stream);
        }

        var nsm = new XmlNamespaceManager(document.NameTable);
        nsm.AddNamespace(XadesConstants.Prefixes.DSig, XadesConstants.Namespaces.DSig);
        nsm.AddNamespace(XadesConstants.Prefixes.Xades, XadesConstants.Namespaces.Xades);

        var signatureEl = RequireElement(document, "//ds:Signature", nsm, "ds:Signature");
        var signatureId = RequireAttribute(signatureEl, "Id", "ds:Signature/@Id");

        var signedInfoEl = RequireElement(signatureEl, "ds:SignedInfo", nsm, "ds:SignedInfo");

        var canonicalizationMethod = RequireAttribute(
            RequireElement(signedInfoEl, "ds:CanonicalizationMethod", nsm, "ds:CanonicalizationMethod"),
            "Algorithm", "ds:CanonicalizationMethod/@Algorithm");
        if (!string.Equals(canonicalizationMethod, XadesConstants.Algorithms.ExcC14N, StringComparison.Ordinal))
        {
            throw new UnsupportedSignatureAlgorithmException(
                $"Signature '{signatureId}' declares canonicalization algorithm " +
                $"'{canonicalizationMethod}', which is not supported — only exclusive C14N " +
                $"('{XadesConstants.Algorithms.ExcC14N}') is implemented. See Canonicalizer's remarks.");
        }

        var signatureMethod = RequireAttribute(
            RequireElement(signedInfoEl, "ds:SignatureMethod", nsm, "ds:SignatureMethod"),
            "Algorithm", "ds:SignatureMethod/@Algorithm");

        var references = signedInfoEl.SelectNodes("ds:Reference", nsm)!
            .Cast<XmlElement>()
            .Select(el => ParseReference(el, nsm))
            .ToList();

        // Check every required element exists before converting anything, so an incomplete
        // signature always fails with MissingXadesElementException and not some converter's
        // exception.
        var signatureValueText = RequireElement(signatureEl, "ds:SignatureValue", nsm, "ds:SignatureValue").InnerText;
        var certificateText = RequireElement(signatureEl, "ds:KeyInfo//ds:X509Certificate", nsm, "ds:KeyInfo/ds:X509Data/ds:X509Certificate").InnerText;
        var signingTimeText = RequireElement(signatureEl, ".//xades:SigningTime", nsm, "xades:SigningTime").InnerText;

        var signatureValue = Convert.FromBase64String(signatureValueText);
        var signerCertificate = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(certificateText));
        var signingTime = DateTimeOffset.Parse(signingTimeText, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);

        var signatureTimestampText = signatureEl.SelectSingleNode(".//xades:EncapsulatedTimeStamp", nsm)?.InnerText;
        var signatureTimestamp = signatureTimestampText is null ? null : Convert.FromBase64String(signatureTimestampText);

        var certificateValues = signatureEl.SelectNodes(".//xades:CertificateValues/xades:EncapsulatedX509Certificate", nsm)!
            .Cast<XmlElement>()
            .Select(el => Convert.FromBase64String(el.InnerText))
            .ToList();

        var ocspResponses = signatureEl.SelectNodes(".//xades:RevocationValues/xades:OCSPValues/xades:EncapsulatedOCSPValue", nsm)!
            .Cast<XmlElement>()
            .Select(el => Convert.FromBase64String(el.InnerText))
            .ToList();

        return new XadesSignature(
            signatureId, signingTime, signerCertificate, canonicalizationMethod, signatureMethod,
            signatureValue, references, signatureXml, signedInfoEl, signatureEl,
            ParseSigningCertificateReference(signatureEl, nsm),
            signatureEl.SelectSingleNode(".//xades:SignaturePolicyIdentifier", nsm) is not null,
            signatureTimestamp, certificateValues, ocspResponses);
    }

    // 1.3.2 SigningCertificate is what real containers use. V2 is accepted so a container using it
    // still parses. Its IssuerSerialV2 is one base64 DER blob, so issuer/serial come back null and
    // only the digest is checked.
    private static XadesSigningCertificateReference? ParseSigningCertificateReference(
        XmlElement signatureEl, XmlNamespaceManager nsm)
    {
        var certEl =
            signatureEl.SelectSingleNode(".//xades:SigningCertificate/xades:Cert", nsm) as XmlElement ??
            signatureEl.SelectSingleNode(".//xades:SigningCertificateV2/xades:Cert", nsm) as XmlElement;
        if (certEl is null)
        {
            return null;
        }

        var digestMethodEl = certEl.SelectSingleNode("xades:CertDigest/ds:DigestMethod", nsm) as XmlElement;
        var digestValueEl = certEl.SelectSingleNode("xades:CertDigest/ds:DigestValue", nsm);
        if (digestMethodEl is null || digestValueEl is null)
        {
            return null;
        }

        return new XadesSigningCertificateReference(
            RequireAttribute(digestMethodEl, "Algorithm", "xades:CertDigest/ds:DigestMethod/@Algorithm"),
            Convert.FromBase64String(digestValueEl.InnerText),
            certEl.SelectSingleNode("xades:IssuerSerial/ds:X509IssuerName", nsm)?.InnerText,
            certEl.SelectSingleNode("xades:IssuerSerial/ds:X509SerialNumber", nsm)?.InnerText);
    }

    /// <summary>
    /// Re-canonicalizes <c>ds:SignedInfo</c> and verifies <c>ds:SignatureValue</c> against
    /// <see cref="SignerCertificate"/>. Signature math only — this says nothing about trust, revocation,
    /// or whether the referenced data actually matches (that is ContainerValidator).
    /// </summary>
    /// <exception cref="NotSupportedException">
    /// <see cref="SignerCertificate"/> has neither an RSA nor an ECDSA public key.
    /// </exception>
    public bool VerifySignatureValue()
    {
        var canonicalSignedInfo = Canonicalizer.Canonicalize(_signedInfoElement, CanonicalizationMethod);
        var hashAlgorithm = HashAlgorithmForSignatureMethod(SignatureMethod);

        // RSA: accept PKCS#1 v1.5 and PSS, we only sign v1.5 but we verify other people's
        // signatures. ECDSA: raw r||s, which is VerifyData's default (IEEE P1363).
        if (SignerCertificate.GetRSAPublicKey() is { } rsa)
        {
            return rsa.VerifyData(canonicalSignedInfo, SignatureValue, hashAlgorithm, RSASignaturePadding.Pkcs1)
                || rsa.VerifyData(canonicalSignedInfo, SignatureValue, hashAlgorithm, RSASignaturePadding.Pss);
        }

        if (SignerCertificate.GetECDsaPublicKey() is { } ecdsa)
        {
            return ecdsa.VerifyData(canonicalSignedInfo, SignatureValue, hashAlgorithm);
        }

        throw new NotSupportedException(
            $"Certificate '{SignerCertificate.Subject}' has neither an RSA nor an ECDSA public key.");
    }

    private static XadesReference ParseReference(XmlElement referenceEl, XmlNamespaceManager nsm)
    {
        var id = referenceEl.HasAttribute("Id") ? referenceEl.GetAttribute("Id") : null;
        var uri = RequireAttribute(referenceEl, "URI", "ds:Reference/@URI");
        // Type is optional and inconsistent in real fixtures, see the class comment. Null, never
        // "".
        var type = referenceEl.HasAttribute("Type") && referenceEl.GetAttribute("Type").Length > 0
            ? referenceEl.GetAttribute("Type")
            : null;

        var digestMethod = RequireAttribute(
            RequireElement(referenceEl, "ds:DigestMethod", nsm, "ds:Reference/ds:DigestMethod"),
            "Algorithm", "ds:Reference/ds:DigestMethod/@Algorithm");
        var digestValue = Convert.FromBase64String(
            RequireElement(referenceEl, "ds:DigestValue", nsm, "ds:Reference/ds:DigestValue").InnerText);

        var transforms = referenceEl.SelectNodes("ds:Transforms/ds:Transform", nsm)!
            .Cast<XmlElement>()
            .Select(el => el.GetAttribute("Algorithm"))
            .ToList();

        return new XadesReference(id, uri, type, digestMethod, digestValue, transforms);
    }

    private static HashAlgorithmName HashAlgorithmForSignatureMethod(string signatureMethodUri) =>
        signatureMethodUri switch
        {
            XadesConstants.Algorithms.RsaSha256 or XadesConstants.Algorithms.EcdsaSha256 => HashAlgorithmName.SHA256,
            XadesConstants.Algorithms.RsaSha384 or XadesConstants.Algorithms.EcdsaSha384 => HashAlgorithmName.SHA384,
            XadesConstants.Algorithms.RsaSha512 or XadesConstants.Algorithms.EcdsaSha512 => HashAlgorithmName.SHA512,
            _ => throw new UnsupportedSignatureAlgorithmException(
                $"Signature method '{signatureMethodUri}' is not supported."),
        };

    private static XmlElement RequireElement(XmlNode context, string xpath, XmlNamespaceManager nsm, string description) =>
        context.SelectSingleNode(xpath, nsm) as XmlElement
            ?? throw new MissingXadesElementException($"Signature entry is missing required element {description}.");

    private static string RequireAttribute(XmlElement element, string attributeName, string description)
    {
        if (!element.HasAttribute(attributeName))
        {
            throw new MissingXadesElementException($"Signature entry is missing required attribute {description}.");
        }

        return element.GetAttribute(attributeName);
    }
}

/// <summary>
/// <c>xades:SigningCertificate/xades:Cert</c>'s claim about which certificate signed: a digest of
/// it, and (in the 1.3.2 form) its issuer and serial.
/// </summary>
/// <param name="DigestMethod"><c>xades:CertDigest/ds:DigestMethod/@Algorithm</c>.</param>
/// <param name="DigestValue">The digest of the signer certificate's raw DER.</param>
/// <param name="IssuerName">
/// <c>xades:IssuerSerial/ds:X509IssuerName</c>, or null for the V2 form. A STRING whose formatting
/// is producer-specific — see <c>ContainerValidator</c>'s signing-certificate check for why it is
/// not compared.
/// </param>
/// <param name="SerialNumber">
/// <c>xades:IssuerSerial/ds:X509SerialNumber</c> as written: a decimal integer string, or null for
/// the V2 form.
/// </param>
internal sealed record XadesSigningCertificateReference(
    string DigestMethod,
    byte[] DigestValue,
    string? IssuerName,
    string? SerialNumber);

/// <summary>One <c>ds:Reference</c> inside a parsed <see cref="XadesSignature"/>.</summary>
internal sealed record XadesReference(
    string? Id,
    string Uri,
    string? Type,
    string DigestMethod,
    byte[] DigestValue,
    IReadOnlyList<string> Transforms);
