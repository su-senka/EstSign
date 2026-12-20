namespace EstSign.Core.Xades;

/// <summary>
/// Namespace URIs, algorithm identifiers and Id conventions for the Estonian ASiC-E / XAdES
/// profile.
/// </summary>
// Every value here comes from the real digidoc4j fixtures, check them before changing anything:
//
//   unzip -p tests/fixtures/ecdsa-lt.asice META-INF/signatures0.xml
//
// xades is 1.3.2, not 1.4.1. That's why it's SigningCertificate and not SigningCertificateV2 (1.4.1
// / EN 319 132-1). Build what digidoc4j writes and SiVa accepts.
internal static class XadesConstants
{
    public static class Namespaces
    {
        /// <summary>ASiC container namespace; the <c>asic:XAdESSignatures</c> document root lives here.</summary>
        public const string Asic = "http://uri.etsi.org/02918/v1.2.1#";

        /// <summary>W3C XML Signature.</summary>
        public const string DSig = "http://www.w3.org/2000/09/xmldsig#";

        /// <summary>XAdES 1.3.2 — see the version note above before "upgrading" this.</summary>
        public const string Xades = "http://uri.etsi.org/01903/v1.3.2#";
    }

    public static class Prefixes
    {
        public const string Asic = "asic";
        public const string DSig = "ds";
        public const string Xades = "xades";
    }

    public static class Algorithms
    {
        /// <summary>
        /// Exclusive C14N 1.0 — the only canonicalization observed across every fixture
        /// (ASiC-E RSA, ASiC-E ECDSA, BDOC LT-TM). Used both as
        /// <c>ds:CanonicalizationMethod</c> and as the SignedProperties reference transform.
        /// </summary>
        public const string ExcC14N = "http://www.w3.org/2001/10/xml-exc-c14n#";

        /// <summary>
        /// C14N 1.1. No in-box .NET Transform implements it and no fixture declares it —
        /// recognised here only so the parser can reject it with a clear message rather than
        /// silently mis-canonicalizing. Do not hand-write a canonicalizer on spec.
        /// </summary>
        public const string C14N11 = "http://www.w3.org/2006/12/xml-c14n11";

        /// <summary>SHA-256 digest. This is the one both fixtures use for every ds:DigestMethod.</summary>
        public const string Sha256 = "http://www.w3.org/2001/04/xmlenc#sha256";

        /// <summary>
        /// SHA-384 digest. Note the different namespace from SHA-256/SHA-512: SHA-384 is defined
        /// in RFC 4051 (xmldsig-more), not in XML Encryption. Easy to get wrong by pattern-matching
        /// on its neighbours — verify against a real document before trusting it.
        /// </summary>
        public const string Sha384 = "http://www.w3.org/2001/04/xmldsig-more#sha384";

        public const string Sha512 = "http://www.w3.org/2001/04/xmlenc#sha512";

        /// <summary>
        /// RSA PKCS#1 v1.5, NOT RSASSA-PSS. v0.1 signs PKCS#1 v1.5 because digidoc4j does not
        /// support signing with PSS and SK restored the legacy algorithms for compatibility. Verification accepts both schemes.
        /// </summary>
        public const string RsaSha256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";

        public const string RsaSha384 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
        public const string RsaSha512 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";

        /// <summary>ECDSA signature values are raw <c>r‖s</c>, not DER — what .NET already produces.</summary>
        public const string EcdsaSha256 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";

        public const string EcdsaSha384 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
        public const string EcdsaSha512 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512";
    }

    /// <summary>The <c>ds:Reference/@Type</c> marking the reference that covers SignedProperties.</summary>
    public const string SignedPropertiesReferenceType = "http://uri.etsi.org/01903#SignedProperties";

    /// <summary>
    /// Id conventions observed in both digidoc4j fixtures. All four share one 32-hex-character
    /// token per signature. The token's derivation is not specified anywhere and does not need to
    /// match digidoc4j's — document-unique and stable is enough — but the SHAPE should match so
    /// the output reads as familiar to anyone who has looked at a digidoc4j container.
    /// </summary>
    // ds:Signature/@Id            id-bac421862afdffc411c72aabf8ec3db2
    // xades:SignedProperties/@Id  xades-id-bac421862afdffc411c72aabf8ec3db2
    // ds:SignatureValue/@Id       value-id-bac421862afdffc411c72aabf8ec3db2
    // data ds:Reference/@Id       r-id-bac421862afdffc411c72aabf8ec3db2-1
    // rsa-lt.asice uses the shorter "r-id-1". Both are fine, the parser must not depend on either.
    public static class IdPrefixes
    {
        public const string Signature = "id-";
        public const string SignedProperties = "xades-id-";
        public const string SignatureValue = "value-id-";
        public const string DataReference = "r-id-";
    }
}
