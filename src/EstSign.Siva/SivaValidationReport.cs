namespace EstSign.Siva;

/// <summary>
/// SiVa's verdict on one container, flattened to what callers actually assert on.
/// </summary>
// Not a full mirror of SiVa's JSON, just the fields we use.
//
// Indications and sub-indications are ETSI EN 319 102-1, same names as EstSign.Core's
// ValidationReport so the two compare one to one (ReportVocabularyTests).
//
// Expected answers from local SiVa in TEST mode (SivaFixtureValidationTests):
//
//   ecdsa-lt.asice           TOTAL-PASSED
//   rsa-lt.asice             TOTAL-PASSED   signer expired 2021, still fine, LT is judged at
//                                           signing time
//   bdoc-lt-tm.bdoc          TOTAL-PASSED
//   tampered-ecdsa-lt.asice  TOTAL-FAILED   HASH_FAILURE
//
// The tampered one is the negative control. Without an expected failure the table would still pass
// if TEST mode trust stopped applying.
//
// A bare Baseline B container gets TOTAL-FAILED / FORMAT_FAILURE, "The signature does not
// correspond to the expected format(s)!". That's not a structural problem. DSS's FormatCheck
// (BBB_FC_IEFF) checks the detected format against the policy's allow-list, and POLv4 (built for
// qualified signatures) doesn't allow B. A real timestamp is enough to clear it (T is allowed),
// after that you get INDETERMINATE / NO_CERTIFICATE_CHAIN_FOUND until there's LT data for the
// actual signer.
//
// Real Smart-ID cert + real timestamp + OCSP for that cert (issuer from its AIA) gives
// XAdES_BASELINE_LT / TOTAL-PASSED, see SmartIdDemoTests.
public sealed record SivaValidationReport(
    IReadOnlyList<SivaSignatureReport> Signatures,
    int ValidSignaturesCount,
    int SignaturesCount)
{
    /// <summary>True when every signature is <c>TOTAL-PASSED</c> and there is at least one.</summary>
    // Count > 0 on purpose, an unsigned container shouldn't pass.
    public bool AllSignaturesValid =>
        SignaturesCount > 0 && ValidSignaturesCount == SignaturesCount;
}

/// <summary>SiVa's verdict on a single signature.</summary>
/// <param name="Indication">ETSI: <c>TOTAL-PASSED</c>, <c>INDETERMINATE</c>,
/// <c>TOTAL-FAILED</c>.</param>
/// <param name="SubIndication">Present when not TOTAL-PASSED, e.g. <c>HASH_FAILURE</c>,
/// <c>NO_CERTIFICATE_CHAIN_FOUND</c>.</param>
/// <param name="SignatureFormat">e.g. <c>XAdES_BASELINE_LT</c>.</param>
/// <param name="Errors">Human-readable error strings.</param>
/// <param name="Warnings">Human-readable warnings; present even on a TOTAL-PASSED
/// signature.</param>
public sealed record SivaSignatureReport(
    string Indication,
    string? SubIndication,
    string? SignatureFormat,
    IReadOnlyList<string> Errors,
    IReadOnlyList<string> Warnings)
{
    /// <summary>ETSI indication values, as literals so tests do not spell them by hand.</summary>
    public static class Indications
    {
        /// <summary>Every check SiVa makes passed, trust included — the only unqualified "valid".</summary>
        public const string TotalPassed = "TOTAL-PASSED";

        /// <summary>
        /// SiVa could not reach a verdict. Usually revocation data that is missing or does not
        /// correspond to the signer, or a chain it will not vouch for.
        /// </summary>
        public const string Indeterminate = "INDETERMINATE";

        /// <summary>A check actually failed. Never used for "could not determine".</summary>
        public const string TotalFailed = "TOTAL-FAILED";
    }

    /// <summary>The sub-indications this project actually expects to encounter.</summary>
    public static class SubIndications
    {
        /// <summary>A data file's digest no longer matches — what the tampered fixture returns.</summary>
        public const string HashFailure = "HASH_FAILURE";

        /// <summary>
        /// No trust anchor. What a Baseline T signature gets from local SiVa; a bare Baseline B one
        /// gets <see cref="FormatFailure"/> first (see <see cref="SivaValidationReport"/>'s
        /// remarks).
        /// </summary>
        public const string NoCertificateChainFound = "NO_CERTIFICATE_CHAIN_FOUND";

        /// <summary>
        /// DSS could not build a chain it is willing to judge. Measured on
        /// <c>mismatched-ocsp-ecdsa-lt.asice</c>, whose OCSP response is valid, good, and about a
        /// different certificate: "No revocation data found for the certificate!". This library
        /// reports the same INDETERMINATE indication with <c>TRY_LATER</c> instead — see
        /// <c>ContainerValidator</c>'s OCSP remarks for why it does not mirror this name.
        /// </summary>
        public const string CertificateChainGeneralFailure = "CERTIFICATE_CHAIN_GENERAL_FAILURE";

        /// <summary>
        /// A ds:Reference points at data DSS cannot see — an ASiC-E container missing a signed data
        /// file. Paired with INDETERMINATE, not TOTAL-FAILED: measured against local SiVa on
        /// <c>missing-file-ecdsa-lt.asice</c> ("The reference data object has not been found!") —
        /// see <c>EstSign.Core.Validation.ContainerValidator</c>.
        /// </summary>
        public const string SignedDataNotFound = "SIGNED_DATA_NOT_FOUND";

        /// <summary>
        /// DSS's determined SignatureFormat isn't in the policy's accepted list for this check — a
        /// POLICY decision (see <see cref="SivaValidationReport"/>'s remarks on FormatCheck.java
        /// upstream), not necessarily a structural defect. EXPECTED for a bare Baseline-B container
        /// under POLv4; for a T or LT container it's a signal to investigate.
        /// </summary>
        public const string FormatFailure = "FORMAT_FAILURE";
    }
}
