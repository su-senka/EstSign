using System.Globalization;

namespace EstSign.Core.Validation;

// ETSI EN 319 102-1 vocabulary. Core owns the strings, EstSign.Siva has a copy because it doesn't
// reference Core. ReportVocabularyTests keeps the two in sync.
/// <summary>
/// This library's own verdict on one container.
/// </summary>
/// <param name="Signatures">One result per signature in the container; empty for an unsigned one.</param>
/// <param name="ContainerErrors">
/// Structural findings about the container itself rather than any one signature — an absent
/// manifest, bytes that could not be opened at all. Each is also repeated in every signature's
/// own <see cref="SignatureValidationResult.Errors"/>, because a container-level defect
/// invalidates every signature in it and a per-signature verdict should explain itself.
/// </param>
/// <param name="ContainerWarnings">
/// Container-level findings that deliberately do NOT move any verdict: a wrong mimetype string, a
/// manifest that disagrees with the zip, an unexpected META-INF entry. Local SiVa passes
/// containers with each of these (measured — see <see cref="ContainerValidator"/>'s table), so
/// reporting them as errors would manufacture disagreements in the forbidden direction.
/// </param>
public sealed record ValidationReport(
    IReadOnlyList<SignatureValidationResult> Signatures,
    IReadOnlyList<string> ContainerErrors,
    IReadOnlyList<string> ContainerWarnings)
{
    /// <summary>True when every signature is <c>TOTAL-PASSED</c> and there is at least one.</summary>
    // Count > 0 on purpose, like SivaValidationReport.AllSignaturesValid.
    public bool AllSignaturesValid =>
        Signatures.Count > 0 &&
        Signatures.All(s => s.Indication == ValidationIndications.TotalPassed);

    /// <summary>
    /// A human-readable, per-signature summary.
    /// </summary>
    // What `estsign validate` prints. Has to work for TOTAL-FAILED, no signer cert and zero
    // signatures, all pinned by tests.
    //
    // "\n", not Environment.NewLine, the tests pin the text and also run on Windows.
    public string ToSummaryString()
    {
        var lines = new List<string> { SummaryHeadline() };

        AppendBlock(lines, "Container errors", ContainerErrors);
        AppendBlock(lines, "Container warnings", ContainerWarnings);

        for (var i = 0; i < Signatures.Count; i++)
        {
            var signature = Signatures[i];
            lines.Add("");
            lines.Add($"[{i + 1}] {signature.SignatureId}");
            lines.Add("    " + (signature.SubIndication is { } sub
                ? $"{signature.Indication} ({sub})"
                : signature.Indication));
            AppendFact(lines, "Signed by", signature.SignedBy ?? "(unknown)");
            AppendFact(lines, "Signing time", FormatTime(signature.SigningTime) ?? "(unknown)");
            AppendFact(lines, "Format", signature.SignatureFormat ?? "(undetermined)");

            // Skipped rather than "(none)", the Format line already says it's B or time-mark.
            if (FormatTime(signature.TimestampTime) is { } timestamp)
            {
                AppendFact(lines, "Timestamp", timestamp);
            }

            if (FormatTime(signature.OcspTime) is { } ocsp)
            {
                AppendFact(lines, "OCSP", ocsp);
            }

            AppendBlock(lines, "    Errors", signature.Errors, indent: "      ");
            AppendBlock(lines, "    Warnings", signature.Warnings, indent: "      ");
        }

        return string.Join("\n", lines);
    }

    // Counts per indication instead of "n valid", nothing is ever TOTAL-PASSED without a trusted
    // list and "0 valid" on a good container would mislead.
    private string SummaryHeadline()
    {
        if (Signatures.Count == 0)
        {
            return "No signatures — this container is not signed.";
        }

        var passed = Signatures.Count(s => s.Indication == ValidationIndications.TotalPassed);
        var failed = Signatures.Count(s => s.Indication == ValidationIndications.TotalFailed);
        var indeterminate = Signatures.Count - passed - failed;
        var noun = Signatures.Count == 1 ? "signature" : "signatures";
        return $"{Signatures.Count} {noun}: {passed} passed, {indeterminate} indeterminate, {failed} failed.";
    }

    private static void AppendFact(List<string> lines, string label, string value) =>
        lines.Add($"    {label,-13} {value}");

    private static void AppendBlock(
        List<string> lines, string heading, IReadOnlyList<string> items, string indent = "  ")
    {
        if (items.Count == 0)
        {
            return;
        }

        lines.Add(heading);
        lines.AddRange(items.Select(item => indent + "- " + item));
    }

    // UTC, ISO 8601, seconds, same as SiVa prints.
    private static string? FormatTime(DateTimeOffset? time) =>
        time?.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
}

/// <summary>This library's verdict on a single signature, in ETSI EN 319 102-1
/// vocabulary.</summary>
/// <param name="SignatureId"><c>ds:Signature/@Id</c>.</param>
/// <param name="Indication">One of <see cref="ValidationIndications"/>.</param>
/// <param name="SubIndication">
/// One of <see cref="ValidationSubIndications"/>. Null when TOTAL-PASSED — and also null for the
/// one failure SiVa itself leaves unclassified: a timestamp whose message imprint is not intact
/// comes back TOTAL-FAILED with no sub-indication at all (measured against local SiVa), so this
/// library reports it the same way instead of inventing a name the oracle does not use.
/// </param>
/// <param name="SignatureFormat">
/// The profile this library determines, e.g. <c>XAdES_BASELINE_LT</c>. Note DSS/SiVa and
/// libdigidocpp disagree on the SPELLING of profiles (libdigidocpp shows the same LT container as
/// "BES/time-stamp" — see docs/digidoc4-check.md); this field follows DSS/SiVa, because that is the
/// report this project compares itself against.
/// </param>
/// <param name="SignedBy">
/// The signer certificate's common name, or its whole subject when there is no CN — SiVa's
/// <c>signedBy</c> field carries the same thing. Null only for a result built by hand: a parsed
/// signature always has a certificate, because <c>ds:KeyInfo</c> is required to parse at all.
/// </param>
/// <param name="SigningTime"><c>xades:SigningTime</c> — what the signer CLAIMS, not proof of
/// anything.</param>
/// <param name="TimestampTime">
/// The signature timestamp's <c>genTime</c>: the first fact in the report that is actually evidence
/// rather than a claim. Null for Baseline B and for the time-mark profile.
/// </param>
/// <param name="OcspTime">
/// <c>producedAt</c> of the OCSP response that is about THIS signer — null when there is none,
/// including when the container carries one about somebody else.
/// </param>
/// <param name="Errors">Findings that caused a failure.</param>
/// <param name="Warnings">Findings that did not.</param>
// The first four line up with SivaSignatureReport so InteropTests reads as a comparison. The rest
// are for people, SiVa has them in an "info" object we don't model.
public sealed record SignatureValidationResult(
    string SignatureId,
    string Indication,
    string? SubIndication,
    string? SignatureFormat,
    string? SignedBy,
    DateTimeOffset? SigningTime,
    DateTimeOffset? TimestampTime,
    DateTimeOffset? OcspTime,
    IReadOnlyList<string> Errors,
    IReadOnlyList<string> Warnings);

/// <summary>
/// The signature profiles this library determines, spelled the way DSS/SiVa spells them.
/// </summary>
// Spelled like SiVa reports them: XAdES_BASELINE_LT, XAdES_BASELINE_LT_TM (underscore), and _T when
// the revocation data isn't about the signer. libdigidocpp uses other names ("BES/time-stamp", see
// docs/digidoc4-check.md), we follow DSS/SiVa.
public static class SignatureFormats
{
    /// <summary>Signed, with no timestamp and no revocation data.</summary>
    public const string BaselineB = "XAdES_BASELINE_B";

    /// <summary>Has a signature timestamp, but no revocation data that corresponds to the signer.</summary>
    public const string BaselineT = "XAdES_BASELINE_T";

    /// <summary>Has both a signature timestamp and an OCSP response about the signing certificate.</summary>
    public const string BaselineLt = "XAdES_BASELINE_LT";

    /// <summary>
    /// The BDOC time-mark profile: no timestamp, time anchored in the OCSP nonce, with an
    /// <c>xades:SignaturePolicyIdentifier</c>. Read and judged, never created.
    /// </summary>
    public const string BaselineLtTm = "XAdES_BASELINE_LT_TM";
}

/// <summary>ETSI EN 319 102-1 indications, as literals so callers and tests do not spell them by hand.</summary>
public static class ValidationIndications
{
    /// <summary>Everything this library checks, checked out, including trust.</summary>
    public const string TotalPassed = "TOTAL-PASSED";

    /// <summary>
    /// Not a failure, not a pass. **This is the honest verdict for most valid containers in v0.1**
    /// — see <see cref="ContainerValidator"/>'s remarks on the trust boundary.
    /// </summary>
    public const string Indeterminate = "INDETERMINATE";

    /// <summary>A check this library owns actually failed. Never used for "could not determine".</summary>
    public const string TotalFailed = "TOTAL-FAILED";
}

/// <summary>The sub-indications this library actually produces.</summary>
public static class ValidationSubIndications
{
    /// <summary>A reference digest does not match the data it covers. What a tampered file yields.</summary>
    public const string HashFailure = "HASH_FAILURE";

    /// <summary>The signature value does not verify against the signer certificate.</summary>
    public const string SigCryptoFailure = "SIG_CRYPTO_FAILURE";

    /// <summary>The container or signature is structurally invalid.</summary>
    public const string FormatFailure = "FORMAT_FAILURE";

    /// <summary>
    /// A <c>ds:Reference</c> points at data the validator cannot see — in an ASiC-E container, a
    /// signed data file that is not in the zip. INDETERMINATE, not TOTAL-FAILED: data that cannot
    /// be read cannot be judged, and local SiVa answers exactly this (see
    /// <see cref="ContainerValidator"/>).
    /// </summary>
    public const string SignedDataNotFound = "SIGNED_DATA_NOT_FOUND";

    /// <summary>
    /// A check could not be made because the signature declares an algorithm or transform this
    /// library does not implement — SHA-1 digests above all, which are unimplemented deliberately.
    /// INDETERMINATE: the digest was neither confirmed nor refuted. ETSI's nearest name for "the
    /// cryptographic constraints this validator enforces were not met, with no proof of existence
    /// to fall back on"; unlike its neighbours here, no fixture exercises it, so it has never been
    /// checked against SiVa's own answer for the same input.
    /// </summary>
    public const string CryptoConstraintsFailureNoPoe = "CRYPTO_CONSTRAINTS_FAILURE_NO_POE";

    /// <summary>
    /// No trust anchor could be established. v0.1 has no trusted list at all, so this is the
    /// expected sub-indication for a signature whose every other check passed.
    /// </summary>
    public const string NoCertificateChainFound = "NO_CERTIFICATE_CHAIN_FOUND";

    /// <summary>Revocation data is absent, unusable, or does not correspond to the signer.</summary>
    public const string TryLater = "TRY_LATER";

    /// <summary>The signer certificate was revoked at signing time.</summary>
    public const string Revoked = "REVOKED";
}
