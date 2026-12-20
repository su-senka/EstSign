using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using EstSign.Core.Ocsp;
using EstSign.Core.Xades;

namespace EstSign.Core.Validation;

/// <summary>
/// Offline validation of an ASiC-E container: structure, digests, signature math, timestamp and
/// OCSP consistency. Never throws for an invalid container — it reports.
/// </summary>
// How this validator decides things. The SiVa answers quoted below come from a local SiVa (TEST
// profile, POLv4), one defect per probe on top of ecdsa-lt.asice.
//
// Two entry points. Open() throws on a broken zip and Signatures throws on a broken signature
// entry, so Validate(AsiceContainer) catches the second and Validate(Stream/byte[]) catches both
// and turns them into TOTAL-FAILED reports. Malformed input is a verdict, not an exception.
//
// "Agree with SiVa" doesn't mean equal. There's no trusted list here, so a good container is
// INDETERMINATE (NO_CERTIFICATE_CHAIN_FOUND), never TOTAL-PASSED. InteropTests holds us to this:
//
//   SiVa says                 | we may say                          | never
//   --------------------------|-------------------------------------|---------------
//   TOTAL-FAILED + subInd.    | same TOTAL-FAILED + same subInd.    | anything passing
//   TOTAL-PASSED              | TOTAL-PASSED or INDETERMINATE       | TOTAL-FAILED
//   INDETERMINATE             | INDETERMINATE                       | TOTAL-PASSED
//
// Being stricter than SiVa is fine, being looser is the bug.
//
// BDOC time-mark (bdoc-lt-tm.bdoc) has no SignatureTimeStamp, it anchors on the OCSP nonce. SiVa
// passes it, so we check what it has and say INDETERMINATE, never fail it for the missing
// timestamp.
//
// Never compare against UtcNow. rsa-lt.asice's signer expired in 2021 and SiVa still passes it, an
// LT signature is judged at signing time from its own timestamp and OCSP.
//
// Structure, as SiVa answers it:
//
//   defect                                    | SiVa                                 | here
//   ------------------------------------------|--------------------------------------|---------
//   signed file removed from the zip          | INDETERMINATE/SIGNED_DATA_NOT_FOUND  | same
//   unsigned file added (with or without row) | TOTAL-FAILED/FORMAT_FAILURE          | same
//   META-INF/manifest.xml missing             | TOTAL-FAILED/FORMAT_FAILURE          | same
//   wrong mimetype content                    | TOTAL-PASSED + warning               | warning
//   manifest row for a missing file           | TOTAL-PASSED, silent                 | warning
//   stray META-INF/ entry                     | TOTAL-PASSED, silent                 | warning
//
// Warnings never move the indication. Making the last three errors would fail containers SiVa
// passes.
//
// Reference coverage is matched on AsiceEntryName.ToReferenceUri's encoding. digidoc4j writes '~'
// as %7E and Uri.EscapeDataString doesn't, so comparing raw names can pass references that point at
// nothing.
//
// Crypto checks run in DSS's order: signing certificate, reference digests, signature value. The
// first TOTAL-FAILED names the sub-indication, and SiVa answers FORMAT_FAILURE to a swapped KeyInfo
// certificate even though the signature is broken too. The profile uses XAdES 1.3.2
// SigningCertificate, not V2. V2 parses, but only its digest is compared.
//
// A digest or transform we don't implement is INDETERMINATE / CRYPTO_CONSTRAINTS_FAILURE_NO_POE,
// not a warning. A warning would let an unchecked digest through once we can say TOTAL-PASSED.
public static class ContainerValidator
{
    /// <summary>
    /// What a signature whose trust this library cannot evaluate always carries. v0.1 has no
    /// trusted list by design, so this is on EVERY report, including the good ones.
    /// </summary>
    internal const string TrustNotEvaluatedWarning =
        "Trust is not evaluated: this library has no EU trusted list (TSL/LOTL), so no signature " +
        "can be reported TOTAL-PASSED. Delegate that judgement to SiVa.";

    /// <summary>
    /// What <c>bdoc-lt-tm.bdoc</c> and its profile get instead of a timestamp check: the time-mark
    /// profile anchors on the OCSP nonce, so it is INDETERMINATE, never failed for the missing
    /// timestamp.
    /// </summary>
    internal const string TimeMarkNotEvaluatedWarning =
        "Time-mark profile (XAdES_BASELINE_LT_TM): this signature has no SignatureTimeStamp and " +
        "anchors its time in the OCSP nonce, which v0.1 does not evaluate. Reported INDETERMINATE " +
        "rather than failed — SiVa says TOTAL-PASSED for this profile.";

    /// <summary>
    /// Validates an already-open container.
    /// </summary>
    /// <returns>A report — this method does not throw for an invalid container.</returns>
    public static ValidationReport Validate(AsiceContainer container)
    {
        ArgumentNullException.ThrowIfNull(container);

        var containerFindings = CheckContainerStructure(container).ToList();
        var containerErrors = containerFindings.Where(f => f.Indication is not null).ToList();
        var containerWarnings = containerFindings.Where(f => f.Indication is null).ToList();

        IReadOnlyList<ContainerSignature> parsedSignatures;
        try
        {
            // Signatures parses on access, so a malformed entry throws here. Both overloads promise
            // a report.
            parsedSignatures = container.Signatures;
        }
        catch (XadesFormatException ex)
        {
            return UnopenableContainerReport($"A signature entry could not be parsed: {ex.Message}");
        }

        var signatures = parsedSignatures
            .Select(signature => ValidateSignature(signature, container, containerErrors))
            .ToList();

        return new ValidationReport(
            signatures,
            containerErrors.Select(f => f.Message).ToList(),
            containerWarnings.Select(f => f.Message).ToList());
    }

    /// <summary>
    /// Opens and validates container bytes, reporting — rather than throwing — when the container
    /// cannot be opened or a signature entry cannot be parsed.
    /// </summary>
    /// <returns>A report — this method does not throw for an invalid container.</returns>
    public static ValidationReport Validate(Stream containerStream)
    {
        ArgumentNullException.ThrowIfNull(containerStream);

        AsiceContainer container;
        try
        {
            container = AsiceContainer.Open(containerStream);
        }
        catch (AsiceFormatException ex)
        {
            return UnopenableContainerReport($"The container could not be opened: {ex.Message}");
        }

        // Validate(container) already handles unparseable signatures, this only adds the can't-open
        // case.
        return Validate(container);
    }

    // No signatures to hang it on, so the finding is report-level. Empty Signatures also makes
    // AllSignaturesValid false, which is right.
    private static ValidationReport UnopenableContainerReport(string message) =>
        new([], [message], []);

    /// <summary>Renders what <see cref="Validate(AsiceContainer)"/> found, for a human.</summary>
    /// <remarks>
    /// The same text as <see cref="ValidationReport.ToSummaryString"/>, in one call.
    /// </remarks>
    public static string Describe(AsiceContainer container) => Validate(container).ToSummaryString();

    // Container-level structure. Severities match the table at the top.
    private static IEnumerable<Finding> CheckContainerStructure(AsiceContainer container)
    {
        if (container.ManifestEntryMissing)
        {
            yield return Finding.Error(
                ValidationSubIndications.FormatFailure,
                "The container has no META-INF/manifest.xml entry.");
        }

        var mimetype = Encoding.UTF8.GetString(container.MimetypeContent);
        if (!string.Equals(mimetype, AsiceContainer.ExpectedMimetypeContent, StringComparison.Ordinal))
        {
            yield return Finding.Warning(
                $"The \"mimetype\" entry says '{mimetype}', not " +
                $"'{AsiceContainer.ExpectedMimetypeContent}'.");
        }

        // Lists, not sets, so findings come out in container order.
        var dataFileNames = container.DataFiles.Select(f => f.Name).ToList();
        var manifestPaths = container.ManifestFullPaths;

        foreach (var name in dataFileNames.Where(n => !manifestPaths.Contains(n, StringComparer.Ordinal)))
        {
            yield return Finding.Warning(
                $"Data file '{name}' has no row in META-INF/manifest.xml; its media type falls " +
                "back to application/octet-stream.");
        }

        foreach (var path in manifestPaths.Where(p => !dataFileNames.Contains(p, StringComparer.Ordinal)))
        {
            yield return Finding.Warning(
                $"META-INF/manifest.xml has a row for '{path}', which is not in the container.");
        }

        foreach (var name in container.OtherMetaInfEntryNames)
        {
            yield return Finding.Warning(
                $"Unexpected entry '{name}': META-INF/ should hold only manifest.xml and " +
                "signatures*.xml. It is ignored, and re-saving the container would drop it.");
        }
    }

    // Per-signature checks. Order matters, see the top of the file.
    //
    // Findings don't repeat the signature id, they already sit under a named signature in the
    // report.
    private static SignatureValidationResult ValidateSignature(
        ContainerSignature signature,
        AsiceContainer container,
        IReadOnlyList<Finding> containerErrors)
    {
        // A container-level error fails every signature (SiVa reports a missing manifest per
        // signature too), so repeat it in each signature's errors.
        var findings = new List<Finding>(containerErrors);
        findings.AddRange(CheckSigningCertificate(signature));
        findings.AddRange(CheckReferences(signature, container));
        findings.AddRange(CheckSignatureValue(signature));

        var timeEvidence = CheckTimeEvidence(signature);
        findings.AddRange(timeEvidence.Findings);

        var errors = findings.Where(f => f.Indication is not null).ToList();
        var warnings = findings.Where(f => f.Indication is null).Select(f => f.Message).ToList();
        warnings.Add(TrustNotEvaluatedWarning);

        // TOTAL-FAILED wins over INDETERMINATE when both are there.
        var decisive = errors.FirstOrDefault(f => f.Indication == ValidationIndications.TotalFailed)
            ?? errors.FirstOrDefault();

        return new SignatureValidationResult(
            signature.SignatureId,
            // Nothing wrong is still INDETERMINATE without a trusted list.
            decisive?.Indication ?? ValidationIndications.Indeterminate,
            // A failure with a null sub-indication is a real answer (SiVa gives none for a broken
            // timestamp imprint), don't replace it with the default.
            decisive is null ? ValidationSubIndications.NoCertificateChainFound : decisive.SubIndication,
            timeEvidence.SignatureFormat,
            // CN, same as SiVa's signedBy. Fall back to the whole subject.
            signature.SignerCertificate.GetNameInfo(X509NameType.SimpleName, forIssuer: false) is { Length: > 0 } cn
                ? cn
                : signature.SignerCertificate.Subject,
            signature.SigningTime,
            timeEvidence.TimestampTime,
            timeEvidence.OcspTime,
            errors.Select(f => f.Message).ToList(),
            warnings);
    }

    // Is the KeyInfo certificate the one the signed properties point at? CertDigest hashes the
    // whole DER, so it pins the exact cert. IssuerSerial's serial is a cheap second check.
    //
    // X509IssuerName isn't compared. digidoc4j writes unnamed OIDs as DER hex ("2.5.4.97=#0c0e...")
    // while .NET writes "OID.2.5.4.97=NTREE-...", and parsing the fixture's string with
    // X500DistinguishedName gives different RawData on all three real fixtures. It would false-warn
    // on every real container, and CertDigest already covers it.
    private static List<Finding> CheckSigningCertificate(ContainerSignature signature)
    {
        var findings = new List<Finding>();
        var reference = signature.Xades.SigningCertificateReference;
        if (reference is null)
        {
            findings.Add(Finding.Error(
                ValidationSubIndications.FormatFailure,
                "No xades:SigningCertificate attribute, so nothing attests which certificate " +
                "signed this."));
            return findings;
        }

        var certificate = signature.SignerCertificate;
        byte[] actualDigest;
        try
        {
            actualDigest = Canonicalizer.Digest(certificate.RawData, reference.DigestMethod);
        }
        catch (NotSupportedException ex)
        {
            findings.Add(Finding.Indeterminate(
                ValidationSubIndications.CryptoConstraintsFailureNoPoe,
                $"The signing certificate's digest cannot be checked — {ex.Message}"));
            return findings;
        }

        if (!actualDigest.AsSpan().SequenceEqual(reference.DigestValue))
        {
            // SiVa: TOTAL-FAILED / FORMAT_FAILURE, "There is no candidate for the signing
            // certificate!"
            findings.Add(Finding.Error(
                ValidationSubIndications.FormatFailure,
                "xades:CertDigest does not match the certificate in ds:KeyInfo — the signed " +
                "properties attest to a different certificate than the one presented as the " +
                "signer."));
        }

        if (reference.SerialNumber is { } declaredSerial)
        {
            // GetSerialNumber() is little-endian, the XML has a decimal integer.
            var actualSerial = new BigInteger(certificate.GetSerialNumber(), isUnsigned: true, isBigEndian: false);
            if (!BigInteger.TryParse(declaredSerial, CultureInfo.InvariantCulture, out var declared))
            {
                findings.Add(Finding.Warning(
                    $"ds:X509SerialNumber '{declaredSerial}' is not a decimal integer and could " +
                    "not be compared."));
            }
            else if (declared != actualSerial)
            {
                findings.Add(Finding.Error(
                    ValidationSubIndications.FormatFailure,
                    $"xades:IssuerSerial names serial {declared}, but the certificate in " +
                    $"ds:KeyInfo has serial {actualSerial}."));
            }
        }

        return findings;
    }

    // Coverage and reference digests in one pass, so each reference is resolved once.
    private static List<Finding> CheckReferences(ContainerSignature signature, AsiceContainer container)
    {
        var findings = new List<Finding>();
        var dataFiles = container.GetDataFilesForSigning().ToList();
        var covered = new HashSet<string>(StringComparer.Ordinal);

        foreach (var reference in signature.Xades.References)
        {
            if (reference.Uri.StartsWith('#'))
            {
                findings.AddRange(CheckSameDocumentReference(signature, reference));
                continue;
            }

            var index = dataFiles.FindIndex(f => ReferenceMatchesEntry(reference.Uri, f.Name));
            if (index < 0)
            {
                findings.Add(Finding.Indeterminate(
                    ValidationSubIndications.SignedDataNotFound,
                    $"ds:Reference URI '{reference.Uri}' names a file that is not in the " +
                    "container."));
                continue;
            }

            var target = dataFiles[index];
            covered.Add(target.Name);

            if (reference.Transforms.Count > 0)
            {
                // No real signature has a transform on a data reference. Digesting the raw bytes
                // anyway could report HASH_FAILURE on a good container, so say we can't check.
                findings.Add(Finding.Indeterminate(
                    ValidationSubIndications.CryptoConstraintsFailureNoPoe,
                    $"The reference to '{target.Name}' declares transform(s) " +
                    $"[{string.Join(", ", reference.Transforms)}] that this library does not " +
                    "apply, so its digest was not checked."));
                continue;
            }

            findings.AddRange(CompareDigest(
                signature, reference.DigestValue,
                () => Canonicalizer.Digest(target.Content, reference.DigestMethod),
                $"data file '{target.Name}'"));
        }

        foreach (var file in dataFiles.Where(f => !covered.Contains(f.Name)))
        {
            findings.Add(Finding.Error(
                ValidationSubIndications.FormatFailure,
                $"Data file '{file.Name}' is not signed: no ds:Reference in this signature " +
                "covers it."));
        }

        return findings;
    }

    private static List<Finding> CheckSameDocumentReference(ContainerSignature signature, XadesReference reference)
    {
        var element = signature.Xades.ResolveSameDocumentReference(reference.Uri);
        if (element is null)
        {
            return [Finding.Indeterminate(
                ValidationSubIndications.SignedDataNotFound,
                $"ds:Reference URI '{reference.Uri}' resolves to nothing inside the " +
                "signature.")];
        }

        // With no transform the XMLDSIG default is inclusive c14n, which we don't do. Real
        // signatures always declare exclusive.
        if (reference.Transforms.Count != 1 ||
            !string.Equals(reference.Transforms[0], XadesConstants.Algorithms.ExcC14N, StringComparison.Ordinal))
        {
            return [Finding.Indeterminate(
                ValidationSubIndications.CryptoConstraintsFailureNoPoe,
                $"The reference '{reference.Uri}' declares transform(s) " +
                $"[{string.Join(", ", reference.Transforms)}] instead of exclusive C14N alone, so " +
                "its digest was not checked.")];
        }

        return CompareDigest(
            signature, reference.DigestValue,
            () => Canonicalizer.CanonicalizeAndDigest(element, reference.Transforms[0], reference.DigestMethod),
            $"'{reference.Uri}' ({element.LocalName})");
    }

    // HASH_FAILURE is SiVa's answer to the tampered fixture too ("The reference data object is not
    // intact!").
    private static List<Finding> CompareDigest(
        ContainerSignature signature, byte[] declared, Func<byte[]> computeActual, string what)
    {
        byte[] actual;
        try
        {
            actual = computeActual();
        }
        catch (NotSupportedException ex)
        {
            return [Finding.Indeterminate(
                ValidationSubIndications.CryptoConstraintsFailureNoPoe,
                $"The digest of {what} could not be computed — {ex.Message}")];
        }

        return actual.AsSpan().SequenceEqual(declared)
            ? []
            : [Finding.Error(
                ValidationSubIndications.HashFailure,
                $"The digest of {what} does not match its ds:DigestValue — the signed data has " +
                "changed since it was signed.")];
    }

    // XadesSignature.VerifySignatureValue does the work. SiVa answers a flipped bit in
    // SignatureValue with TOTAL-FAILED / SIG_CRYPTO_FAILURE, plus a timestamp imprint error since
    // the token covers that element.
    private static List<Finding> CheckSignatureValue(ContainerSignature signature)
    {
        bool intact;
        try
        {
            intact = signature.VerifySignatureValue();
        }
        catch (Exception ex) when (ex is NotSupportedException or CryptographicException)
        {
            // Unknown key type or algorithm: can't tell, so neither pass nor fail.
            return [Finding.Indeterminate(
                ValidationSubIndications.CryptoConstraintsFailureNoPoe,
                $"ds:SignatureValue could not be verified — {ex.Message}")];
        }

        return intact
            ? []
            : [Finding.Error(
                ValidationSubIndications.SigCryptoFailure,
                "ds:SignatureValue does not verify against the certificate in ds:KeyInfo.")];
    }

    // Time evidence: the timestamp, the OCSP response, and whether they're about this signature.
    // The profile is decided here too since it's really a statement about which evidence is there.
    // Every time comparison is between two values in the container, never UtcNow.
    //
    // What SiVa answers:
    // - swapped timestamp token: TOTAL-FAILED with no sub-indication, "The time-stamp message
    //   imprint is not intact!". We do the same, which is why SubIndication is nullable on
    //   failures.
    // - OCSP response about another cert (mismatched-ocsp-ecdsa-lt.asice): INDETERMINATE /
    //   CERTIFICATE_CHAIN_GENERAL_FAILURE, format drops to XAdES_BASELINE_T. Same indication and
    //   format here, but TRY_LATER, since we don't build chains and TRY_LATER is ETSI's name for
    //   revocation data that's missing or doesn't match.
    // - bdoc-lt-tm.bdoc: TOTAL-PASSED, XAdES_BASELINE_LT_TM.
    //
    // Two rules come from digidoc4j and no fixture covers them, every OCSP swap we can build
    // offline changes the cert too:
    // - OCSP producedAt before the timestamp genTime is an error
    //   (TimestampAfterOCSPResponseTimeException).
    // - producedAt - genTime >= 15 min is a warning. 15 is digidoc4j's
    //   ALLOWED_TS_AND_OCSP_RESPONSE_DELTA_IN_MINUTES default. Real containers are at 1-3 s.
    /// <summary>What the timestamp and OCSP checks determined about a signature's time evidence,
    /// and what they found wrong.</summary>
    private sealed record TimeEvidence(
        string SignatureFormat,
        DateTimeOffset? TimestampTime,
        DateTimeOffset? OcspTime,
        List<Finding> Findings);

    private static TimeEvidence CheckTimeEvidence(ContainerSignature signature)
    {
        var findings = new List<Finding>();
        var xades = signature.Xades;

        var (genTime, timestampFindings) = CheckTimestamp(signature);
        findings.AddRange(timestampFindings);

        var (correspondingResponse, ocspFindings) = CheckOcspResponses(signature);
        findings.AddRange(ocspFindings);

        if (genTime is { } timestampTime && correspondingResponse is { } response)
        {
            findings.AddRange(CheckOcspAgainstTimestamp(signature, response, timestampTime));
        }

        // Profile follows the evidence like DSS does: timestamp plus OCSP that matches the signer
        // is LT, timestamp alone is T, policy without timestamp is time-mark, nothing is B. Only
        // report the OCSP time of a response about this signer.
        var ocspTime = correspondingResponse?.ProducedAt;

        if (xades.SignatureTimestamp is not null)
        {
            var format = correspondingResponse is not null ? SignatureFormats.BaselineLt : SignatureFormats.BaselineT;
            return new TimeEvidence(format, genTime, ocspTime, findings);
        }

        if (xades.HasSignaturePolicyIdentifier)
        {
            // Time-mark is judged on what it has. Warning only, the verdict is INDETERMINATE
            // anyway.
            findings.Add(Finding.Warning(TimeMarkNotEvaluatedWarning));
            return new TimeEvidence(SignatureFormats.BaselineLtTm, genTime, ocspTime, findings);
        }

        // Bare B. SiVa says TOTAL-FAILED / FORMAT_FAILURE because POLv4 doesn't allow B (see
        // SivaValidationReport). That's policy and we have no policy engine, B is a valid profile
        // with no time evidence, so INDETERMINATE. InteropTests allows this one divergence.
        findings.Add(Finding.Indeterminate(
            ValidationSubIndications.TryLater,
            "Baseline B: no SignatureTimeStamp and no revocation data, so there is nothing to " +
            "establish when this was signed or whether the certificate was valid then."));
        return new TimeEvidence(SignatureFormats.BaselineB, genTime, ocspTime, findings);
    }

    private static (DateTimeOffset? GenTime, List<Finding> Findings) CheckTimestamp(ContainerSignature signature)
    {
        var findings = new List<Finding>();
        if (signature.Xades.SignatureTimestamp is not { } rawToken)
        {
            return (null, findings);
        }

        if (!Rfc3161TimestampToken.TryDecode(rawToken, out var token, out _))
        {
            findings.Add(Finding.Error(
                ValidationSubIndications.FormatFailure,
                "xades:EncapsulatedTimeStamp could not be decoded as an RFC 3161 token."));
            return (null, findings);
        }

        var genTime = token.TokenInfo.Timestamp;
        var algorithm = DigestAlgorithmForOid(token.TokenInfo.HashAlgorithmId.Value);
        if (algorithm is null)
        {
            findings.Add(Finding.Indeterminate(
                ValidationSubIndications.CryptoConstraintsFailureNoPoe,
                $"The timestamp token declares hash algorithm " +
                $"'{token.TokenInfo.HashAlgorithmId.Value}', which this library does not " +
                "implement, so its message imprint was not checked."));
            return (genTime, findings);
        }

        // Imprint is SHA-256 over the canonicalized SignatureValue element, not the signature bytes
        // (checked against this fixture's own token). VerifySignatureForHash checks the imprint and
        // the token signature in one call.
        var (hashName, digestUri) = algorithm.Value;
        if (!token.VerifySignatureForHash(signature.Xades.ComputeTimestampImprint(digestUri), hashName, out _))
        {
            findings.Add(Finding.Error(
                subIndication: null,
                "The timestamp token's message imprint does not match this signature's " +
                "ds:SignatureValue, or the token's own signature does not verify."));
        }

        return (genTime, findings);
    }

    private static (OcspResponse? Corresponding, List<Finding> Findings) CheckOcspResponses(ContainerSignature signature)
    {
        var findings = new List<Finding>();
        var xades = signature.Xades;
        var signer = signature.SignerCertificate;
        var issuer = FindIssuerCertificate(signer, xades.CertificateValues);

        OcspResponse? corresponding = null;
        foreach (var rawResponse in xades.OcspResponses)
        {
            OcspResponse response;
            try
            {
                // No nonce, we didn't send the request this answers.
                response = OcspClient.ParseAndVerify(rawResponse);
            }
            catch (Exception ex) when (ex is OcspException or NotSupportedException or CryptographicException)
            {
                findings.Add(Finding.Indeterminate(
                    ValidationSubIndications.TryLater,
                    $"An embedded OCSP response could not be parsed or verified — {ex.Message}"));
                continue;
            }

            if (!IsAboutCertificate(response.CertId, signer, issuer))
            {
                continue;
            }

            corresponding = response;
            findings.AddRange(CheckOcspStatus(signature, response));
            findings.AddRange(CheckResponderCertificate(signature, response, xades.CertificateValues));
            break;
        }

        // Bare B is already reported once in CheckTimeEvidence.
        var isBareBaselineB = xades.SignatureTimestamp is null && xades.OcspResponses.Count == 0;
        if (corresponding is null && !isBareBaselineB)
        {
            // No revocation data, or data about another cert. Either way we don't know if the
            // signer was revoked.
            findings.Add(Finding.Indeterminate(
                ValidationSubIndications.TryLater,
                xades.OcspResponses.Count == 0
                    ? "No OCSP response is embedded, so the signing certificate's revocation " +
                      "status is unknown."
                    : "No embedded OCSP response is about the signing certificate — the CertID " +
                      "names a different certificate. This signature carries revocation data that " +
                      "proves nothing about its signer."));
        }

        return (corresponding, findings);
    }

    private static List<Finding> CheckOcspStatus(ContainerSignature signature, OcspResponse response) =>
        response.Status switch
        {
            OcspCertificateStatus.Good => [],
            OcspCertificateStatus.Revoked =>
            [
                Finding.Error(
                    ValidationSubIndications.Revoked,
                    $"The OCSP response says the signing certificate was revoked (responder " +
                    $"answered at {response.ProducedAt:O})."),
            ],
            _ =>
            [
                Finding.Indeterminate(
                    ValidationSubIndications.TryLater,
                    "The OCSP responder does not know the signing certificate ('unknown'), so " +
                    "its revocation status is undetermined."),
            ],
        };

    // digidoc4j's ordering and freshness rules, see the time evidence comment above.
    private static List<Finding> CheckOcspAgainstTimestamp(
        ContainerSignature signature, OcspResponse response, DateTimeOffset genTime)
    {
        if (response.ProducedAt < genTime)
        {
            return [Finding.Error(
                subIndication: null,
                $"The OCSP response was produced {response.ProducedAt:O}, BEFORE the signature " +
                $"timestamp at {genTime:O}, so it cannot say whether the certificate was valid " +
                "when the signature was timestamped.")];
        }

        var delta = response.ProducedAt - genTime;
        return delta < OcspFreshnessThreshold
            ? []
            : [Finding.Warning(
                $"The OCSP response was produced {delta.TotalMinutes:F0} minutes after the " +
                $"signature timestamp, at or beyond digidoc4j's " +
                $"{OcspFreshnessThreshold.TotalMinutes:F0}-minute freshness threshold.")];
    }

    /// <summary>
    /// digidoc4j's <c>ALLOWED_TS_AND_OCSP_RESPONSE_DELTA_IN_MINUTES</c> default, cited rather than
    /// invented — and a warning threshold there, so a warning threshold here.
    /// </summary>
    internal static readonly TimeSpan OcspFreshnessThreshold = TimeSpan.FromMinutes(15);

    // Only checks that the responder cert was signed by a cert the container carries. A full chain
    // needs a trust anchor we don't have.
    //
    // If the issuer isn't in the container this says nothing. That's the usual case: only
    // ecdsa-lt.asice carries it, rsa-lt and bdoc-lt-tm don't, and SiVa passes all three.
    private static List<Finding> CheckResponderCertificate(
        ContainerSignature signature, OcspResponse response, IReadOnlyList<byte[]> certificateValues)
    {
        var responder = response.ResponderCertificate;
        var issuer = FindCertificateBySubject(responder.IssuerName.RawData, certificateValues);
        if (issuer is null)
        {
            return [];
        }

        return OcspClient.VerifyCertificateSignedBy(responder, issuer) switch
        {
            true => [],
            false =>
            [
                Finding.Indeterminate(
                    ValidationSubIndications.TryLater,
                    $"The OCSP responder certificate ('{responder.Subject}') does not verify " +
                    "against the issuer certificate the container carries for it, so its answer " +
                    "cannot be relied on."),
            ],
            // Couldn't check, which is not the same as failed. See VerifyCertificateSignedBy.
            null =>
            [
                Finding.Warning(
                    "The OCSP responder certificate's own signature could not be checked — its " +
                    "algorithm is not implemented here."),
            ],
        };
    }

    private static bool IsAboutCertificate(OcspCertId? certId, X509Certificate2 signer, X509Certificate2? issuer)
    {
        if (certId is null)
        {
            return false;
        }

        try
        {
            // Serial and issuer name hash only need the signer. The key hash needs the issuer,
            // which isn't always there, but the first two are enough to catch a response about
            // someone else.
            if (certId.SerialNumber != OcspCertId.SerialOf(signer) ||
                !certId.IssuerNameHash.AsSpan().SequenceEqual(OcspCertId.IssuerNameHashOf(signer, certId.HashAlgorithmOid)))
            {
                return false;
            }

            return issuer is null ||
                certId.IssuerKeyHash.AsSpan().SequenceEqual(OcspCertId.IssuerKeyHashOf(issuer, certId.HashAlgorithmOid));
        }
        catch (NotSupportedException)
        {
            // Unknown hash, can't match, so treat it as not about this cert.
            return false;
        }
    }

    private static X509Certificate2? FindIssuerCertificate(X509Certificate2 certificate, IReadOnlyList<byte[]> certificateValues) =>
        FindCertificateBySubject(certificate.IssuerName.RawData, certificateValues);

    private static X509Certificate2? FindCertificateBySubject(byte[] subjectDer, IReadOnlyList<byte[]> certificateValues)
    {
        foreach (var raw in certificateValues)
        {
            X509Certificate2 candidate;
            try
            {
                candidate = X509CertificateLoader.LoadCertificate(raw);
            }
            catch (CryptographicException)
            {
                continue;
            }

            if (candidate.SubjectName.RawData.AsSpan().SequenceEqual(subjectDer))
            {
                return candidate;
            }
        }

        return null;
    }

    // OID to digest URI. No SHA-1 on purpose, see CryptoConstraintsFailureNoPoe.
    private static (HashAlgorithmName Name, string DigestUri)? DigestAlgorithmForOid(string? oid) => oid switch
    {
        "2.16.840.1.101.3.4.2.1" => (HashAlgorithmName.SHA256, XadesConstants.Algorithms.Sha256),
        "2.16.840.1.101.3.4.2.2" => (HashAlgorithmName.SHA384, XadesConstants.Algorithms.Sha384),
        "2.16.840.1.101.3.4.2.3" => (HashAlgorithmName.SHA512, XadesConstants.Algorithms.Sha512),
        _ => null,
    };

    // Encoded form first (see ContainerEncodingTests), then the unescaped name as a fallback, which
    // is what DSS does. Being stricter would fail containers SiVa passes.
    private static bool ReferenceMatchesEntry(string referenceUri, string entryName) =>
        string.Equals(referenceUri, AsiceEntryName.ToReferenceUri(entryName), StringComparison.Ordinal) ||
        string.Equals(Uri.UnescapeDataString(referenceUri), entryName, StringComparison.Ordinal);

    /// <summary>
    /// One structural observation. <see cref="Indication"/> null means a warning: something worth
    /// saying that must not move the verdict — see this class's remarks on why.
    /// </summary>
    private sealed record Finding(string Message, string? Indication, string? SubIndication)
    {
        public static Finding Warning(string message) => new(message, null, null);

        /// <summary>
        /// A check this library owns failed: TOTAL-FAILED. <paramref name="subIndication"/> may be
        /// null — SiVa itself returns none for a broken timestamp imprint (measured), and
        /// inventing a name it does not use would be a disagreement manufactured out of nothing.
        /// </summary>
        public static Finding Error(string? subIndication, string message) =>
            new(message, ValidationIndications.TotalFailed, subIndication);

        /// <summary>A check could not be made: INDETERMINATE. Never a pass, never a fail.</summary>
        public static Finding Indeterminate(string subIndication, string message) =>
            new(message, ValidationIndications.Indeterminate, subIndication);
    }
}
