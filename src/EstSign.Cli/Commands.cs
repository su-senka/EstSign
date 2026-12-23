using System.Security.Cryptography.X509Certificates;
using EstSign.Core;
using EstSign.Core.Ocsp;
using EstSign.Core.Signing;
using EstSign.Core.Timestamping;
using EstSign.Core.Validation;
using EstSign.MobileId;
using EstSign.Siva;
using EstSign.SmartId;

namespace EstSign.Cli;

internal static class Commands
{
    public static int Create(CommandLine args)
    {
        var containerPath = args.At(0);
        if (containerPath is null || args.Positional.Count < 2)
        {
            return Usage("create <container.asice> <file>... [--force]");
        }

        // Creating over an existing container used to replace it, signatures and all, with exit
        // 0. A signed container is the one file here that can't be made again.
        if (File.Exists(containerPath) && !args.HasFlag("force"))
        {
            Console.Error.WriteLine(
                $"estsign: {containerPath} already exists. Pass --force to replace it, " +
                "or use another name.");
            return ExitCode.Usage;
        }

        var container = AsiceContainer.Create();
        foreach (var filePath in args.Positional.Skip(1))
        {
            if (!RequireFile(filePath))
            {
                return ExitCode.Failed;
            }

            using var content = File.OpenRead(filePath);
            var name = Path.GetFileName(filePath);
            container.AddDataFile(name, content, MediaTypeFor(name));
            Console.WriteLine($"added  {name}  ({MediaTypeFor(name)})");
        }

        SaveReplacing(container, containerPath);
        Console.WriteLine($"wrote  {containerPath}");
        return ExitCode.Ok;
    }

    public static async Task<int> SignAsync(CommandLine args, HttpClient httpClient)
    {
        var containerPath = args.At(0);
        if (containerPath is null)
        {
            return Usage("sign <container.asice> --smart-id | --mobile-id [--profile b|t|lt]");
        }

        if (!RequireFile(containerPath))
        {
            return ExitCode.Failed;
        }

        var useSmartId = args.HasFlag("smart-id");
        var useMobileId = args.HasFlag("mobile-id");
        if (useSmartId == useMobileId)
        {
            Console.Error.WriteLine("estsign: choose exactly one of --smart-id or --mobile-id.");
            return ExitCode.Usage;
        }

        var profile = (args.Value("profile") ?? "lt").ToLowerInvariant();
        if (profile is not ("b" or "t" or "lt"))
        {
            Console.Error.WriteLine($"estsign: unknown profile '{profile}'. Use b, t or lt.");
            return ExitCode.Usage;
        }

        AsiceContainer container;
        using (var input = File.OpenRead(containerPath))
        {
            container = AsiceContainer.Open(input);
        }

        Console.WriteLine("DEMO ENVIRONMENT — SK's published test services. Not a real signature.");

        // The cert has to exist before Prepare, the signature covers it.
        X509Certificate2 certificate;
        IDigestSigner signer;
        if (useSmartId)
        {
            var documentNumber = args.Value("document-number", SmartIdClient.DemoTestDocumentNumber)!;
            var client = new SmartIdClient(httpClient);
            Console.WriteLine($"Smart-ID document number {documentNumber}");
            certificate = await client.GetSignerCertificateAsync(documentNumber);
            signer = new SmartIdSigner(client, documentNumber, certificate)
            {
                // From the server for Smart-ID, computed locally for Mobile-ID. The CLI doesn't
                // care.
                VerificationCode = new Progress<string>(PrintVerificationCode),
                DisplayText = "Sign with EstSign",
            };
        }
        else
        {
            var phone = args.Value("phone", MobileIdClient.DemoTestPhoneNumber)!;
            var idCode = args.Value("id-code", MobileIdClient.DemoTestNationalIdentityNumber)!;
            var client = new MobileIdClient(httpClient);
            Console.WriteLine($"Mobile-ID {phone} / {idCode}");
            certificate = await client.GetSignerCertificateAsync(phone, idCode);
            signer = new MobileIdSigner(client, phone, idCode, certificate)
            {
                VerificationCode = new Progress<string>(PrintVerificationCode),
                DisplayText = "Sign with EstSign",
            };
        }

        using (certificate)
        {
            Console.WriteLine($"signer  {certificate.GetNameInfo(X509NameType.SimpleName, forIssuer: false)}");

            // LT needs the issuer for the CertID and for CertificateValues. Found through the
            // signer's AIA CA Issuers URI, never hardcoded.
            X509Certificate2? issuer = null;
            if (profile == "lt")
            {
                issuer = await FetchIssuerAsync(certificate, httpClient);
                Console.WriteLine($"issuer  {issuer.GetNameInfo(X509NameType.SimpleName, forIssuer: false)} (via AIA)");
            }

            using (issuer)
            {
                await container.SignAsync(
                    signer,
                    timestampClient: profile == "b" ? null : new Rfc3161TimestampClient(httpClient),
                    ocspClient: profile == "lt" ? new OcspClient(httpClient) : null,
                    issuerCertificate: issuer);
            }
        }

        SaveReplacing(container, containerPath);

        Console.WriteLine($"signed  {containerPath}  ({container.Signatures.Count} signature(s), profile {profile.ToUpperInvariant()})");
        return ExitCode.Ok;
    }

    public static int Validate(CommandLine args)
    {
        var containerPath = args.At(0);
        if (containerPath is null)
        {
            return Usage("validate <container.asice>");
        }

        if (!RequireFile(containerPath))
        {
            return ExitCode.Failed;
        }

        using var input = File.OpenRead(containerPath);

        // Print ValidationReport's own summary, one formatter only.
        //
        // Not ContainerValidator.Describe: we need the report for the exit code, so Describe would
        // validate twice. That leaves Describe with no caller, worth deciding before 1.0 whether to
        // keep it.
        var report = ContainerValidator.Validate(input);
        Console.WriteLine(report.ToSummaryString());

        return ExitCodeFor(report);
    }

    public static async Task<int> SivaAsync(CommandLine args, HttpClient httpClient)
    {
        var containerPath = args.At(0);
        if (containerPath is null)
        {
            return Usage("siva <container.asice> [--url <base-url>]");
        }

        if (!RequireFile(containerPath))
        {
            return ExitCode.Failed;
        }

        var client = new SivaClient(httpClient, args.Value("url"));
        var bytes = await File.ReadAllBytesAsync(containerPath);

        SivaValidationReport report;
        try
        {
            report = await client.ValidateAsync(bytes, Path.GetFileName(containerPath));
        }
        catch (SivaException ex)
        {
            Console.Error.WriteLine($"estsign: SiVa: {ex.Message}");
            Console.Error.WriteLine("estsign: is a local SiVa running? see scripts/siva-up.sh");
            return ExitCode.Failed;
        }

        Console.WriteLine($"{report.SignaturesCount} signature(s), {report.ValidSignaturesCount} valid per SiVa");
        foreach (var signature in report.Signatures)
        {
            Console.WriteLine();
            Console.WriteLine($"  {signature.Indication}{(signature.SubIndication is { } sub ? $" ({sub})" : string.Empty)}");
            Console.WriteLine($"  format  {signature.SignatureFormat ?? "(none)"}");
            foreach (var error in signature.Errors)
            {
                Console.WriteLine($"  error   {error}");
            }
        }

        if (report.AllSignaturesValid)
        {
            return ExitCode.Ok;
        }

        return report.Signatures.Any(s => s.Indication == SivaSignatureReport.Indications.TotalFailed)
            ? ExitCode.Invalid
            : ExitCode.Indeterminate;
    }

    /// <summary>
    /// The verdict, as a number. Worst case wins: one failed signature makes the container failed,
    /// and an unsigned container is never "valid" — the same deliberate rule
    /// <c>ValidationReport.AllSignaturesValid</c> applies, for the same reason.
    /// </summary>
    internal static int ExitCodeFor(ValidationReport report)
    {
        if (report.Signatures.Any(s => s.Indication == ValidationIndications.TotalFailed) ||
            report.ContainerErrors.Count > 0)
        {
            return ExitCode.Invalid;
        }

        return report.AllSignaturesValid ? ExitCode.Ok : ExitCode.Indeterminate;
    }

    /// <summary>
    /// Media type from the file extension. Deliberately a short list plus a fallback: the manifest
    /// records what it is told, and guessing elaborately would only produce confident wrong
    /// answers.
    /// </summary>
    internal static string MediaTypeFor(string fileName) => Path.GetExtension(fileName).ToLowerInvariant() switch
    {
        ".txt" => "text/plain",
        ".pdf" => "application/pdf",
        ".xml" => "text/xml",
        ".json" => "application/json",
        ".csv" => "text/csv",
        ".png" => "image/png",
        ".jpg" or ".jpeg" => "image/jpeg",
        _ => "application/octet-stream",
    };

    private static void PrintVerificationCode(string code)
    {
        Console.WriteLine($"verification code: {code}  <- check this matches what your phone shows");
    }

    private static async Task<X509Certificate2> FetchIssuerAsync(X509Certificate2 certificate, HttpClient httpClient)
    {
        var aia = certificate.Extensions.OfType<X509AuthorityInformationAccessExtension>().FirstOrDefault()
            ?? throw new InvalidOperationException(
                "The signer certificate has no Authority Information Access extension, so its issuer " +
                "cannot be discovered. Use --profile t to sign without an OCSP response.");

        var caIssuerUri = aia.EnumerateCAIssuersUris().FirstOrDefault()
            ?? throw new InvalidOperationException(
                "The signer certificate's AIA extension names no CA Issuers URI. Use --profile t.");

        return X509CertificateLoader.LoadCertificate(await httpClient.GetByteArrayAsync(caIssuerUri));
    }

    /// <summary>
    /// Same message for a missing file from every command, rather than the runtime's
    /// FileNotFoundException text with the absolute path in it.
    /// </summary>
    private static bool RequireFile(string path)
    {
        if (File.Exists(path))
        {
            return true;
        }

        Console.Error.WriteLine($"estsign: no such file: {path}");
        return false;
    }

    /// <summary>
    /// Writes next to the target and moves it into place. <c>sign</c> rewrites the container it
    /// read, so a failed Save straight into it would leave a truncated file and lose every
    /// earlier signature.
    /// </summary>
    internal static void SaveReplacing(AsiceContainer container, string path)
    {
        var directory = Path.GetDirectoryName(Path.GetFullPath(path))!;
        var temporary = Path.Combine(directory, $".{Path.GetFileName(path)}.{Guid.NewGuid():N}.tmp");
        try
        {
            using (var output = File.Create(temporary))
            {
                container.Save(output);
            }

            File.Move(temporary, path, overwrite: true);
        }
        finally
        {
            File.Delete(temporary);
        }
    }

    private static int Usage(string form)
    {
        Console.Error.WriteLine($"estsign: usage: estsign {form}");
        return ExitCode.Usage;
    }
}
