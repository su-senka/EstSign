using System.Reflection;

namespace EstSign.Cli;

internal static class Help
{
    public static int Print(TextWriter writer)
    {
        writer.WriteLine("""
            estsign — create, sign and validate Estonian ASiC-E containers.

            USAGE
              estsign create <container.asice> <file>... [--force]
              estsign sign <container.asice> --smart-id [--document-number <n>] [--profile b|t|lt]
              estsign sign <container.asice> --mobile-id [--phone <n>] [--id-code <n>] [--profile b|t|lt]
              estsign validate <container.asice>
              estsign siva <container.asice> [--url <base-url>]
              estsign --help | --version

            COMMANDS
              create     Build an unsigned container from one or more files. Refuses to replace
                         an existing file unless --force is given.
              sign       Sign an existing container with a demo Smart-ID or Mobile-ID account.
                         --profile lt (default) adds an RFC 3161 timestamp and an OCSP response,
                         t adds only the timestamp, b adds neither.
              validate   Validate offline, with this library alone, and print the report.
              siva       Ask a SiVa instance for a second opinion (default http://localhost:8080).

            EXIT CODES
              0  valid — every signature TOTAL-PASSED
              1  wrong arguments
              2  INDETERMINATE — see the note below; this is the usual result of `validate`
              3  TOTAL-FAILED — a check this library owns failed
              4  the operation could not be carried out

            WHY `validate` USUALLY EXITS 2
              This library has no EU trusted list, by design: trust is delegated to SiVa. So the
              most it can honestly say about a good container is "everything I can check, checks
              out, and I cannot check trust" — INDETERMINATE, not TOTAL-PASSED. Use `estsign siva`
              for a trust verdict.

            EVERYTHING HERE IS A DEMO ENVIRONMENT
              SK's published demo Smart-ID/Mobile-ID/TSA/OCSP services and a locally-run SiVa.
              Production endpoints need an SK ID Solutions contract.
            """);
        return ExitCode.Ok;
    }

    /// <summary>The package version, e.g. "0.1.1" (any "+commit" suffix is dropped).</summary>
    public static string Version
    {
        get
        {
            var informational = typeof(Help).Assembly
                .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown";
            var plus = informational.IndexOf('+', StringComparison.Ordinal);
            return plus >= 0 ? informational[..plus] : informational;
        }
    }

    public static int PrintVersion(TextWriter writer)
    {
        writer.WriteLine($"estsign {Version}");
        return ExitCode.Ok;
    }
}
