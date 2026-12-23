using System.Text;
using EstSign.Cli;
using EstSign.Core;
using EstSign.MobileId;
using EstSign.SmartId;

// Sample CLI, it's what docs/cli.md runs. Everything it talks to is a demo endpoint (SK's demo
// services and a local SiVa), and it says so on every signing run.

// SK's demo signer names are Estonian ("MARY ÄNN,O'CONNEŽ-ŠUSLIK TESTNUMBER"), Windows consoles
// mangle them without this.
Console.OutputEncoding = Encoding.UTF8;

var parsed = CommandLine.Parse(args, out var parseError);
if (parsed is null)
{
    Console.Error.WriteLine($"estsign: {parseError}");
    Console.Error.WriteLine();
    Help.Print(Console.Error);
    return ExitCode.Usage;
}

using var httpClient = new HttpClient { Timeout = TimeSpan.FromMinutes(3) };

try
{
    return parsed.Command switch
    {
        "create" => Commands.Create(parsed),
        "sign" => await Commands.SignAsync(parsed, httpClient),
        "validate" => Commands.Validate(parsed),
        "siva" => await Commands.SivaAsync(parsed, httpClient),
        "help" or "h" or "?" => Help.Print(Console.Out),
        "version" => Help.PrintVersion(Console.Out),
        _ => UnknownCommand(parsed.Command),
    };
}
catch (Exception ex) when (ex is SmartIdException or MobileIdException)
{
    // Keep the provider's exception name. Someone whose SIM is dead should be told that, not
    // "signing failed".
    Console.Error.WriteLine($"estsign: {ex.GetType().Name}: {ex.Message}");
    return ExitCode.Failed;
}
catch (Exception ex) when (ex is EstSignException or IOException or HttpRequestException)
{
    // A TLS failure against SK's demo host showed up as "The SSL connection could not be
    // established, see inner exception" with no inner exception printed. ESTSIGN_DEBUG prints the
    // whole thing.
    Console.Error.WriteLine($"estsign: {ex.Message}");
    if (Environment.GetEnvironmentVariable("ESTSIGN_DEBUG") is not null)
    {
        Console.Error.WriteLine(ex);
    }
    else if (ex.InnerException is not null)
    {
        Console.Error.WriteLine($"estsign: cause: {ex.InnerException.Message}");
        Console.Error.WriteLine("estsign: set ESTSIGN_DEBUG=1 for the full exception.");
    }

    return ExitCode.Failed;
}

static int UnknownCommand(string command)
{
    Console.Error.WriteLine($"estsign: unknown command '{command}'.");
    Console.Error.WriteLine();
    Help.Print(Console.Error);
    return ExitCode.Usage;
}
