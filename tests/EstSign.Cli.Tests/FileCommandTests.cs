using EstSign.Core;
using Xunit;

namespace EstSign.Cli.Tests;

/// <summary>
/// The commands that touch files on disk: what happens to a container that is already there, and
/// what a missing file does to the exit code.
/// </summary>
public sealed class FileCommandTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("estsign-cli-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    [Fact]
    public void Create_OverAnExistingFile_RefusesAndLeavesItAlone()
    {
        // This used to replace a signed container with an unsigned one and exit 0.
        var container = PathTo("leping.asice");
        File.WriteAllText(container, "already here");

        var exit = Commands.Create(Parse("create", container, WriteInput("leping.txt")));

        Assert.Equal(ExitCode.Usage, exit);
        Assert.Equal("already here", File.ReadAllText(container));
    }

    [Fact]
    public void Create_WithForce_ReplacesTheExistingFile()
    {
        var container = PathTo("leping.asice");
        File.WriteAllText(container, "already here");

        var exit = Commands.Create(Parse("create", container, WriteInput("leping.txt"), "--force"));

        Assert.Equal(ExitCode.Ok, exit);
        using var reopened = File.OpenRead(container);
        Assert.Single(AsiceContainer.Open(reopened).DataFiles);
    }

    [Fact]
    public void Create_NewFile_WritesAContainerAndNoTemporaryFile()
    {
        var container = PathTo("leping.asice");

        var exit = Commands.Create(Parse("create", container, WriteInput("leping.txt")));

        Assert.Equal(ExitCode.Ok, exit);
        Assert.True(File.Exists(container));
        Assert.DoesNotContain(Directory.GetFiles(_directory), f => f.EndsWith(".tmp", StringComparison.Ordinal));
    }

    [Fact]
    public void Create_MissingInput_FailsWithoutWritingTheContainer()
    {
        var container = PathTo("leping.asice");

        var exit = Commands.Create(Parse("create", container, PathTo("nope.txt")));

        Assert.Equal(ExitCode.Failed, exit);
        Assert.False(File.Exists(container));
    }

    [Fact]
    public void Validate_MissingContainer_IsFailedNotAnException()
    {
        Assert.Equal(ExitCode.Failed, Commands.Validate(Parse("validate", PathTo("missing.asice"))));
    }

    [Fact]
    public async Task Sign_MissingContainer_FailsBeforeAnyNetworkCall()
    {
        // No handler behind this client: reaching the network would throw, not return Failed.
        using var http = new HttpClient(new ThrowingHandler());

        var exit = await Commands.SignAsync(Parse("sign", PathTo("missing.asice"), "--mobile-id"), http);

        Assert.Equal(ExitCode.Failed, exit);
    }

    [Fact]
    public async Task Siva_MissingContainer_FailsBeforeAnyNetworkCall()
    {
        using var http = new HttpClient(new ThrowingHandler());

        var exit = await Commands.SivaAsync(Parse("siva", PathTo("missing.asice")), http);

        Assert.Equal(ExitCode.Failed, exit);
    }

    [Fact]
    public void Version_IsThePackageVersionWithoutTheCommitSuffix()
    {
        Assert.Matches(@"^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$", Help.Version);
    }

    private string PathTo(string name) => Path.Combine(_directory, name);

    private string WriteInput(string name)
    {
        var path = PathTo(name);
        File.WriteAllText(path, "Tere, see on leping.");
        return path;
    }

    private static CommandLine Parse(params string[] args) =>
        CommandLine.Parse(args, out var error) ?? throw new InvalidOperationException(error);

    private sealed class ThrowingHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            throw new InvalidOperationException($"Unexpected request to {request.RequestUri}");
    }
}
