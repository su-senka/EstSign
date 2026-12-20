using Xunit;

namespace EstSign.Cli.Tests;

/// <summary>
/// The argument parser. Small, hand-rolled, and exactly the kind of code that breaks
/// without anyone noticing — the README walkthrough only exercises the paths it happens to use.
/// </summary>
public class CommandLineTests
{
    [Fact]
    public void Parse_NoArguments_IsAnError()
    {
        Assert.Null(CommandLine.Parse([], out var error));
        Assert.NotNull(error);
    }

    [Fact]
    public void Parse_CommandWithPositionalsAndOptions()
    {
        var parsed = CommandLine.Parse(["sign", "a.asice", "--profile", "t", "--smart-id"], out var error);

        Assert.Null(error);
        Assert.NotNull(parsed);
        Assert.Equal("sign", parsed!.Command);
        Assert.Equal("a.asice", parsed.At(0));
        Assert.Equal("t", parsed.Value("profile"));
        Assert.True(parsed.HasFlag("smart-id"));
    }

    [Theory]
    [InlineData("--profile", "lt")]
    [InlineData("--profile=lt", null)]
    public void Parse_BothOptionSpellings_Work(string first, string? second)
    {
        string[] args = second is null ? ["sign", "a.asice", first] : ["sign", "a.asice", first, second];

        var parsed = CommandLine.Parse(args, out _);

        Assert.Equal("lt", parsed!.Value("profile"));
    }

    [Fact]
    public void Parse_FlagFollowedByAnotherFlag_DoesNotSwallowIt()
    {
        // "--mobile-id --profile t": a flag mustn't eat the next option as its value, or the
        // profile silently disappears.
        var parsed = CommandLine.Parse(["sign", "a.asice", "--mobile-id", "--profile", "t"], out _);

        Assert.True(parsed!.HasFlag("mobile-id"));
        Assert.Null(parsed.Value("mobile-id"));
        Assert.Equal("t", parsed.Value("profile"));
    }

    [Fact]
    public void Parse_MissingValue_FallsBackRatherThanThrowing()
    {
        var parsed = CommandLine.Parse(["sign", "a.asice", "--profile"], out _);

        Assert.Equal("lt", parsed!.Value("profile", "lt"));
    }

    [Theory]
    [InlineData("--help", "help")]
    [InlineData("-h", "h")]
    public void Parse_LeadingDashes_AreNormalisedIntoTheCommand(string argument, string expected)
    {
        var parsed = CommandLine.Parse([argument], out _);

        Assert.Equal(expected, parsed!.Command);
    }

    [Fact]
    public void Parse_BareDoubleDash_IsAnError()
    {
        Assert.Null(CommandLine.Parse(["sign", "a.asice", "--"], out var error));
        Assert.NotNull(error);
    }

    [Fact]
    public void At_BeyondTheEnd_IsNullNotAnException()
    {
        var parsed = CommandLine.Parse(["create"], out _);

        Assert.Null(parsed!.At(0));
    }
}
