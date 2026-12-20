namespace EstSign.Cli;

/// <summary>
/// A deliberately small hand-rolled argument parser: <c>estsign &lt;command&gt; [positional...]
/// [--option value] [--flag]</c>.
/// </summary>
/// <remarks>
/// No <c>System.CommandLine</c>, and that is a decision rather than an omission. The four shipping
/// packages take only Microsoft's cryptography packages as dependencies and say so on the tin; a
/// sample that pulls a prerelease command-line framework to parse five commands muddies the one
/// claim this project most wants believed. Five commands do not need a framework.
/// </remarks>
internal sealed record CommandLine(
    string Command,
    IReadOnlyList<string> Positional,
    IReadOnlyDictionary<string, string?> Options)
{
    /// <summary>Parses argv, or explains what is wrong with it.</summary>
    /// <returns>Null when <paramref name="error"/> is set.</returns>
    public static CommandLine? Parse(string[] args, out string? error)
    {
        error = null;
        if (args.Length == 0)
        {
            error = "No command given.";
            return null;
        }

        var command = args[0];
        if (command.StartsWith('-'))
        {
            // --help and --version are really commands, this keeps Program's dispatch one switch.
            command = command.TrimStart('-');
        }

        var positional = new List<string>();
        var options = new Dictionary<string, string?>(StringComparer.Ordinal);

        for (var i = 1; i < args.Length; i++)
        {
            var arg = args[i];
            if (!arg.StartsWith("--", StringComparison.Ordinal))
            {
                positional.Add(arg);
                continue;
            }

            var name = arg[2..];
            if (name.Length == 0)
            {
                error = "Expected an option name after '--'.";
                return null;
            }

            // "--option value" and "--option=value" both work. "--flag" is present with a null
            // value, hence nullable values.
            var equals = name.IndexOf('=', StringComparison.Ordinal);
            if (equals >= 0)
            {
                options[name[..equals]] = name[(equals + 1)..];
                continue;
            }

            var hasValue = i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal);
            options[name] = hasValue ? args[++i] : null;
        }

        return new CommandLine(command, positional, options);
    }

    public bool HasFlag(string name) => Options.ContainsKey(name);

    public string? Value(string name, string? fallback = null) =>
        Options.TryGetValue(name, out var value) && value is not null ? value : fallback;

    /// <summary>Positional argument at <paramref name="index"/>, or null when it was not given.</summary>
    public string? At(int index) => index < Positional.Count ? Positional[index] : null;
}
