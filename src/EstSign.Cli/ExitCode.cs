namespace EstSign.Cli;

/// <summary>
/// What the process returns. A CLI whose exit code does not distinguish "valid" from "could not
/// tell" is unusable in a script, and this library's whole design makes that distinction load
/// bearing.
/// </summary>
internal static class ExitCode
{
    /// <summary>The command did what was asked; for <c>validate</c>, every signature is TOTAL-PASSED.</summary>
    public const int Ok = 0;

    /// <summary>The arguments were wrong. Nothing was attempted.</summary>
    public const int Usage = 1;

    /// <summary>
    /// Validation could not reach a verdict — INDETERMINATE.
    /// <para>
    /// **In v0.1 this is what a perfectly good container returns**, and that is not a defect: trust
    /// is delegated to SiVa, so <c>ContainerValidator</c> never issues TOTAL-PASSED (it has no
    /// trusted list). A script that wants a trust verdict has to ask <c>estsign siva</c>, which is
    /// exactly the honesty this exit code exists to preserve — collapsing it into 0 would let "I
    /// cannot tell" pass for "valid".
    /// </para>
    /// </summary>
    public const int Indeterminate = 2;

    /// <summary>A check the library owns actually failed — TOTAL-FAILED.</summary>
    public const int Invalid = 3;

    /// <summary>The operation could not be carried out: a service said no, or a file was unreadable.</summary>
    public const int Failed = 4;
}
