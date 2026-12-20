namespace EstSign.Core.Tests;

/// <summary>Locates files under the repo's tests/fixtures directory regardless of the test runner's working directory.</summary>
internal static class RepoFixtures
{
    private static readonly string FixturesDir = FindFixturesDir();

    public static string Path(string relativeName) => System.IO.Path.Combine(FixturesDir, relativeName);

    private static string FindFixturesDir()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(System.IO.Path.Combine(dir.FullName, "EstSign.sln")))
            dir = dir.Parent;
        if (dir is null)
            throw new InvalidOperationException("Could not locate EstSign.sln above " + AppContext.BaseDirectory);
        return System.IO.Path.Combine(dir.FullName, "tests", "fixtures");
    }
}
