using System.Runtime.CompilerServices;

// So tests can hit internal helpers like AsiceEntryName directly instead of copying their logic.
[assembly: InternalsVisibleTo("EstSign.Core.Tests")]
