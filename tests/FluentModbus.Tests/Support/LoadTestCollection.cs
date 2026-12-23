using Xunit;

namespace FluentModbus.Tests;

/// <summary>
/// Tests that put load on the machine (many connections, clients that flood the server). They do
/// not run in parallel with the other tests, whose timing they would disturb.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class LoadTestCollection
{
    public const string Name = "Load";
}
