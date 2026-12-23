using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.Versioning;
using Xunit;

namespace FluentModbus.NetStandard.Tests;

internal static class TestEndpoint
{
    /// <summary>A loopback endpoint with a port that was free a moment ago.</summary>
    public static IPEndPoint GetFree()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();

        try
        {
            return (IPEndPoint)listener.LocalEndpoint;
        }
        finally
        {
            listener.Stop();
        }
    }
}

/// <summary>
/// The tests of this project are only worth something if they load the build they are meant for.
/// </summary>
public class BuildUnderTestTests
{
#if LIBRARY_NETSTANDARD2_0
    private const string ExpectedFramework = ".NETStandard,Version=v2.0";
#else
    private const string ExpectedFramework = ".NETStandard,Version=v2.1";
#endif

    [Fact]
    public void TheLibraryIsTheNetStandardBuild()
    {
        var assembly = typeof(ModbusTcpServer).Assembly;
        var framework = assembly.GetCustomAttribute<TargetFrameworkAttribute>();

        Assert.Equal(ExpectedFramework, framework?.FrameworkName);
    }

    [Fact]
    public void ModbusTcpSecurity_IsPartOfTheBuild_ExceptForNetStandard20()
    {
        var hasSecureStart = typeof(ModbusTcpServer).GetMethods().Any(method => method.Name == "StartSecure");

#if LIBRARY_NETSTANDARD2_0
        Assert.False(hasSecureStart);
#else
        Assert.True(hasSecureStart);
#endif
    }
}
