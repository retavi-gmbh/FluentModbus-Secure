using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Xunit;

namespace FluentModbus.E2E;

/// <summary>
/// Locates the external programs the end-to-end tests need. A missing program skips the test, so
/// that it is never counted as passed; with <c>FLUENTMODBUS_E2E_REQUIRE_TOOLS=1</c> (set in CI) a
/// missing program fails the test instead.
/// </summary>
internal static class E2EEnvironment
{
    /// <summary>
    /// The Python interpreter. On Windows it is called <c>python</c> (a <c>python3</c> there is
    /// at best the placeholder of the Store); <c>FLUENTMODBUS_E2E_PYTHON</c> names another one.
    /// </summary>
    public static string Python { get; } =
        Environment.GetEnvironmentVariable("FLUENTMODBUS_E2E_PYTHON") is { Length: > 0 } custom ? custom
        : OperatingSystem.IsWindows() ? "python"
        : "python3";

    private static readonly Lazy<string?> _pymodbus = new(() => Probe(Python, "-c", "import pymodbus; print(pymodbus.__version__)"));
    private static readonly Lazy<string?> _openssl = new(() => Probe("openssl", "version"));

    public static string? PymodbusVersion => _pymodbus.Value;

    public static string? OpenSslVersion => _openssl.Value;

    public static string ScriptsDirectory => Path.Combine(AppContext.BaseDirectory, "scripts");

    /// <summary>The host assembly, built next to the test assembly in the artifacts layout.</summary>
    public static string HostAssembly
    {
        get
        {
            var baseDirectory = AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar);
            var configuration = Path.GetFileName(baseDirectory);
            var binDirectory = Path.GetDirectoryName(Path.GetDirectoryName(baseDirectory))!;
            var path = Path.Combine(binDirectory, "FluentModbus.E2E.Host", configuration, "FluentModbus.E2E.Host.dll");

            if (!File.Exists(path))
                throw new FileNotFoundException("The E2E host was not built.", path);

            return path;
        }
    }

    public static void RequirePymodbus() => Require(PymodbusVersion, "Python with the pymodbus package");

    public static void RequireOpenSsl() => Require(OpenSslVersion, "the openssl command line tool");

    public static int GetFreePort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();

        return port;
    }

    /// <summary>Waits until something accepts TCP connections on the given loopback port.</summary>
    public static void WaitForPort(int port, TimeSpan? timeout = null)
    {
        var stopwatch = Stopwatch.StartNew();
        var limit = timeout ?? TimeSpan.FromSeconds(20);

        while (stopwatch.Elapsed < limit)
        {
            try
            {
                using var client = new TcpClient();
                client.Connect(IPAddress.Loopback, port);
                return;
            }
            catch (SocketException)
            {
                Thread.Sleep(100);
            }
        }

        throw new TimeoutException($"Nothing listens on port {port}.");
    }

    private static void Require(string? version, string what)
    {
        if (version is not null)
            return;

        var message = $"This test needs {what}.";

        if (Environment.GetEnvironmentVariable("FLUENTMODBUS_E2E_REQUIRE_TOOLS") == "1")
            Assert.Fail(message);

        Skip.If(true, message);
    }

    private static string? Probe(string fileName, params string[] arguments)
    {
        try
        {
            using var process = ManagedProcess.Start(fileName, arguments);

            if (!process.WaitForExit(TimeSpan.FromSeconds(20)) || process.ExitCode != 0)
                return null;

            return process.StandardOutput.Trim();
        }
        catch (Exception)
        {
            return null;
        }
    }
}
