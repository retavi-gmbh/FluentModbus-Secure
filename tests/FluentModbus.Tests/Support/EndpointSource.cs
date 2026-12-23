using System.Net;

namespace FluentModbus.Tests;

public static class EndpointSource
{
    // Two test runs on one machine (for example in two work trees) must not use the same ports.
    private static int _current =
        int.TryParse(Environment.GetEnvironmentVariable("FLUENTMODBUS_TEST_PORT_BASE"), out var portBase) && portBase is > 1024 and < 60000
            ? portBase
            : 10000;
    private static object _lock = new object();

    public static IPEndPoint GetNext()
    {
        lock (_lock)
        {
            if (_current == 65535)
            {
                throw new NotSupportedException("There are no more free ports available.");
            }

            return new IPEndPoint(IPAddress.Loopback, _current++);
        }
    }
}