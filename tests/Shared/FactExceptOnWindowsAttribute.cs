using Xunit;

namespace FluentModbus.Tests;

/// <summary>A test that cannot make its point on Windows; there it is reported as skipped, with the reason.</summary>
internal sealed class FactExceptOnWindowsAttribute : FactAttribute
{
    public FactExceptOnWindowsAttribute(string reason)
    {
        if (OperatingSystem.IsWindows())
            Skip = reason;
    }
}
