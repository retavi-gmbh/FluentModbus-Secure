using System.Diagnostics;
using System.Text;
using Microsoft.Extensions.Logging;

namespace FluentModbus;

/// <summary>
/// Text that comes from a peer (for example the subject of a certificate) on its way into a log
/// entry.
/// </summary>
internal static class LogText
{
    // long enough for any reasonable distinguished name; a certificate can carry much more
    private const int MaxLength = 256;

    /// <summary>
    /// Makes control characters visible and limits the length. Without this a peer could put line
    /// breaks or terminal escape sequences into its certificate and with that forge log entries.
    /// </summary>
    public static string Sanitize(string? text, int maxLength = MaxLength)
    {
        if (text is null)
            return string.Empty;

        var length = Math.Min(text.Length, maxLength);
        StringBuilder? builder = null;

        for (var i = 0; i < length; i++)
        {
            var character = text[i];

            if (IsUnsafe(character))
            {
                builder ??= new StringBuilder(text, 0, i, length + 16);
                builder.Append("\\u").Append(((int)character).ToString("X4"));
            }
            else
            {
                builder?.Append(character);
            }
        }

        if (text.Length > maxLength)
        {
            builder ??= new StringBuilder(text, 0, maxLength, maxLength + 16);
            builder.Append("...");
        }

        return builder?.ToString() ?? text;
    }

    private static bool IsUnsafe(char character)
    {
        return
            char.IsControl(character) ||
            // line and paragraph separator
            character == '\u2028' || character == '\u2029' ||
            // characters that change the direction of the text and with that what a reader sees
            character == '\u200E' || character == '\u200F' ||
            (character >= '\u202A' && character <= '\u202E') ||
            (character >= '\u2066' && character <= '\u2069');
    }

    /// <summary>The messages of the exception and its causes, in one line.</summary>
    public static string Describe(Exception exception)
    {
        var description = new StringBuilder(exception.Message);

        for (var inner = exception.InnerException; inner is not null; inner = inner.InnerException)
            description.Append(" <- ").Append(inner.Message);

        return Sanitize(description.ToString().Replace('\r', ' ').Replace('\n', ' '), maxLength: 1024);
    }
}

/// <summary>
/// Limits how many log entries of one kind are written in a period of time. Entries that a peer
/// can cause without proving anything (a failed handshake, a rejected connection) must not be
/// available to it in any number.
/// </summary>
internal sealed class LogRateLimiter
{
    private readonly int _burst;
    private readonly long _periodTicks;
    private readonly object _lock = new();

    private long _periodStart;
    private int _used;
    private long _suppressed;

    public LogRateLimiter(int burst, TimeSpan period)
    {
        _burst = burst;
        _periodTicks = (long)(period.TotalSeconds * Stopwatch.Frequency);
        _periodStart = Stopwatch.GetTimestamp() - _periodTicks;
    }

    /// <summary>
    /// Returns whether an entry may be written now.
    /// </summary>
    /// <param name="suppressed">The number of entries that were not written since the last one that was.</param>
    public bool TryAcquire(out long suppressed)
    {
        lock (_lock)
        {
            var now = Stopwatch.GetTimestamp();

            if (now - _periodStart >= _periodTicks)
            {
                _periodStart = now;
                _used = 0;
            }

            if (_used < _burst)
            {
                _used++;
                suppressed = _suppressed;
                _suppressed = 0;

                return true;
            }

            _suppressed++;
            suppressed = 0;

            return false;
        }
    }
}

/// <summary>
/// Passes log entries on and keeps exceptions of the logger away from the server: a logger that
/// throws must neither end a loop of the server nor skip the clean-up that follows an entry.
/// </summary>
internal sealed class GuardedLogger : ILogger
{
    private sealed class NoScope : IDisposable
    {
        public static readonly NoScope Instance = new();

        public void Dispose()
        {
        }
    }

    private readonly ILogger _logger;

    public GuardedLogger(ILogger logger)
    {
        _logger = logger;
    }

#pragma warning disable CS8633, CS8714, CS8766, CS8767 // the nullability of ILogger differs between the versions of the package
    public IDisposable BeginScope<TState>(TState state)
    {
        try
        {
            return _logger.BeginScope(state) ?? NoScope.Instance;
        }
        catch (Exception)
        {
            return NoScope.Instance;
        }
    }
#pragma warning restore CS8633, CS8766, CS8767

    public bool IsEnabled(LogLevel logLevel)
    {
        try
        {
            return _logger.IsEnabled(logLevel);
        }
        catch (Exception)
        {
            return false;
        }
    }

    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
    {
        try
        {
            _logger.Log(logLevel, eventId, state, exception, formatter);
        }
        catch (Exception)
        {
            // there is no place left to report this
        }
    }
}
