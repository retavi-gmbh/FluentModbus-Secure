using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;

namespace FluentModbus.Tests;

/// <summary>Collects log entries so that a test can assert on them.</summary>
internal sealed class RecordingLogger : ILogger
{
    public sealed record Entry(LogLevel Level, EventId EventId, string Message, Exception? Exception);

    private readonly ConcurrentQueue<Entry> _entries = new();

    public IReadOnlyList<Entry> Entries => _entries.ToArray();

    public IReadOnlyList<Entry> OfEvent(EventId eventId) => _entries.Where(entry => entry.EventId.Id == eventId.Id).ToArray();

    /// <summary>Waits until an entry with the given event exists and returns the entries of that event.</summary>
    public IReadOnlyList<Entry> WaitFor(EventId eventId, int count = 1, int timeoutMilliseconds = 5000)
    {
        var stopwatch = System.Diagnostics.Stopwatch.StartNew();

        while (OfEvent(eventId).Count < count && stopwatch.ElapsedMilliseconds < timeoutMilliseconds)
            Thread.Sleep(20);

        return OfEvent(eventId);
    }

    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        => _entries.Enqueue(new Entry(logLevel, eventId, formatter(state, exception), exception));
}
