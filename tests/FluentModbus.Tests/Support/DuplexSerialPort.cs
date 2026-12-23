using System.Collections.Concurrent;

namespace FluentModbus.Tests;

/// <summary>
/// A serial port for tests with separate directions: what the test sends is read by the server,
/// and what the server writes is collected for the test.
/// </summary>
internal sealed class DuplexSerialPort : IModbusRtuSerialPort
{
    private readonly BlockingCollection<byte[]> _toServer = new();
    private readonly BlockingCollection<byte[]> _fromServer = new();

    public string PortName => "duplex test port";

    public bool IsOpen { get; private set; }

    public void Open() => IsOpen = true;

    public void Close() => IsOpen = false;

    /// <summary>Called by the test: delivers a frame to the server.</summary>
    public void Send(byte[] frame) => _toServer.Add(frame);

    /// <summary>Called by the test: the next read of the server ends with a timeout.</summary>
    public void SendReadTimeout() => _toServer.Add(Array.Empty<byte>());

    /// <summary>Called by the test: the next write of the server fails like a write timeout.</summary>
    public volatile bool FailNextWrite;

    /// <summary>Called by the test: returns the next frame the server wrote, or <see langword="null"/>.</summary>
    public byte[]? Receive(TimeSpan timeout) => _fromServer.TryTake(out var frame, timeout) ? frame : null;

    public int Read(byte[] buffer, int offset, int count)
    {
        var frame = _toServer.Take();
        Buffer.BlockCopy(frame, 0, buffer, offset, frame.Length);

        return frame.Length;
    }

    public Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken token)
    {
        return Task.Run(() =>
        {
            var frame = _toServer.Take(token);

            if (frame.Length == 0)
                throw new TimeoutException();

            Buffer.BlockCopy(frame, 0, buffer, offset, frame.Length);

            return frame.Length;
        }, token);
    }

    public void Write(byte[] buffer, int offset, int count)
    {
        if (FailNextWrite)
        {
            FailNextWrite = false;
            throw new TimeoutException();
        }

        _fromServer.Add(buffer.AsSpan(offset, count).ToArray());
    }

    public Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken token)
    {
        Write(buffer, offset, count);
        return Task.CompletedTask;
    }
}
