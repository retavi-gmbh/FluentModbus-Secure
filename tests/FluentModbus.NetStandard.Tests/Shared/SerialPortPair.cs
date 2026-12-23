using System.Collections.Concurrent;

namespace FluentModbus.NetStandard.Tests;

/// <summary>
/// Two serial ports that are connected to each other: what one writes, the other reads.
/// </summary>
internal sealed class SerialPortPair
{
    public SerialPortPair()
    {
        var aToB = new BlockingCollection<byte[]>();
        var bToA = new BlockingCollection<byte[]>();

        A = new End("pair A", incoming: bToA, outgoing: aToB);
        B = new End("pair B", incoming: aToB, outgoing: bToA);
    }

    public IModbusRtuSerialPort A { get; }

    public IModbusRtuSerialPort B { get; }

    private sealed class End : IModbusRtuSerialPort
    {
        private readonly BlockingCollection<byte[]> _incoming;
        private readonly BlockingCollection<byte[]> _outgoing;

        public End(string portName, BlockingCollection<byte[]> incoming, BlockingCollection<byte[]> outgoing)
        {
            PortName = portName;
            _incoming = incoming;
            _outgoing = outgoing;
        }

        public string PortName { get; }

        public bool IsOpen { get; private set; }

        public void Open() => IsOpen = true;

        public void Close() => IsOpen = false;

        public int Read(byte[] buffer, int offset, int count)
        {
            if (!_incoming.TryTake(out var data, TimeSpan.FromSeconds(10)))
                throw new TimeoutException();

            Buffer.BlockCopy(data, 0, buffer, offset, data.Length);

            return data.Length;
        }

        public Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken token)
        {
            return Task.Run(() =>
            {
                var data = _incoming.Take(token);
                Buffer.BlockCopy(data, 0, buffer, offset, data.Length);

                return data.Length;
            }, token);
        }

        public void Write(byte[] buffer, int offset, int count)
        {
            _outgoing.Add(buffer.AsSpan(offset, count).ToArray());
        }

        public Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken token)
        {
            Write(buffer, offset, count);

            return Task.CompletedTask;
        }
    }
}
