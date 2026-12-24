using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

#if !NETSTANDARD2_0
using System.Diagnostics.CodeAnalysis;
#endif

namespace FluentModbus;

internal static class ModbusUtils
{
#if NETSTANDARD2_0
    public static bool TryParseEndpoint(ReadOnlySpan<char> value, out IPEndPoint? result, ushort defaultPort = 502)
#endif
#if !NETSTANDARD2_0
    public static bool TryParseEndpoint(ReadOnlySpan<char> value, [NotNullWhen(true)] out IPEndPoint? result, ushort defaultPort = 502)
#endif
    {
        var addressLength = value.Length;
        var lastColonPos = value.LastIndexOf(':');

        if (lastColonPos > 0)
        {
            if (value[lastColonPos - 1] == ']')
                addressLength = lastColonPos;

            else if (value[..lastColonPos].LastIndexOf(':') == -1)
                addressLength = lastColonPos;
        }

        if (IPAddress.TryParse(value[..addressLength].ToString(), out var address))
        {
            var port = (uint)defaultPort;

            if (addressLength == value.Length ||
                (uint.TryParse(value[(addressLength + 1)..].ToString(), NumberStyles.None, CultureInfo.InvariantCulture, out port) && port <= 65535))

            {
                result = new IPEndPoint(address, (int)port);
                return true;
            }
        }

        result = default;

        return false;
    }

    // Connects within the timeout. A failure is reported as what it is (a SocketException), not
    // wrapped into the AggregateException of the task that is waited for, and a connection attempt
    // that takes too long as a TimeoutException.
    public static void Connect(TcpClient tcpClient, IPEndPoint remoteEndpoint, int timeout)
    {
        var connectTask = tcpClient.ConnectAsync(remoteEndpoint.Address, remoteEndpoint.Port);
        bool isCompleted;

        try
        {
            isCompleted = connectTask.Wait(timeout);
        }
        catch (AggregateException ex) when (ex.InnerExceptions.Count == 1)
        {
            ExceptionDispatchInfo.Capture(ex.InnerExceptions[0]).Throw();
            throw;
        }

        if (!isCompleted)
        {
            // the attempt is given up; how it ends is of no interest any more
            _ = connectTask.ContinueWith(
                task => _ = task.Exception,
                CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);

            throw new TimeoutException(ErrorMessage.ModbusClient_TcpConnectTimeout);
        }
    }

    public static ushort CalculateCRC(Memory<byte> buffer)
    {
        return CalculateCRC((ReadOnlySpan<byte>)buffer.Span);
    }

    // An array converts to Memory<byte> and to ReadOnlySpan<byte> alike; before C# 14 the
    // compiler cannot choose between the two without this overload.
    public static ushort CalculateCRC(byte[] buffer)
    {
        return CalculateCRC((ReadOnlySpan<byte>)buffer);
    }

    public static ushort CalculateCRC(ReadOnlySpan<byte> span)
    {
        ushort crc = 0xFFFF;

        foreach (var value in span)
        {
            crc ^= value;

            for (int i = 0; i < 8; i++)
            {
                if ((crc & 0x0001) != 0)
                {
                    crc >>= 1;
                    crc ^= 0xA001;
                }
                else
                {
                    crc >>= 1;
                }
            }
        }

        return crc;
    }

    // The longest frame on a serial line: unit identifier, PDU of up to 253 bytes and CRC.
    public const int MaxRtuFrameLength = 256;

    public static bool HasValidCrc(ReadOnlySpan<byte> frame)
    {
        if (frame.Length < 4 || frame.Length > MaxRtuFrameLength)
            return false;

        var crc = CalculateCRC(frame.Slice(0, frame.Length - 2));

        return frame[frame.Length - 2] == (byte)crc && frame[frame.Length - 1] == (byte)(crc >> 8);
    }

    // The length of the request frame that starts at the beginning of 'data', taken from its
    // function code: a positive length, 0 if more bytes are needed to tell, and -1 if the
    // bytes are not the start of a request this server knows the length of.
    private static int GetRequestFrameLength(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2)
            return 0;

        int quantity;
        int byteCount;

        switch ((ModbusFunctionCode)data[1])
        {
            // unit identifier, function code, two fields of two bytes, CRC
            case ModbusFunctionCode.ReadCoils:
            case ModbusFunctionCode.ReadDiscreteInputs:
            case ModbusFunctionCode.ReadHoldingRegisters:
            case ModbusFunctionCode.ReadInputRegisters:
            case ModbusFunctionCode.WriteSingleCoil:
            case ModbusFunctionCode.WriteSingleRegister:
                return 8;

            // The byte count says how long the frame is. It must fit the quantity: otherwise
            // these bytes are something else (the response of another device, for example),
            // and a byte count taken from it would make the server wait for a frame that
            // never ends.
            case ModbusFunctionCode.WriteMultipleCoils:
                if (data.Length < 7)
                    return 0;

                quantity = data[4] << 8 | data[5];
                byteCount = data[6];

                return quantity >= 1 && quantity <= 0x7B0 && byteCount == (quantity + 7) / 8 ? 9 + byteCount : -1;

            case ModbusFunctionCode.WriteMultipleRegisters:
                if (data.Length < 7)
                    return 0;

                quantity = data[4] << 8 | data[5];
                byteCount = data[6];

                return quantity >= 1 && quantity <= 0x7B && byteCount == quantity * 2 ? 9 + byteCount : -1;

            case ModbusFunctionCode.ReadWriteMultipleRegisters:
                if (data.Length < 11)
                    return 0;

                quantity = data[8] << 8 | data[9];
                byteCount = data[10];

                return quantity >= 1 && quantity <= 0x79 && byteCount == quantity * 2 ? 13 + byteCount : -1;

            default:
                return -1;
        }
    }

    /// <summary>
    /// Looks for a request frame in what a serial line has delivered. A frame on a serial line has
    /// no length field, and the silence that separates two frames is not visible through a serial
    /// port. The frame is therefore recognized by the length its function code implies and by its
    /// CRC; bytes that cannot be the start of a frame (noise, the responses of other devices on
    /// the line) are skipped one by one until a frame is found again.
    /// </summary>
    /// <param name="data">The received bytes.</param>
    /// <param name="start">The number of bytes at the beginning of <paramref name="data"/> that belong to no frame and are to be dropped.</param>
    /// <param name="length">The length of the frame that starts at <paramref name="start"/>.</param>
    /// <returns><see langword="true"/> if a frame was found; <see langword="false"/> if more data is needed.</returns>
    public static bool TryFindRequestFrame(ReadOnlySpan<byte> data, out int start, out int length)
    {
        for (start = 0; ; start++)
        {
            var rest = data.Slice(start);

            // too short for a frame: unit identifier, function code and CRC
            if (rest.Length < 4)
                break;

            var expectedLength = GetRequestFrameLength(rest);

            if (expectedLength > 0 && rest.Length >= expectedLength && HasValidCrc(rest.Slice(0, expectedLength)))
            {
                length = expectedLength;
                return true;
            }

            // the start of a request that is not complete yet
            if (expectedLength == 0 || (expectedLength > 0 && rest.Length < expectedLength))
                break;

            // Something with a valid CRC that is not a request of the expected length: a request
            // with another function code or a malformed one (both are answered with an exception
            // response), or a frame that is not meant for this server.
            if (HasValidCrc(rest))
            {
                length = rest.Length;
                return true;
            }
        }

        length = 0;

        return false;
    }

    public static bool DetectResponseFrame(byte unitIdentifier, Memory<byte> frame)
    {
        // 

        /* Response frame for read methods (0x01, 0x02, 0x03, 0x04, 0x17) (min. 6 bytes)
         * 00 Unit Identifier
         * 01 Function Code
         * 02 Byte count
         * 03 Minimum of 1 byte
         * 04 CRC Byte 1
         * 05 CRC Byte 2
         */

        /* Response frame for write methods (0x05, 0x06, 0x0F, 0x10) (8 bytes)
         * 00 Unit Identifier
         * 01 Function Code
         * 02 Address
         * 03 Address
         * 04 Value
         * 05 Value
         * 06 CRC Byte 1
         * 07 CRC Byte 2
         */

        /* Error response frame (5 bytes)
         * 00 Unit Identifier
         * 01 Function Code + 0x80
         * 02 Exception Code
         * 03 CRC Byte 1
         * 04 CRC Byte 2
         */

        var span = frame.Span;

        // absolute minimum frame size
        if (span.Length < 5)
            return false;

        // 255 means "skip unit identifier check"
        if (unitIdentifier != 255)
        {
            var newUnitIdentifier = span[0];

            if (newUnitIdentifier != unitIdentifier)
                return false;
        }

        // Byte count check
        if (span[1] < 0x80)
        {
            switch (span[1])
            {
                // Read methods
                case 0x01:
                case 0x02:
                case 0x03:
                case 0x04:
                case 0x17:

                    if (span.Length < span[2] + 5)
                        return false;

                    break;

                // Write methods
                case 0x05:
                case 0x06:
                case 0x0F:
                case 0x10:

                    if (span.Length < 8)
                        return false;

                    break;
            }
        }

        // Error (only for completeness, length >= 5 has already been checked above)
        else
        {
            if (span.Length < 5)
                return false;
        }

        // CRC check
        var crcBytes = span.Slice(span.Length - 2, 2);
        var actualCRC = unchecked((ushort)((crcBytes[1] << 8) + crcBytes[0]));
        var expectedCRC = CalculateCRC(frame[..^2]);

        if (actualCRC != expectedCRC)
            return false;

        return true;
    }

    public static short SwitchEndianness(short value)
    {
        var bytes = BitConverter.GetBytes(value);
        return (short)((bytes[0] << 8) + bytes[1]);
    }

    public static ushort SwitchEndianness(ushort value)
    {
        var bytes = BitConverter.GetBytes(value);
        return (ushort)((bytes[0] << 8) + bytes[1]);
    }

    public static T SwitchEndianness<T>(T value) where T : unmanaged
    {
        Span<T> data = stackalloc T[] { value };
        SwitchEndianness(data);

        return data[0];
    }

    public static T ConvertBetweenLittleEndianAndMidLittleEndian<T>(T value) where T : unmanaged
    {
        // from DCBA to CDAB

        if (Unsafe.SizeOf<T>() == 4)
        {
            Span<T> data = stackalloc T[] { value, default };

            var dataset_bytes = MemoryMarshal.Cast<T, byte>(data);
            var offset = 4;

            dataset_bytes[offset + 0] = dataset_bytes[1];
            dataset_bytes[offset + 1] = dataset_bytes[0];
            dataset_bytes[offset + 2] = dataset_bytes[3];
            dataset_bytes[offset + 3] = dataset_bytes[2];

            return data[1];
        }
        else
        {
            throw new Exception($"Type {value.GetType().Name} cannot be represented as mid-little-endian.");
        }
    }

    public static void SwitchEndianness<T>(Memory<T> dataset) where T : unmanaged
    {
        SwitchEndianness(dataset.Span);
    }

    public static void SwitchEndianness<T>(Span<T> dataset) where T : unmanaged
    {
        // the size in memory: Marshal.SizeOf differs from it for bool and char and is not defined for an enumeration
        var size = Unsafe.SizeOf<T>();
        var dataset_bytes = MemoryMarshal.Cast<T, byte>(dataset);

        for (int i = 0; i < dataset_bytes.Length; i += size)
        {
            for (int j = 0; j < size / 2; j++)
            {
                var i1 = i + j;
                var i2 = i - j + size - 1;

                (dataset_bytes[i2], dataset_bytes[i1]) = (dataset_bytes[i1], dataset_bytes[i2]);
            }
        }
    }
}