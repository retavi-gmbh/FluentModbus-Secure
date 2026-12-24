using System.Collections;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace FluentModbus;

/// <summary>
/// A base class for Modbus client implementations.
/// </summary>
public abstract partial class ModbusClient
{
    #region Properties

    /// <summary>
    /// Gets the connection status of the underlying client.
    /// </summary>
    public abstract bool IsConnected { get; }
    
    protected private bool SwapBytes { get; set; }

    #endregion

    #region Methods

    /// <summary>
    /// Sends the requested modbus message and waits for the response.
    /// </summary>
    /// <param name="unitIdentifier">The unit identifier.</param>
    /// <param name="functionCode">The function code.</param>
    /// <param name="extendFrame">An action to be called to extend the prepared Modbus frame with function code specific data.</param>
    protected abstract Span<byte> TransceiveFrame(byte unitIdentifier, ModbusFunctionCode functionCode, Action<ExtendedBinaryWriter> extendFrame);

    internal void ProcessError(ModbusFunctionCode functionCode, ModbusExceptionCode exceptionCode)
    {
        switch (exceptionCode)
        {
            case ModbusExceptionCode.IllegalFunction:
                throw new ModbusException(exceptionCode, ErrorMessage.ModbusClient_0x01_IllegalFunction);

            case ModbusExceptionCode.IllegalDataAddress:
                throw new ModbusException(exceptionCode, ErrorMessage.ModbusClient_0x02_IllegalDataAddress);

            case ModbusExceptionCode.IllegalDataValue:

                switch (functionCode)
                {
                    case ModbusFunctionCode.WriteMultipleRegisters:
                        throw new ModbusException(exceptionCode, ErrorMessage.ModbusClient_0x03_IllegalDataValue_0x7B);

                    case ModbusFunctionCode.ReadHoldingRegisters:
                    case ModbusFunctionCode.ReadInputRegisters:
                        throw new ModbusException(exceptionCode, ErrorMessage.ModbusClient_0x03_IllegalDataValue_0x7D);

                    case ModbusFunctionCode.ReadCoils:
                    case ModbusFunctionCode.ReadDiscreteInputs:
                        throw new ModbusException(exceptionCode, ErrorMessage.ModbusClient_0x03_IllegalDataValue_0x7D0);

                    default:
                        throw new ModbusException(exceptionCode, ErrorMessage.ModbusClient_0x03_IllegalDataValue);
                }

            case ModbusExceptionCode.ServerDeviceFailure:
                throw new ModbusException(exceptionCode, ErrorMessage.ModbusClient_0x04_ServerDeviceFailure);

            case ModbusExceptionCode.Acknowledge:
                throw new ModbusException(exceptionCode, ErrorMessage.ModbusClient_0x05_Acknowledge);

            case ModbusExceptionCode.ServerDeviceBusy:
                throw new ModbusException(exceptionCode, ErrorMessage.ModbusClient_0x06_ServerDeviceBusy);

            case ModbusExceptionCode.MemoryParityError:
                throw new ModbusException(exceptionCode, ErrorMessage.ModbusClient_0x08_MemoryParityError);

            case ModbusExceptionCode.GatewayPathUnavailable:
                throw new ModbusException(exceptionCode, ErrorMessage.ModbusClient_0x0A_GatewayPathUnavailable);

            case ModbusExceptionCode.GatewayTargetDeviceFailedToRespond:
                throw new ModbusException(exceptionCode, ErrorMessage.ModbusClient_0x0B_GatewayTargetDeviceFailedToRespond);

            default:
                throw new ModbusException(exceptionCode, string.Format(ErrorMessage.ModbusClient_Unknown_Error, (int)exceptionCode));
        }
    }

    // Called before a response is rejected because it does not match the request. A client whose
    // connection cannot be used any longer after such a response closes it here.
    private protected virtual void OnResponseRejected()
    {
        //
    }

    private void RejectResponse(string message)
    {
        OnResponseRejected();

        throw new ModbusException(message);
    }

    // The response to a read request consists of the function code, the byte count and exactly
    // the data that was requested.
    private void ValidateReadResponse(ReadOnlySpan<byte> response, int expectedByteCount)
    {
        if (response.Length < 2)
            RejectResponse(ModbusClientErrorMessage.InvalidReadResponseLength);

        if (response[1] != expectedByteCount || response.Length - 2 != expectedByteCount)
            RejectResponse(string.Format(ModbusClientErrorMessage.InvalidReadResponse, expectedByteCount, response[1], response.Length - 2));
    }

    private void ValidateReadResponse(Memory<byte> response, int expectedByteCount)
    {
        ValidateReadResponse(response.Span, expectedByteCount);
    }

    // The response to a write request consists of the function code and an echo of the request:
    // the address and the value (single write) or the quantity (multiple write).
    private void ValidateWriteResponse(ReadOnlySpan<byte> response, byte unitIdentifier, ushort address, ushort valueOrQuantity)
    {
        // a broadcast on a serial line is not answered
        if (unitIdentifier == 0 && response.Length == 0)
            return;

        if (response.Length != 5 ||
            response[1] != (byte)(address >> 8) || response[2] != (byte)address ||
            response[3] != (byte)(valueOrQuantity >> 8) || response[4] != (byte)valueOrQuantity)
            RejectResponse(ModbusClientErrorMessage.InvalidWriteResponse);
    }

    private void ValidateWriteResponse(Memory<byte> response, byte unitIdentifier, ushort address, ushort valueOrQuantity)
    {
        ValidateWriteResponse(response.Span, unitIdentifier, address, valueOrQuantity);
    }

    // The limits of the Modbus application protocol (V1.1b3): a PDU has at most 253 bytes.
    private const int MaxReadRegisters = 125;
    private const int MaxWriteRegisters = 123;
    private const int MaxReadWriteRegisters = 121;
    private const int MaxReadBits = 2000;
    private const int MaxWriteBits = 1968;

    // The number of registers that hold 'count' values of type T. The size of T is its size in
    // memory, which is what the bytes of a response are reinterpreted as (Marshal.SizeOf differs
    // from it for bool and char and is not defined for an enumeration).
    private ushort ConvertSize<T>(int count)
    {
        var size = (long)count * Unsafe.SizeOf<T>();

        if (count <= 0 || size % 2 != 0)
            throw new ArgumentOutOfRangeException(nameof(count), count, ErrorMessage.ModbusClient_QuantityMustBePositiveInteger);

        // more than a request can carry anyway; the limit of the function code is checked where the frame is built
        if (size / 2 > ushort.MaxValue)
            throw new ArgumentOutOfRangeException(nameof(count), count, string.Format(ModbusClientErrorMessage.QuantityOutOfRange, MaxReadRegisters));

        return (ushort)(size / 2);
    }

    // A request is checked before it is sent: a quantity that does not fit into its field of the
    // frame would be cut off there, and the request would ask for something else than the caller did.
    private static void CheckQuantity(int quantity, int maximum, string parameterName)
    {
        if (quantity < 1 || quantity > maximum)
            throw new ArgumentOutOfRangeException(parameterName, quantity, string.Format(ModbusClientErrorMessage.QuantityOutOfRange, maximum));
    }

    // The bytes of the values as they are sent. The values of the caller are left as they are.
    private byte[] GetBytes<T>(T[] dataset) where T : unmanaged
    {
        var bytes = MemoryMarshal.AsBytes(dataset.AsSpan()).ToArray();

        if (SwapBytes)
            ModbusUtils.SwitchEndianness<T>(MemoryMarshal.Cast<byte, T>(bytes.AsSpan()));

        return bytes;
    }

    private byte ConvertUnitIdentifier(int unitIdentifier)
    {
        if (!(0 <= unitIdentifier && unitIdentifier <= byte.MaxValue))
            throw new ArgumentOutOfRangeException(nameof(unitIdentifier), unitIdentifier, ErrorMessage.ModbusClient_InvalidUnitIdentifier);

        return (byte)unitIdentifier;
    }

    private ushort ConvertUshort(int value, string parameterName)
    {
        if (!(0 <= value && value <= ushort.MaxValue))
            throw new ArgumentOutOfRangeException(parameterName, value, ErrorMessage.Modbus_InvalidValueUShort);

        return (ushort)value;
    }

    #endregion

    // class 0

    /// <summary>
    /// Reads the specified number of values of type <typeparamref name="T"/> from the holding registers.
    /// </summary>
    /// <typeparam name="T">Determines the type of the returned data.</typeparam>
    /// <param name="unitIdentifier">The unit identifier is used to communicate via devices such as bridges, routers and gateways that use a single IP address to support multiple independent Modbus end units. Thus, the unit identifier is the address of a remote slave connected on a serial line or on other buses. Use the default values 0x00 or 0xFF when communicating to a Modbus server that is directly connected to a TCP/IP network.</param>
    /// <param name="startingAddress">The holding register start address for the read operation.</param>
    /// <param name="count">The number of elements of type <typeparamref name="T"/> to read.</param>
    public Span<T> ReadHoldingRegisters<T>(int unitIdentifier, int startingAddress, int count) where T : unmanaged
    {
        var unitIdentifier_converted = ConvertUnitIdentifier(unitIdentifier);
        var startingAddress_converted = ConvertUshort(startingAddress, nameof(startingAddress));

        var dataset = MemoryMarshal.Cast<byte, T>(
            ReadHoldingRegisters(unitIdentifier_converted, startingAddress_converted, ConvertSize<T>(count)));

        if (SwapBytes)
            ModbusUtils.SwitchEndianness(dataset);

        return dataset;
    }

    /// <summary>
    /// Low level API. Use the generic version of this method for easier access. Reads the specified number of values as byte array from the holding registers.
    /// </summary>
    /// <param name="unitIdentifier">The unit identifier is used to communicate via devices such as bridges, routers and gateways that use a single IP address to support multiple independent Modbus end units. Thus, the unit identifier is the address of a remote slave connected on a serial line or on other buses. Use the default values 0x00 or 0xFF when communicating to a Modbus server that is directly connected to a TCP/IP network.</param>
    /// <param name="startingAddress">The holding register start address for the read operation.</param>
    /// <param name="quantity">The number of holding registers (16 bit per register) to read.</param>
    public Span<byte> ReadHoldingRegisters(byte unitIdentifier, ushort startingAddress, ushort quantity)
    {
        CheckQuantity(quantity, MaxReadRegisters, nameof(quantity));

        var buffer = TransceiveFrame(unitIdentifier, ModbusFunctionCode.ReadHoldingRegisters, writer =>
        {
            writer.Write((byte)ModbusFunctionCode.ReadHoldingRegisters);              // 07     Function Code
            
            if (BitConverter.IsLittleEndian)
            {
                writer.WriteReverse(startingAddress);                                 // 08-09  Starting Address
                writer.WriteReverse(quantity);                                        // 10-11  Quantity of Input Registers
            }
            else
            {
                writer.Write(startingAddress);                                        // 08-09  Starting Address
                writer.Write(quantity);                                               // 10-11  Quantity of Input Registers
            }
        });

        ValidateReadResponse(buffer, expectedByteCount: quantity * 2);

        return buffer.Slice(2);
    }

    /// <summary>
    /// Writes the provided array of type <typeparamref name="T"/> to the holding registers.
    /// </summary>
    /// <typeparam name="T">Determines the type of the provided data.</typeparam>
    /// <param name="unitIdentifier">The unit identifier is used to communicate via devices such as bridges, routers and gateways that use a single IP address to support multiple independent Modbus end units. Thus, the unit identifier is the address of a remote slave connected on a serial line or on other buses. Use the default values 0x00 or 0xFF when communicating to a Modbus server that is directly connected to a TCP/IP network.</param>
    /// <param name="startingAddress">The holding register start address for the write operation.</param>
    /// <param name="dataset">The data of type <typeparamref name="T"/> to write to the server.</param>
    public void WriteMultipleRegisters<T>(int unitIdentifier, int startingAddress, T[] dataset) where T : unmanaged
    {
        var unitIdentifier_converted = ConvertUnitIdentifier(unitIdentifier);
        var startingAddress_converted = ConvertUshort(startingAddress, nameof(startingAddress));

        WriteMultipleRegisters(unitIdentifier_converted, startingAddress_converted, GetBytes(dataset));
    }

    /// <summary>
    /// Low level API. Use the generic version of this method for easier access. Writes the provided byte array to the holding registers.
    /// </summary>
    /// <param name="unitIdentifier">The unit identifier is used to communicate via devices such as bridges, routers and gateways that use a single IP address to support multiple independent Modbus end units. Thus, the unit identifier is the address of a remote slave connected on a serial line or on other buses. Use the default values 0x00 or 0xFF when communicating to a Modbus server that is directly connected to a TCP/IP network.</param>
    /// <param name="startingAddress">The holding register start address for the write operation.</param>
    /// <param name="dataset">The byte array to write to the server. A minimum of two bytes is required.</param>
    public void WriteMultipleRegisters(byte unitIdentifier, ushort startingAddress, byte[] dataset)
    {
        if (dataset.Length < 2 || dataset.Length % 2 != 0)
            throw new ArgumentOutOfRangeException(nameof(dataset), ErrorMessage.ModbusClient_ArrayLengthMustBeGreaterThanTwoAndEven);

        var quantity = dataset.Length / 2;

        CheckQuantity(quantity, MaxWriteRegisters, nameof(dataset));

        var buffer = TransceiveFrame(unitIdentifier, ModbusFunctionCode.WriteMultipleRegisters, writer =>
        {
            writer.Write((byte)ModbusFunctionCode.WriteMultipleRegisters);            // 07     Function Code

            if (BitConverter.IsLittleEndian)
            {
                writer.WriteReverse(startingAddress);                                 // 08-09  Starting Address
                writer.WriteReverse((ushort)quantity);                                // 10-11  Quantity of Registers
            }

            else
            {
                writer.Write(startingAddress);                                        // 08-09  Starting Address
                writer.Write((ushort)quantity);                                       // 10-11  Quantity of Registers
            }

            writer.Write((byte)(quantity * 2));                                       // 12     Byte Count = Quantity of Registers * 2

            writer.Write(dataset, 0, dataset.Length);
        });

        ValidateWriteResponse(buffer, unitIdentifier, startingAddress, (ushort)quantity);
    }

    // class 1

    /// <summary>
    /// Reads the specified number of coils as byte array. Each bit of the returned array represents a single coil.
    /// </summary>
    /// <param name="unitIdentifier">The unit identifier is used to communicate via devices such as bridges, routers and gateways that use a single IP address to support multiple independent Modbus end units. Thus, the unit identifier is the address of a remote slave connected on a serial line or on other buses. Use the default values 0x00 or 0xFF when communicating to a Modbus server that is directly connected to a TCP/IP network.</param>
    /// <param name="startingAddress">The coil start address for the read operation.</param>
    /// <param name="quantity">The number of coils to read.</param>
    public Span<byte> ReadCoils(int unitIdentifier, int startingAddress, int quantity)
    {
        CheckQuantity(quantity, MaxReadBits, nameof(quantity));

        var unitIdentifier_converted = ConvertUnitIdentifier(unitIdentifier);
        var startingAddress_converted = ConvertUshort(startingAddress, nameof(startingAddress));
        var quantity_converted = ConvertUshort(quantity, nameof(quantity));

        var buffer = TransceiveFrame(unitIdentifier_converted, ModbusFunctionCode.ReadCoils, writer =>
        {
            writer.Write((byte)ModbusFunctionCode.ReadCoils);                         // 07     Function Code

            if (BitConverter.IsLittleEndian)
            {
                writer.WriteReverse(startingAddress_converted);                       // 08-09  Starting Address
                writer.WriteReverse(quantity_converted);                              // 10-11  Quantity of Coils
            }
            else
            {
                writer.Write(startingAddress_converted);                              // 08-09  Starting Address
                writer.Write(quantity_converted);                                     // 10-11  Quantity of Coils
            }
        });

        ValidateReadResponse(buffer, expectedByteCount: (quantity_converted + 7) / 8);

        return buffer.Slice(2);
    }

    /// <summary>
    /// Reads the specified number of discrete inputs as byte array. Each bit of the returned array represents a single discrete input.
    /// </summary>
    /// <param name="unitIdentifier">The unit identifier is used to communicate via devices such as bridges, routers and gateways that use a single IP address to support multiple independent Modbus end units. Thus, the unit identifier is the address of a remote slave connected on a serial line or on other buses. Use the default values 0x00 or 0xFF when communicating to a Modbus server that is directly connected to a TCP/IP network.</param>
    /// <param name="startingAddress">The discrete input start address for the read operation.</param>
    /// <param name="quantity">The number of discrete inputs to read.</param>
    public Span<byte> ReadDiscreteInputs(int unitIdentifier, int startingAddress, int quantity)
    {
        CheckQuantity(quantity, MaxReadBits, nameof(quantity));

        var unitIdentifier_converted = ConvertUnitIdentifier(unitIdentifier);
        var startingAddress_converted = ConvertUshort(startingAddress, nameof(startingAddress));
        var quantity_converted = ConvertUshort(quantity, nameof(quantity));

        var buffer = TransceiveFrame(unitIdentifier_converted, ModbusFunctionCode.ReadDiscreteInputs, writer =>
        {
            writer.Write((byte)ModbusFunctionCode.ReadDiscreteInputs);                // 07     Function Code

            if (BitConverter.IsLittleEndian)
            {
                writer.WriteReverse(startingAddress_converted);                       // 08-09  Starting Address
                writer.WriteReverse(quantity_converted);                              // 10-11  Quantity of Coils
            }
            else
            {
                writer.Write(startingAddress_converted);                              // 08-09  Starting Address
                writer.Write(quantity_converted);                                     // 10-11  Quantity of Coils
            }
        });

        ValidateReadResponse(buffer, expectedByteCount: (quantity_converted + 7) / 8);

        return buffer.Slice(2);
    }

    /// <summary>
    /// Reads the specified number of values of type <typeparamref name="T"/> from the input registers.
    /// </summary>
    /// <typeparam name="T">Determines the type of the returned data.</typeparam>
    /// <param name="unitIdentifier">The unit identifier is used to communicate via devices such as bridges, routers and gateways that use a single IP address to support multiple independent Modbus end units. Thus, the unit identifier is the address of a remote slave connected on a serial line or on other buses. Use the default values 0x00 or 0xFF when communicating to a Modbus server that is directly connected to a TCP/IP network.</param>
    /// <param name="startingAddress">The input register start address for the read operation.</param>
    /// <param name="count">The number of elements of type <typeparamref name="T"/> to read.</param>
    public Span<T> ReadInputRegisters<T>(int unitIdentifier, int startingAddress, int count) where T : unmanaged
    {
        var unitIdentifier_converted = ConvertUnitIdentifier(unitIdentifier);
        var startingAddress_converted = ConvertUshort(startingAddress, nameof(startingAddress));

        var dataset = MemoryMarshal.Cast<byte, T>(
            ReadInputRegisters(unitIdentifier_converted, startingAddress_converted, ConvertSize<T>(count)));

        if (SwapBytes)
            ModbusUtils.SwitchEndianness(dataset);

        return dataset;
    }

    /// <summary>
    /// Low level API. Use the generic version of this method for easier access. Reads the specified number of values as byte array from the input registers.
    /// </summary>
    /// <param name="unitIdentifier">The unit identifier is used to communicate via devices such as bridges, routers and gateways that use a single IP address to support multiple independent Modbus end units. Thus, the unit identifier is the address of a remote slave connected on a serial line or on other buses. Use the default values 0x00 or 0xFF when communicating to a Modbus server that is directly connected to a TCP/IP network.</param>
    /// <param name="startingAddress">The input register start address for the read operation.</param>
    /// <param name="quantity">The number of input registers (16 bit per register) to read.</param>
    public Span<byte> ReadInputRegisters(byte unitIdentifier, ushort startingAddress, ushort quantity)
    {
        CheckQuantity(quantity, MaxReadRegisters, nameof(quantity));

        var buffer = TransceiveFrame(unitIdentifier, ModbusFunctionCode.ReadInputRegisters, writer =>
        {
            writer.Write((byte)ModbusFunctionCode.ReadInputRegisters);                // 07     Function Code

            if (BitConverter.IsLittleEndian)
            {
                writer.WriteReverse(startingAddress);                                 // 08-09  Starting Address
                writer.WriteReverse(quantity);                                        // 10-11  Quantity of Input Registers
            }
            else
            {
                writer.Write(startingAddress);                                        // 08-09  Starting Address
                writer.Write(quantity);                                               // 10-11  Quantity of Input Registers
            }
        });

        ValidateReadResponse(buffer, expectedByteCount: quantity * 2);

        return buffer.Slice(2);
    }

    /// <summary>
    /// Writes the provided <paramref name="value"/> to the coil registers.
    /// </summary>
    /// <param name="unitIdentifier">The unit identifier is used to communicate via devices such as bridges, routers and gateways that use a single IP address to support multiple independent Modbus end units. Thus, the unit identifier is the address of a remote slave connected on a serial line or on other buses. Use the default values 0x00 or 0xFF when communicating to a Modbus server that is directly connected to a TCP/IP network.</param>
    /// <param name="registerAddress">The coil address for the write operation.</param>
    /// <param name="value">The value to write to the server.</param>
    public void WriteSingleCoil(int unitIdentifier, int registerAddress, bool value)
    {
        var unitIdentifier_converted = ConvertUnitIdentifier(unitIdentifier);
        var registerAddress_converted = ConvertUshort(registerAddress, nameof(registerAddress));

        var buffer = TransceiveFrame(unitIdentifier_converted, ModbusFunctionCode.WriteSingleCoil, writer =>
        {
            writer.Write((byte)ModbusFunctionCode.WriteSingleCoil);                   // 07     Function Code

            if (BitConverter.IsLittleEndian)
            {
                writer.WriteReverse(registerAddress_converted);                       // 08-09  Starting Address
                writer.WriteReverse((ushort)(value ? 0xFF00 : 0x0000));               // 10-11  Value
            }
            else
            {
                writer.Write(registerAddress_converted);                              // 08-09  Starting Address
                writer.Write((ushort)(value ? 0xFF00 : 0x0000));                      // 10-11  Value
            }
        });

        ValidateWriteResponse(buffer, unitIdentifier_converted, registerAddress_converted, (ushort)(value ? 0xFF00 : 0x0000));
    }

    /// <summary>
    /// Writes the provided <paramref name="value"/> to the holding registers.
    /// </summary>
    /// <param name="unitIdentifier">The unit identifier is used to communicate via devices such as bridges, routers and gateways that use a single IP address to support multiple independent Modbus end units. Thus, the unit identifier is the address of a remote slave connected on a serial line or on other buses. Use the default values 0x00 or 0xFF when communicating to a Modbus server that is directly connected to a TCP/IP network.</param>
    /// <param name="registerAddress">The holding register address for the write operation.</param>
    /// <param name="value">The value to write to the server.</param>
    public void WriteSingleRegister(int unitIdentifier, int registerAddress, short value)
    {
        var unitIdentifier_converted = ConvertUnitIdentifier(unitIdentifier);
        var registerAddress_converted = ConvertUshort(registerAddress, nameof(registerAddress));

        if (SwapBytes)
            value = ModbusUtils.SwitchEndianness(value);

        WriteSingleRegister(unitIdentifier_converted, registerAddress_converted, MemoryMarshal.Cast<short, byte>(new [] { value }).ToArray());
    }

    /// <summary>
    /// Writes the provided <paramref name="value"/> to the holding registers.
    /// </summary>
    /// <param name="unitIdentifier">The unit identifier is used to communicate via devices such as bridges, routers and gateways that use a single IP address to support multiple independent Modbus end units. Thus, the unit identifier is the address of a remote slave connected on a serial line or on other buses. Use the default values 0x00 or 0xFF when communicating to a Modbus server that is directly connected to a TCP/IP network.</param>
    /// <param name="registerAddress">The holding register address for the write operation.</param>
    /// <param name="value">The value to write to the server.</param>
    public void WriteSingleRegister(int unitIdentifier, int registerAddress, ushort value)
    {
        var unitIdentifier_converted = ConvertUnitIdentifier(unitIdentifier);
        var registerAddress_converted = ConvertUshort(registerAddress, nameof(registerAddress));

        if (SwapBytes)
            value = ModbusUtils.SwitchEndianness(value);

        WriteSingleRegister(unitIdentifier_converted, registerAddress_converted, MemoryMarshal.Cast<ushort, byte>(new[] { value }).ToArray());
    }

    /// <summary>
    /// Low level API. Use the overloads of this method for easier access. Writes the provided byte array to the holding register.
    /// </summary>
    /// <param name="unitIdentifier">The unit identifier is used to communicate via devices such as bridges, routers and gateways that use a single IP address to support multiple independent Modbus end units. Thus, the unit identifier is the address of a remote slave connected on a serial line or on other buses. Use the default values 0x00 or 0xFF when communicating to a Modbus server that is directly connected to a TCP/IP network.</param>
    /// <param name="registerAddress">The holding register address for the write operation.</param>
    /// <param name="value">The value to write to the server, which is passed as a 2-byte array.</param>
    public void WriteSingleRegister(byte unitIdentifier, ushort registerAddress, byte[] value)
    {
        if (value.Length != 2)
            throw new ArgumentOutOfRangeException(nameof(value), ErrorMessage.ModbusClient_ArrayLengthMustBeEqualToTwo);

        var buffer = TransceiveFrame(unitIdentifier, ModbusFunctionCode.WriteSingleRegister, writer =>
        {
            writer.Write((byte)ModbusFunctionCode.WriteSingleRegister);               // 07     Function Code

            if (BitConverter.IsLittleEndian)
                writer.WriteReverse(registerAddress);                                 // 08-09  Starting Address
            else
                writer.Write(registerAddress);                                        // 08-09  Starting Address

            writer.Write(value);                                                      // 10-11  Value
        });

        ValidateWriteResponse(buffer, unitIdentifier, registerAddress, (ushort)((value[0] << 8) | value[1]));
    }

    // class 2

    /// <summary>
    /// Writes the provided <paramref name="values"/> to the coil registers.
    /// </summary>
    /// <param name="unitIdentifier">The unit identifier is used to communicate via devices such as bridges, routers and gateways that use a single IP address to support multiple independent Modbus end units. Thus, the unit identifier is the address of a remote slave connected on a serial line or on other buses. Use the default values 0x00 or 0xFF when communicating to a Modbus server that is directly connected to a TCP/IP network.</param>
    /// <param name="startingAddress">The coil register start address for the write operation.</param>
    /// <param name="values">The values to write to the server.</param>
    public void WriteMultipleCoils(int unitIdentifier, int startingAddress, bool[] values)
    {
        var unitIdentifier_converted = ConvertUnitIdentifier(unitIdentifier);
        var startingAddress_converted = ConvertUshort(startingAddress, nameof(startingAddress));
        var quantityOfOutputs = values.Length;

        CheckQuantity(quantityOfOutputs, MaxWriteBits, nameof(values));

        var byteCount = (quantityOfOutputs + 7) / 8;
        var convertedData = new byte[byteCount];

        new BitArray(values)
            .CopyTo(convertedData, 0);

        var buffer = TransceiveFrame(unitIdentifier_converted, ModbusFunctionCode.WriteMultipleCoils, writer =>
        {
            writer.Write((byte)ModbusFunctionCode.WriteMultipleCoils);                  // 07     Function Code

            if (BitConverter.IsLittleEndian)
            {
                writer.WriteReverse(startingAddress_converted);                         // 08-09  Starting Address
                writer.WriteReverse((ushort)quantityOfOutputs);                         // 10-11  Quantity of Outputs
            }

            else
            {
                writer.Write(startingAddress_converted);                                // 08-09  Starting Address
                writer.Write((ushort)quantityOfOutputs);                                // 10-11  Quantity of Outputs
            }

            writer.Write((byte)byteCount);                                              // 12     Byte Count = Outputs

            writer.Write(convertedData);
        });

        ValidateWriteResponse(buffer, unitIdentifier_converted, startingAddress_converted, (ushort)quantityOfOutputs);
    }

    /// <summary>
    /// This methdod is not implemented.
    /// </summary>
    [Obsolete("This method is not implemented.")]
    public void ReadFileRecord()
    {
        throw new NotImplementedException();
    }

    /// <summary>
    /// This methdod is not implemented.
    /// </summary>
    [Obsolete("This method is not implemented.")]
    public void WriteFileRecord()
    {
        throw new NotImplementedException();
    }

    /// <summary>
    /// This methdod is not implemented.
    /// </summary>
    [Obsolete("This method is not implemented.")]
    public void MaskWriteRegister()
    {
        throw new NotImplementedException();
    }

    /// <summary>
    /// Reads the specified number of values of type <typeparamref name="TRead"/> from and writes the provided array of type <typeparamref name="TWrite"/> to the holding registers. The write operation is performed before the read.
    /// </summary>
    /// <typeparam name="TRead">Determines the type of the returned data.</typeparam>
    /// <typeparam name="TWrite">Determines the type of the provided data.</typeparam>
    /// <param name="unitIdentifier">The unit identifier is used to communicate via devices such as bridges, routers and gateways that use a single IP address to support multiple independent Modbus end units. Thus, the unit identifier is the address of a remote slave connected on a serial line or on other buses. Use the default values 0x00 or 0xFF when communicating to a Modbus server that is directly connected to a TCP/IP network.</param>
    /// <param name="readStartingAddress">The holding register start address for the read operation.</param>
    /// <param name="readCount">The number of elements of type <typeparamref name="TRead"/> to read.</param>
    /// <param name="writeStartingAddress">The holding register start address for the write operation.</param>
    /// <param name="dataset">The data of type <typeparamref name="TWrite"/> to write to the server.</param>
    public Span<TRead> ReadWriteMultipleRegisters<TRead, TWrite>(int unitIdentifier, int readStartingAddress, int readCount, int writeStartingAddress, TWrite[] dataset) where TRead : unmanaged
                                                                                                                                                                            where TWrite : unmanaged
    {
        var unitIdentifier_converted = ConvertUnitIdentifier(unitIdentifier);
        var readStartingAddress_converted = ConvertUshort(readStartingAddress, nameof(readStartingAddress));
        var writeStartingAddress_converted = ConvertUshort(writeStartingAddress, nameof(writeStartingAddress));

        var readQuantity = ConvertSize<TRead>(readCount);
        var byteData = GetBytes(dataset);

        var dataset2 = MemoryMarshal.Cast<byte, TRead>(ReadWriteMultipleRegisters(unitIdentifier_converted, readStartingAddress_converted, readQuantity, writeStartingAddress_converted, byteData));

        if (SwapBytes)
            ModbusUtils.SwitchEndianness(dataset2);

        return dataset2;
    }

    /// <summary>
    /// Low level API. Use the generic version of this method for easier access. Reads the specified number of values as byte array from and writes the provided byte array to the holding registers. The write operation is performed before the read.
    /// </summary>
    /// <param name="unitIdentifier">The unit identifier is used to communicate via devices such as bridges, routers and gateways that use a single IP address to support multiple independent Modbus end units. Thus, the unit identifier is the address of a remote slave connected on a serial line or on other buses. Use the default values 0x00 or 0xFF when communicating to a Modbus server that is directly connected to a TCP/IP network.</param>
    /// <param name="readStartingAddress">The holding register start address for the read operation.</param>
    /// <param name="readQuantity">The number of holding registers (16 bit per register) to read.</param>
    /// <param name="writeStartingAddress">The holding register start address for the write operation.</param>
    /// <param name="dataset">The byte array to write to the server. A minimum of two bytes is required.</param>
    public Span<byte> ReadWriteMultipleRegisters(byte unitIdentifier, ushort readStartingAddress, ushort readQuantity, ushort writeStartingAddress, byte[] dataset)
    {
        if (dataset.Length < 2 || dataset.Length % 2 != 0)
            throw new ArgumentOutOfRangeException(nameof(dataset), ErrorMessage.ModbusClient_ArrayLengthMustBeGreaterThanTwoAndEven);

        var writeQuantity = dataset.Length / 2;

        CheckQuantity(readQuantity, MaxReadRegisters, nameof(readQuantity));
        CheckQuantity(writeQuantity, MaxReadWriteRegisters, nameof(dataset));

        var buffer = TransceiveFrame(unitIdentifier, ModbusFunctionCode.ReadWriteMultipleRegisters, writer =>
        {
            writer.Write((byte)ModbusFunctionCode.ReadWriteMultipleRegisters);      // 07     Function Code

            if (BitConverter.IsLittleEndian)
            {
                writer.WriteReverse(readStartingAddress);                           // 08-09  Read Starting Address
                writer.WriteReverse(readQuantity);                                  // 10-11  Quantity to Read
                writer.WriteReverse(writeStartingAddress);                          // 12-13  Read Starting Address
                writer.WriteReverse((ushort)writeQuantity);                         // 14-15  Quantity to Write
            }
            else
            {
                writer.Write(readStartingAddress);                                  // 08-09  Read Starting Address
                writer.Write(readQuantity);                                         // 10-11  Quantity to Read
                writer.Write(writeStartingAddress);                                 // 12-13  Read Starting Address
                writer.Write((ushort)writeQuantity);                                // 14-15  Quantity to Write
            }
            
            writer.Write((byte)(writeQuantity * 2));                                // 16     Byte Count = Quantity to Write * 2

            writer.Write(dataset, 0, dataset.Length);
        });

        ValidateReadResponse(buffer, expectedByteCount: readQuantity * 2);

        return buffer.Slice(2);
    }

    /// <summary>
    /// This methdod is not implemented.
    /// </summary>
    [Obsolete("This method is not implemented.")]
    public void ReadFifoQueue()
    {
        throw new NotImplementedException();
    }
}