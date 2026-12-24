using System.Net;
using System.Net.Sockets;
using Xunit;

namespace FluentModbus.NetStandard.Tests;

/// <summary>
/// Modbus TCP and RTU without TLS, with the netstandard build of the library on both sides.
/// </summary>
public class PlainModbusTests
{
    private static ModbusTcpClient Connect(IPEndPoint endpoint)
    {
        var client = new ModbusTcpClient { ConnectTimeout = 10000 };
        client.Connect(endpoint, ModbusEndianness.BigEndian);

        return client;
    }

    [Fact]
    public void Tcp_RegistersAndCoils_RoundTrip()
    {
        // Arrange
        var endpoint = TestEndpoint.GetFree();

        using var server = new ModbusTcpServer();
        server.Start(endpoint);

        using var client = Connect(endpoint);

        // Act + Assert: FC16 and FC03
        client.WriteMultipleRegisters(0, 10, new short[] { 1, -2, 3 });
        Assert.Equal(new short[] { 1, -2, 3 }, client.ReadHoldingRegisters<short>(0, 10, 3).ToArray());
        Assert.Equal((short)-2, server.GetHoldingRegisters().GetBigEndian<short>(11));

        // FC06
        client.WriteSingleRegister(0, 20, (short)1234);
        Assert.Equal((short)1234, client.ReadHoldingRegisters<short>(0, 20, 1)[0]);

        // FC04
        server.GetInputRegisters().SetBigEndian(5, 4.5f);
        Assert.Equal(4.5f, client.ReadInputRegisters<float>(0, 5, 1)[0]);

        // FC05, FC15, FC01
        client.WriteSingleCoil(0, 3, true);
        client.WriteMultipleCoils(0, 8, new[] { true, false, true });
        var coils = client.ReadCoils(0, 0, 16).ToArray();

        Assert.Equal(0b0000_1000, coils[0]);
        Assert.Equal(0b0000_0101, coils[1]);

        // FC02
        server.GetDiscreteInputs().Set(9, true);
        Assert.Equal(0b0000_0010, client.ReadDiscreteInputs(0, 8, 8)[0]);

        // FC23
        var read = client.ReadWriteMultipleRegisters<short, short>(0, 10, 3, 30, new short[] { 7, 8 }).ToArray();

        Assert.Equal(new short[] { 1, -2, 3 }, read);
        Assert.Equal(new short[] { 7, 8 }, client.ReadHoldingRegisters<short>(0, 30, 2).ToArray());
    }

    [Fact]
    public async Task Tcp_AsynchronousClient_RoundTrip()
    {
        var endpoint = TestEndpoint.GetFree();

        using var server = new ModbusTcpServer();
        server.Start(endpoint);

        using var client = Connect(endpoint);

        await client.WriteMultipleRegistersAsync(0, 0, new int[] { 100000, -5 });
        var values = await client.ReadHoldingRegistersAsync<int>(0, 0, 2);

        Assert.Equal(new[] { 100000, -5 }, values.ToArray());

        var read = await client.ReadWriteMultipleRegistersAsync<short, short>(0, 0, 4, 40, new short[] { 9 });

        Assert.Equal(4, read.Length);
    }

    [Fact]
    public void Tcp_SynchronousServer_AnswersOnUpdate()
    {
        var endpoint = TestEndpoint.GetFree();

        using var server = new ModbusTcpServer(isAsynchronous: false);
        server.Start(endpoint);

        using var cts = new CancellationTokenSource();

        var updates = Task.Run(() =>
        {
            while (!cts.IsCancellationRequested)
            {
                server.Update();
                Thread.Sleep(5);
            }
        });

        using var client = Connect(endpoint);

        client.WriteSingleRegister(0, 1, (short)77);
        Assert.Equal((short)77, client.ReadHoldingRegisters<short>(0, 1, 1)[0]);

        cts.Cancel();
        updates.Wait(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public void Tcp_ServerRejections_ReachTheClientAsModbusExceptions()
    {
        var endpoint = TestEndpoint.GetFree();

        using var server = new ModbusTcpServer
        {
            RequestValidator = args => args.Address >= 100 ? ModbusExceptionCode.IllegalDataAddress : ModbusExceptionCode.OK
        };

        server.Start(endpoint);

        using var client = Connect(endpoint);

        var exception = Assert.Throws<ModbusException>(() => client.ReadHoldingRegisters<short>(0, 100, 1));
        Assert.Equal(ModbusExceptionCode.IllegalDataAddress, exception.ExceptionCode);

        // a range that ends behind the last address
        exception = Assert.Throws<ModbusException>(() => client.ReadHoldingRegisters<short>(0, 65535, 2));
        Assert.Equal(ModbusExceptionCode.IllegalDataAddress, exception.ExceptionCode);

        // more registers than a response can carry: the client does not send such a request
        Assert.Throws<ArgumentOutOfRangeException>(() => client.ReadHoldingRegisters<short>(0, 0, 126));

        // the connection survives a Modbus exception
        Assert.True(client.IsConnected);
        client.WriteSingleRegister(0, 1, (short)1);
    }

    [Fact]
    public void Tcp_FailedRequest_ClosesTheConnection_AndTheClientSaysSo()
    {
        // Arrange: a peer that accepts the connection and never answers
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();

        try
        {
            using var client = new ModbusTcpClient { ConnectTimeout = 10000, ReadTimeout = 500 };
            client.Connect((IPEndPoint)listener.LocalEndpoint, ModbusEndianness.BigEndian);

            using var accepted = listener.AcceptTcpClient();

            // Act + Assert
            Assert.ThrowsAny<IOException>(() => client.ReadHoldingRegisters<short>(0, 0, 1));
            Assert.False(client.IsConnected);

            var exception = Assert.Throws<InvalidOperationException>(() => client.ReadHoldingRegisters<short>(0, 0, 1));
            Assert.Contains("not connected", exception.Message);
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public void Tcp_ConnectionLimit_IsEnforced()
    {
        var endpoint = TestEndpoint.GetFree();

        using var server = new ModbusTcpServer { MaxConnections = 1 };
        server.Start(endpoint);

        using var first = Connect(endpoint);
        first.WriteSingleRegister(0, 1, (short)1);

        using var second = new ModbusTcpClient { ConnectTimeout = 10000, ReadTimeout = 2000 };
        second.Connect(endpoint, ModbusEndianness.BigEndian);

        Assert.ThrowsAny<Exception>(() => second.ReadHoldingRegisters<short>(0, 1, 1));

        // the connection that is served stays
        Assert.Equal((short)1, first.ReadHoldingRegisters<short>(0, 1, 1)[0]);
    }

    [Fact]
    public async Task Rtu_RoundTrip()
    {
        // Arrange
        var ports = new SerialPortPair();

        using var server = new ModbusRtuServer(unitIdentifier: 1);
        server.Start(ports.A);

        Assert.True(server.IsConnected);

        using var client = new ModbusRtuClient();
        client.Initialize(ports.B, ModbusEndianness.BigEndian);

        // Act + Assert
        client.WriteMultipleRegisters(1, 2, new short[] { 11, 22 });

        Assert.Equal((short)22, server.GetHoldingRegisters(1).GetBigEndian<short>(3));
        Assert.Equal(new short[] { 11, 22 }, client.ReadHoldingRegisters<short>(1, 2, 2).ToArray());

        client.WriteSingleCoil(1, 4, true);
        Assert.Equal(0b0001_0000, client.ReadCoils(1, 0, 8)[0]);

        // the asynchronous client
        await client.WriteSingleRegisterAsync(1, 7, (short)-3);
        Assert.Equal((short)-3, (await client.ReadHoldingRegistersAsync<short>(1, 7, 1)).Span[0]);

        // a request the server rejects
        var exception = Assert.Throws<ModbusException>(() => client.ReadHoldingRegisters<short>(1, 65535, 2));
        Assert.Equal(ModbusExceptionCode.IllegalDataAddress, exception.ExceptionCode);

        // a request the client does not send
        Assert.Throws<ArgumentOutOfRangeException>(() => client.ReadHoldingRegisters<short>(1, 0, 126));
    }

    [Fact]
    public void RegisterAccessors_StayInsideTheBuffer()
    {
        var registers = new short[4];

        Assert.Throws<ArgumentOutOfRangeException>(() => registers.AsSpan().SetBigEndian(3, 1L));
        Assert.Throws<ArgumentOutOfRangeException>(() => registers.AsSpan().GetLittleEndian<int>(3));

        registers.AsSpan().SetBigEndian(2, 0x01020304);
        Assert.Equal(0x01020304, registers.AsSpan().GetBigEndian<int>(2));
    }
}
