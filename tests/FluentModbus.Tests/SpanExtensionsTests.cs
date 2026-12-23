using Xunit;

namespace FluentModbus.Tests;

/// <summary>
/// The register accessors stay inside the buffer they are given.
/// </summary>
public class SpanExtensionsTests
{
    // four registers of interest, followed by registers that must stay untouched
    private static short[] CreateRegisters() => new short[] { 1, 2, 3, 4, 0x1111, 0x2222, 0x3333 };

    public static TheoryData<string> Endiannesses => new() { "little", "mid-little", "big" };

    private static void Set<T>(string endianness, Span<short> buffer, int address, T value) where T : unmanaged
    {
        switch (endianness)
        {
            case "little": buffer.SetLittleEndian(address, value); break;
            case "mid-little": buffer.SetMidLittleEndian(address, value); break;
            default: buffer.SetBigEndian(address, value); break;
        }
    }

    private static T Get<T>(string endianness, Span<short> buffer, int address) where T : unmanaged => endianness switch
    {
        "little" => buffer.GetLittleEndian<T>(address),
        "mid-little" => buffer.GetMidLittleEndian<T>(address),
        _ => buffer.GetBigEndian<T>(address)
    };

    [Theory]
    [MemberData(nameof(Endiannesses))]
    public void Set_DoesNotWriteBehindTheBuffer(string endianness)
    {
        // Arrange
        var registers = CreateRegisters();

        // Act: an 8-byte value at the last of four registers
        Assert.Throws<ArgumentOutOfRangeException>(() => Set(endianness, registers.AsSpan(0, 4), 3, -1L));
        Assert.Throws<ArgumentOutOfRangeException>(() => Set(endianness, registers.AsSpan(0, 4), 1, -1L));
        Assert.Throws<ArgumentOutOfRangeException>(() => Set(endianness, registers.AsSpan(0, 4), 3, -1));
        Assert.Throws<ArgumentOutOfRangeException>(() => Set(endianness, registers.AsSpan(0, 4), 4, (short)-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => Set(endianness, registers.AsSpan(0, 4), 100, (short)-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => Set(endianness, Span<short>.Empty, 0, (short)-1));

        // Assert: nothing was changed, in the buffer and behind it
        Assert.Equal(CreateRegisters(), registers);
    }

    [Theory]
    [MemberData(nameof(Endiannesses))]
    public void Get_DoesNotReadBehindTheBuffer(string endianness)
    {
        var registers = CreateRegisters();

        Assert.Throws<ArgumentOutOfRangeException>(() => Get<long>(endianness, registers.AsSpan(0, 4), 3));
        Assert.Throws<ArgumentOutOfRangeException>(() => Get<long>(endianness, registers.AsSpan(0, 4), 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => Get<int>(endianness, registers.AsSpan(0, 4), 3));
        Assert.Throws<ArgumentOutOfRangeException>(() => Get<short>(endianness, registers.AsSpan(0, 4), 4));
        Assert.Throws<ArgumentOutOfRangeException>(() => Get<short>(endianness, registers.AsSpan(0, 4), 100));
        Assert.Throws<ArgumentOutOfRangeException>(() => Get<short>(endianness, Span<short>.Empty, 0));
    }

    [Theory]
    [MemberData(nameof(Endiannesses))]
    public void ValuesThatEndExactlyAtTheEnd_CanBeWrittenAndRead(string endianness)
    {
        var registers = CreateRegisters();
        var buffer = registers.AsSpan(0, 4);

        Set(endianness, buffer, 2, 0x0A0B0C0D);
        Assert.Equal(0x0A0B0C0D, Get<int>(endianness, buffer, 2));

        // mid-little-endian is defined for values of four bytes only
        if (endianness != "mid-little")
        {
            Set(endianness, buffer, 0, 0x0102030405060708L);
            Assert.Equal(0x0102030405060708L, Get<long>(endianness, buffer, 0));

            Set(endianness, buffer, 3, (short)0x0E0F);
            Assert.Equal((short)0x0E0F, Get<short>(endianness, buffer, 3));
        }

        // the registers behind the buffer are untouched
        Assert.Equal(new short[] { 0x1111, 0x2222, 0x3333 }, registers[4..]);
    }

    [Fact]
    public void AddressOutsideTheModbusRange_IsStillRefused()
    {
        var registers = new short[4];

        Assert.ThrowsAny<Exception>(() => registers.AsSpan().SetBigEndian(-1, (short)1));
        Assert.ThrowsAny<Exception>(() => registers.AsSpan().GetBigEndian<short>(ushort.MaxValue + 1));
    }

    [Fact]
    public void LastRegisterOfAServer_CanBeUsed_ButNotOverrun()
    {
        using var server = new ModbusTcpServer();

        server.GetHoldingRegisters().SetBigEndian(ushort.MaxValue, (short)0x1234);

        Assert.Equal((short)0x1234, server.GetHoldingRegisters().GetBigEndian<short>(ushort.MaxValue));
        Assert.Throws<ArgumentOutOfRangeException>(() => server.GetHoldingRegisters().SetBigEndian(ushort.MaxValue, 1.0));
        Assert.Throws<ArgumentOutOfRangeException>(() => server.GetHoldingRegisters().GetBigEndian<int>(ushort.MaxValue));
    }
}
