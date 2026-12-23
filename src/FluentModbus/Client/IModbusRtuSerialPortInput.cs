namespace FluentModbus;

// An optional capability of an IModbusRtuSerialPort, which itself cannot be extended without
// breaking the implementations outside of this library.
internal interface IModbusRtuSerialPortInput
{
    // Discards the data that has been received but not been read yet.
    void DiscardInBuffer();
}
