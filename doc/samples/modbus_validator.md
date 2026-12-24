# Modbus Validator

The following code is an extension to the [Modbus TCP sample](modbus_tcp.md) but is just as valid for the RTU server. The `RequestValidator` property accepts a method which performs the validation each time a client sends a request to the server. This function will not replace the default checks but complement it. This means for example that the server will still check if the absolute registers limits are exceeded or an unknown function code is provided. The validator is called after these checks, so it only sees requests that are well-formed.

A request covers the range from `args.Address` to `args.Address + args.QuantityOfRegisters - 1`. The validator must check the whole range: one that looks at the start address alone lets a request through that starts inside the allowed range and reads or writes up to 124 registers beyond it.

```cs
var server = new ModbusTcpServer()
{
    RequestValidator = ModbusValidator
};

static ModbusExceptionCode ModbusValidator(RequestValidatorArgs args)
{
    // the range of the request: [first, end)
    var first = args.Address;
    var end = args.Address + args.QuantityOfRegisters;

    // check if the range is within valid holding register limits
    var holdingLimits = first >= 50 && end <= 90 ||
                        first >= 2000 && end <= 2100;

    // check if the range is within valid input register limits
    var inputLimits = first >= 1000 && end <= 2000;

    // go through all cases and return proper response
    return (args.FunctionCode, holdingLimits, inputLimits) switch
    {
        // holding registers
        (ModbusFunctionCode.ReadHoldingRegisters, true, _)          => ModbusExceptionCode.OK,
        (ModbusFunctionCode.ReadWriteMultipleRegisters, true, _)    => ModbusExceptionCode.OK,
        (ModbusFunctionCode.WriteMultipleRegisters, true, _)        => ModbusExceptionCode.OK,
        (ModbusFunctionCode.WriteSingleRegister, true, _)           => ModbusExceptionCode.OK,

        (ModbusFunctionCode.ReadHoldingRegisters, false, _)         => ModbusExceptionCode.IllegalDataAddress,
        (ModbusFunctionCode.ReadWriteMultipleRegisters, false, _)   => ModbusExceptionCode.IllegalDataAddress,
        (ModbusFunctionCode.WriteMultipleRegisters, false, _)       => ModbusExceptionCode.IllegalDataAddress,
        (ModbusFunctionCode.WriteSingleRegister, false, _)          => ModbusExceptionCode.IllegalDataAddress,

        // input registers
        (ModbusFunctionCode.ReadInputRegisters, _, true)            => ModbusExceptionCode.OK,
        (ModbusFunctionCode.ReadInputRegisters, _, false)           => ModbusExceptionCode.IllegalDataAddress,

        // deny other function codes
        _                                                           => ModbusExceptionCode.IllegalFunction
    };
}
```