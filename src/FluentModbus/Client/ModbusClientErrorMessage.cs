namespace FluentModbus;

// The messages of the checks the clients apply to a response.
internal static class ModbusClientErrorMessage
{
    public const string NotConnected = "The client is not connected. Connect it before sending a request; after a failed request the connection is closed and must be established again.";

    public const string InvalidTransactionIdentifier = "The transaction identifier of the response does not match the request.";

    public const string InvalidResponseUnitIdentifier = "The unit identifier of the response does not match the request.";

    public const string InvalidLengthField = "The length field of the response is out of range.";

    public const string InvalidExceptionResponseLength = "The exception response does not consist of a function code and an exception code.";

    public const string NoValidResponseFrame = "The received data does not contain a valid response frame.";

    public const string InvalidReadResponse = "The response does not match the request: {0} data byte(s) were requested, but the response announces {1} and contains {2}.";

    public const string InvalidReadResponseLength = "The response does not match the request: it is too short to contain a byte count.";

    public const string InvalidWriteResponse = "The response does not match the request: the server did not echo the address and the value or quantity of the write request.";

    public const string ReadTimeout = "The asynchronous read operation timed out.";

    public const string ResponseTimeout = "The response was not complete within the read timeout.";

    public const string WriteTimeout = "The asynchronous write operation timed out.";

    public const string Cancelled = "The request was cancelled.";

    public const string QuantityOutOfRange = "The quantity is out of range. A request of this kind carries 1 to {0} values.";

    public const string NoResponse = "The serial port returned no data: no response was received within its read timeout.";
}
