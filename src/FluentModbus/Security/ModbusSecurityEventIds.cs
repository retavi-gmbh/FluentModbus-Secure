using Microsoft.Extensions.Logging;

namespace FluentModbus;

/// <summary>
/// The event identifiers of the security-related log entries of a Modbus/TCP Security server, for
/// routing them to an audit log.
/// </summary>
public static class ModbusSecurityEventIds
{
    /// <summary>A TLS handshake failed: no or an unacceptable client certificate, a protocol error or a timeout. Level: warning.</summary>
    public static readonly EventId HandshakeFailed = new(8020, nameof(HandshakeFailed));

    /// <summary>A secure connection was established; the entry names the client certificate and its role. Level: information.</summary>
    public static readonly EventId ConnectionEstablished = new(8021, nameof(ConnectionEstablished));

    /// <summary>A request was rejected by the authorization. Level: warning.</summary>
    public static readonly EventId RequestDenied = new(8022, nameof(RequestDenied));

    /// <summary>A connection was not served, or its handshake was ended to make room for a newer one, because a connection or handshake limit was reached. Level: warning.</summary>
    public static readonly EventId HandshakeRejected = new(8023, nameof(HandshakeRejected));

    /// <summary>A connection was closed because its client certificate expired or its maximum lifetime was reached. Level: information.</summary>
    public static readonly EventId SessionExpired = new(8024, nameof(SessionExpired));
}
