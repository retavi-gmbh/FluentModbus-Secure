#if !NETSTANDARD2_0
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace FluentModbus;

/// <summary>
/// Common TLS options for Modbus/TCP Security (mbaps). Available on netstandard2.1 and net8.0.
/// </summary>
public abstract class ModbusTcpSecurityOptions
{
    /// <summary>
    /// The local X.509 certificate presented during the TLS handshake. For a server this
    /// certificate MUST contain the private key. Required.
    /// </summary>
    public X509Certificate2 Certificate { get; set; } = default!;

    /// <summary>
    /// The enabled TLS protocol versions. The Modbus Security specification mandates TLS 1.2 or
    /// higher. On net8.0 the default is TLS 1.2 and TLS 1.3; on netstandard2.1 (where the TLS 1.3
    /// constant is unavailable at compile time) the default is TLS 1.2.
    /// </summary>
    public SslProtocols SslProtocols { get; set; } =
#if NET8_0_OR_GREATER
        SslProtocols.Tls12 | SslProtocols.Tls13;
#else
        SslProtocols.Tls12;
#endif

    /// <summary>
    /// A set of root certificates used to validate the peer certificate. Set this for private-CA
    /// or self-signed deployments (typical for Modbus). When <see langword="null"/> or empty, the
    /// operating system's trust store is used instead.
    /// </summary>
    public X509Certificate2Collection? TrustedRootCertificates { get; set; }

    /// <summary>
    /// Whether the peer certificate's revocation status is checked online. Default is
    /// <see langword="false"/> because many OT networks have no internet access and online checks
    /// can be a denial-of-service vector.
    /// </summary>
    public bool CheckCertificateRevocation { get; set; } = false;

    /// <summary>
    /// An optional custom peer-certificate validation callback. When set, it fully replaces the
    /// built-in validation (including <see cref="TrustedRootCertificates"/>).
    /// </summary>
    public RemoteCertificateValidationCallback? RemoteCertificateValidationCallback { get; set; }

    /// <summary>
    /// The maximum time allowed for the TLS handshake. A peer that stalls the handshake is aborted
    /// after this timeout, so it cannot indefinitely hold a connection slot. Default is 10 seconds.
    /// </summary>
    public TimeSpan HandshakeTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// When <see langword="true"/>, restricts the negotiated cipher suites to a modern,
    /// Modbus-Security-compliant set (mandatory minimum <c>TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256</c>
    /// plus other AEAD suites). Only effective on net8.0 and non-Windows platforms; ignored on
    /// netstandard2.1 and on Windows (where the OS does not support programmatic cipher policies).
    /// Default is <see langword="false"/> (the operating system chooses the cipher suites).
    /// </summary>
    public bool EnforceSpecCipherSuites { get; set; } = false;
}

/// <summary>
/// TLS client options for connecting to a Modbus/TCP Security server.
/// </summary>
public sealed class ModbusTcpClientSecurityOptions : ModbusTcpSecurityOptions
{
    /// <summary>
    /// The host name used for TLS server name indication (SNI) and certificate name validation.
    /// When <see langword="null"/>, the target IP address is used.
    /// </summary>
    public string? TargetHost { get; set; }

    /// <summary>
    /// When <see langword="true"/>, the server certificate's name (SAN/CN) must match
    /// <see cref="TargetHost"/> in addition to chaining to a trusted root. This only applies to the
    /// built-in validation used together with <see cref="ModbusTcpSecurityOptions.TrustedRootCertificates"/>;
    /// it is ignored when a custom <see cref="ModbusTcpSecurityOptions.RemoteCertificateValidationCallback"/>
    /// is set, or when relying on the operating system trust store (which always checks the name).
    /// Default is <see langword="false"/>.
    /// </summary>
    public bool ValidateServerName { get; set; } = false;
}

/// <summary>
/// TLS server options for hosting a Modbus/TCP Security server.
/// </summary>
public sealed class ModbusTcpServerSecurityOptions : ModbusTcpSecurityOptions
{
    /// <summary>
    /// Whether the server requires the client to present a certificate (mutual TLS). The Modbus
    /// Security specification mandates mutual authentication, so the default is <see langword="true"/>.
    /// </summary>
    public bool RequireClientCertificate { get; set; } = true;

    /// <summary>
    /// An optional role-based authorization callback. It receives the authenticated client's role
    /// (from the certificate role extension) together with the requested function code and returns
    /// <see langword="true"/> to allow the request or <see langword="false"/> to reject it with the
    /// Modbus exception code 0x01 (Illegal Function). When <see langword="null"/>, all authenticated
    /// clients are allowed to invoke every function code.
    /// </summary>
    public Func<ModbusAuthorizationContext, bool>? Authorize { get; set; }

    /// <summary>
    /// When <see langword="true"/>, requests are denied unless explicitly allowed: a client with no
    /// role (NULL role) is always rejected, and if no <see cref="Authorize"/> callback is configured
    /// every request is rejected. This matches the Modbus Security intent that authorization is
    /// mandatory. When <see langword="false"/> (default), a missing <see cref="Authorize"/> callback
    /// allows all authenticated clients.
    /// </summary>
    public bool DenyByDefault { get; set; } = false;
}

/// <summary>
/// Provides the full context for a Modbus/TCP Security authorization decision.
/// </summary>
public sealed class ModbusAuthorizationContext
{
    /// <summary>
    /// The role extracted from the client certificate's role extension (OID
    /// <see cref="ModbusRoleCertificate.RoleOid"/>), or <see langword="null"/> if the certificate
    /// carries no role (the "NULL role").
    /// </summary>
    public string? Role { get; init; }

    /// <summary>
    /// The Modbus function code being requested.
    /// </summary>
    public ModbusFunctionCode FunctionCode { get; init; }

    /// <summary>
    /// The unit identifier of the request.
    /// </summary>
    public byte UnitIdentifier { get; init; }

    /// <summary>
    /// The display name of the connection (the remote IP address).
    /// </summary>
    public string ConnectionName { get; init; } = default!;

    /// <summary>
    /// The full client certificate (e.g. for inspecting the subject or thumbprint), or
    /// <see langword="null"/> if the client presented no certificate.
    /// </summary>
    public X509Certificate2? ClientCertificate { get; init; }
}
#endif
