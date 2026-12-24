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
    /// The certificate authorities whose certificates are accepted: a peer certificate is valid if
    /// its chain leads to one of these certificates. Set this for a private CA (typical for
    /// Modbus). Every certificate in this collection is trusted as an ISSUER - whoever holds its
    /// private key can issue certificates with any name and any role. To trust one particular
    /// peer certificate (for example a self-signed one), use <see cref="TrustedPeerCertificates"/>
    /// instead; a certificate from this collection that is presented as the peer certificate
    /// itself is rejected. When this collection and <see cref="TrustedPeerCertificates"/> are
    /// empty, the operating system's trust store decides.
    /// </summary>
    public X509Certificate2Collection? TrustedRootCertificates { get; set; }

    /// <summary>
    /// Individual peer certificates that are accepted as they are ("pinning"): a peer is trusted
    /// if it presents exactly one of these certificates (and proves possession of its private
    /// key in the TLS handshake). Such a certificate is never used as an issuer: a certificate
    /// signed with its key is not accepted, whatever the pinned certificate says about itself.
    /// The validity period and the extended key usage are still checked; revocation is not (remove
    /// the certificate from this collection instead). Can be combined with
    /// <see cref="TrustedRootCertificates"/>.
    /// </summary>
    public X509Certificate2Collection? TrustedPeerCertificates { get; set; }

    /// <summary>
    /// Intermediate CA certificates that are sent to the peer together with <see cref="Certificate"/>,
    /// so that the peer can build the chain up to a root it trusts. Needed when the certificate was
    /// not issued by the root CA directly. Only supported on net8.0; setting it on netstandard2.1
    /// throws a <see cref="PlatformNotSupportedException"/> when the connection is set up.
    /// </summary>
    public X509Certificate2Collection? IntermediateCertificates { get; set; }

    /// <summary>
    /// How the revocation status of the peer certificate is checked. Default is
    /// <see cref="ModbusRevocationMode.NoCheck"/>.
    /// </summary>
    public ModbusRevocationMode RevocationMode { get; set; } = ModbusRevocationMode.NoCheck;

    /// <summary>
    /// Whether the peer certificate's revocation status is checked online. Shorthand for setting
    /// <see cref="RevocationMode"/> to <see cref="ModbusRevocationMode.Online"/> or
    /// <see cref="ModbusRevocationMode.NoCheck"/>.
    /// </summary>
    [Obsolete("Use RevocationMode instead.")]
    public bool CheckCertificateRevocation
    {
        get => RevocationMode == ModbusRevocationMode.Online;
        set => RevocationMode = value ? ModbusRevocationMode.Online : ModbusRevocationMode.NoCheck;
    }

#if NET8_0_OR_GREATER
    /// <summary>
    /// The revocation lists for <see cref="ModbusRevocationMode.Offline"/>. A list is needed for
    /// every CA that issued a certificate of the peer's chain below the trusted certificate (for a
    /// certificate issued by the root directly: the list of the root). A server reads its options
    /// when it starts; to update the lists while it runs, call
    /// <c>ModbusTcpServer.UpdateRevocationLists</c>. Only available on net8.0.
    /// </summary>
    public IReadOnlyCollection<ModbusCertificateRevocationList>? RevocationLists { get; set; }
#endif

    internal static X509Certificate2Collection? Copy(X509Certificate2Collection? certificates)
        => certificates is null ? null : new X509Certificate2Collection(certificates);

    /// <summary>
    /// For <see cref="ModbusRevocationMode.Offline"/>: whether a revocation list is still used
    /// after its "next update" time has passed. Default is <see langword="false"/>: without a
    /// current list the certificate is rejected. Turning this on keeps the system available when
    /// new lists do not arrive, at the price of missing revocations published since.
    /// </summary>
    public bool AllowExpiredRevocationLists { get; set; } = false;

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
    /// plus other AEAD suites). Only effective on net8.0. On Linux and macOS only these suites are
    /// offered; on Windows, where the operating system decides what is offered, a connection that
    /// was negotiated with another suite is closed right after the handshake.
    /// Default is <see langword="false"/> (the operating system chooses the cipher suites).
    /// </summary>
    public bool EnforceSpecCipherSuites { get; set; } = false;
}

/// <summary>
/// How the revocation status of a peer certificate is checked.
/// </summary>
public enum ModbusRevocationMode
{
    /// <summary>
    /// Revocation is not checked. A compromised certificate stays usable until it expires.
    /// </summary>
    NoCheck = 0,

    /// <summary>
    /// The operating system fetches revocation information from the address named in the
    /// certificate (CRL distribution point or OCSP). If it cannot be reached, the certificate is
    /// rejected. Many OT networks cannot reach these addresses. Together with
    /// <see cref="ModbusTcpSecurityOptions.TrustedRootCertificates"/> this requires the net8.0
    /// build and self-signed root certificates in that collection.
    /// </summary>
    Online = 1,

    /// <summary>
    /// The certificate chain is checked against the revocation lists the application provides in
    /// <c>RevocationLists</c>; nothing is fetched from the network. Requires
    /// <see cref="ModbusTcpSecurityOptions.TrustedRootCertificates"/> and the net8.0 build.
    /// </summary>
    Offline = 2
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
    /// When <see langword="true"/> (default), the server certificate's name (subject alternative
    /// name) must match <see cref="TargetHost"/> in addition to chaining to a trusted root. When
    /// connecting by IP address without a <see cref="TargetHost"/>, the certificate needs a
    /// matching IP address entry.
    /// <para>
    /// Turning this off means that every certificate of the trusted CA that is valid for server
    /// authentication is accepted as the server, whatever device it was issued to.
    /// </para>
    /// This only applies to the built-in validation used together with
    /// <see cref="ModbusTcpSecurityOptions.TrustedRootCertificates"/>; it is ignored when a custom
    /// <see cref="ModbusTcpSecurityOptions.RemoteCertificateValidationCallback"/> is set, or when
    /// relying on the operating system trust store (which always checks the name).
    /// </summary>
    public bool ValidateServerName { get; set; } = true;
}

/// <summary>
/// TLS server options for hosting a Modbus/TCP Security server.
/// </summary>
public sealed class ModbusTcpServerSecurityOptions : ModbusTcpSecurityOptions
{
    /// <summary>
    /// Whether the server requires the client to present a certificate (mutual TLS). The Modbus
    /// Security specification mandates mutual authentication, so the default is <see langword="true"/>.
    /// When <see langword="false"/>, the server does not ask for a certificate at all: every
    /// client is anonymous and has no role, also one that owns a certificate. With
    /// <see cref="DenyByDefault"/> such clients get every request rejected.
    /// </summary>
    public bool RequireClientCertificate { get; set; } = true;

    /// <summary>
    /// Allows client certificates to be validated against the trust store of the operating system
    /// when neither <see cref="ModbusTcpSecurityOptions.TrustedRootCertificates"/> nor a
    /// <see cref="ModbusTcpSecurityOptions.RemoteCertificateValidationCallback"/> is set. Default is
    /// <see langword="false"/>: the server then refuses to start without an explicit trust
    /// decision, because the system store usually contains public CAs and every certificate issued
    /// by one of them would be a valid client.
    /// </summary>
    public bool UseSystemTrustStore { get; set; } = false;

    /// <summary>
    /// The maximum time a secure connection may stay open, or <see langword="null"/> (default) for
    /// no limit. A client must then reconnect, and with that present a certificate that is still
    /// valid and - if revocation checking is on - not revoked. Independent of this setting a
    /// connection is closed when the client certificate expires.
    /// </summary>
    public TimeSpan? MaxSessionLifetime { get; set; }

    /// <summary>
    /// The maximum number of TLS handshakes that may be in progress at the same time. A handshake
    /// is work the server does for a peer that has not proven anything yet. When the limit is
    /// reached, the oldest handshake in progress is ended to make room for the new connection: an
    /// honest client finishes its handshake within milliseconds, so the oldest one is most likely
    /// a connection that is only held open. Zero means no limit. Default is 32.
    /// </summary>
    public int MaxPendingHandshakes { get; set; } = 32;

    /// <summary>
    /// The maximum number of TLS handshakes in progress per remote IP address, so that a single
    /// host cannot use up <see cref="MaxPendingHandshakes"/>. When the limit is reached, the
    /// oldest handshake of that address makes room. For IPv6 all addresses of a /64 network count
    /// as one. Zero means no limit. Default is 4.
    /// </summary>
    public int MaxPendingHandshakesPerAddress { get; set; } = 4;

    /// <summary>
    /// An optional role-based authorization callback. It receives the authenticated client's role
    /// (from the certificate role extension) together with the requested function code and returns
    /// <see langword="true"/> to allow the request or <see langword="false"/> to reject it with the
    /// Modbus exception code 0x01 (Illegal Function). Required unless <see cref="DenyByDefault"/>
    /// is turned off.
    /// </summary>
    public Func<ModbusAuthorizationContext, bool>? Authorize { get; set; }

    /// <summary>
    /// When <see langword="true"/> (default), requests are denied unless explicitly allowed: a
    /// client with no role (NULL role) is always rejected, and an <see cref="Authorize"/> callback
    /// is required (the server refuses to start without one). This matches the Modbus Security
    /// specification, where authorization is mandatory. When <see langword="false"/>, clients
    /// without a role reach the <see cref="Authorize"/> callback, and a missing callback allows
    /// every authenticated client to invoke every function code.
    /// </summary>
    public bool DenyByDefault { get; set; } = true;

    /// <summary>
    /// A copy that a running server works with: changes the application makes to its options
    /// object afterwards have no effect on the server, and with that cannot switch off a check
    /// that was validated when the server started.
    /// </summary>
    internal ModbusTcpServerSecurityOptions Snapshot()
    {
        var copy = (ModbusTcpServerSecurityOptions)MemberwiseClone();

        copy.TrustedRootCertificates = Copy(TrustedRootCertificates);
        copy.TrustedPeerCertificates = Copy(TrustedPeerCertificates);
        copy.IntermediateCertificates = Copy(IntermediateCertificates);

#if NET8_0_OR_GREATER
        copy.RevocationLists = RevocationLists?.ToArray();
#endif

        return copy;
    }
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
