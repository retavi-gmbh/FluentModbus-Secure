#if !NETSTANDARD2_0
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;

namespace FluentModbus;

/// <summary>
/// Internal helper that performs the TLS handshake for Modbus/TCP Security connections.
/// Uses only APIs available on both netstandard2.1 and net8.0, except where noted.
/// </summary>
internal static class ModbusTls
{
    private const string ServerAuthenticationOid = "1.3.6.1.5.5.7.3.1";
    private const string ClientAuthenticationOid = "1.3.6.1.5.5.7.3.2";

    // SslProtocols.Tls13 does not exist at compile time on netstandard2.1; the value is the same.
    private const SslProtocols Tls13 = (SslProtocols)12288;
    private const SslProtocols AllowedProtocols = SslProtocols.Tls12 | Tls13;

    /// <summary>
    /// Checks the server options before the server starts listening, so that a configuration
    /// that would be insecure or cannot work is reported immediately instead of at the first
    /// connection.
    /// </summary>
    public static void ValidateServerOptions(ModbusTcpServerSecurityOptions options)
    {
        if (options.Certificate is null)
            throw new ArgumentException("A server certificate (including its private key) is required for Modbus/TCP Security.", nameof(options));

        ValidateCommonOptions(options);

        var hasTrustDecision =
            options.RemoteCertificateValidationCallback is not null ||
            options.TrustedRootCertificates is { Count: > 0 } ||
            options.UseSystemTrustStore;

        if (options.RequireClientCertificate && !hasTrustDecision)
        {
            throw new ArgumentException(
                $"The server does not know which client certificates to trust. Set {nameof(ModbusTcpSecurityOptions.TrustedRootCertificates)} " +
                $"or a {nameof(ModbusTcpSecurityOptions.RemoteCertificateValidationCallback)}, or opt into the trust store of the operating system " +
                $"with {nameof(ModbusTcpServerSecurityOptions.UseSystemTrustStore)}.",
                nameof(options));
        }

        if (options.MaxSessionLifetime is { } lifetime && lifetime <= TimeSpan.Zero)
            throw new ArgumentException("The maximum session lifetime must be positive.", nameof(options));

        if (options.MaxPendingHandshakes < 0 || options.MaxPendingHandshakesPerAddress < 0)
            throw new ArgumentException("The handshake limits must not be negative.", nameof(options));

        if (options.DenyByDefault && options.Authorize is null)
        {
            throw new ArgumentException(
                $"An {nameof(ModbusTcpServerSecurityOptions.Authorize)} callback is required. Without one every request would be rejected. " +
                $"To allow every authenticated client to do everything, set {nameof(ModbusTcpServerSecurityOptions.DenyByDefault)} to false.",
                nameof(options));
        }
    }

    /// <summary>Checks the client options before the connection is opened.</summary>
    public static void ValidateClientOptions(ModbusTcpClientSecurityOptions options)
    {
        ValidateCommonOptions(options);
    }

    private static void ValidateCommonOptions(ModbusTcpSecurityOptions options)
    {
        // A certificate without its private key cannot be presented. SslStream would silently
        // send no certificate at all, which shows up much later as a rejected handshake.
        if (options.Certificate is not null && !options.Certificate.HasPrivateKey)
            throw new ArgumentException("The certificate does not include its private key.", nameof(options));

        // The Modbus Security specification requires TLS 1.2 or higher. SslProtocols.None would
        // leave the choice to the operating system, which may still allow older versions.
        if (options.SslProtocols == SslProtocols.None || (options.SslProtocols & ~AllowedProtocols) != 0)
            throw new ArgumentException("Only TLS 1.2 and TLS 1.3 are allowed for Modbus/TCP Security.", nameof(options));

        if (options.HandshakeTimeout <= TimeSpan.Zero)
            throw new ArgumentException("The handshake timeout must be positive.", nameof(options));

#if !NET8_0_OR_GREATER
        if (options.IntermediateCertificates is { Count: > 0 })
            throw new PlatformNotSupportedException("Sending intermediate certificates requires the net8.0 build of this library.");

        if (options.RevocationMode == ModbusRevocationMode.Offline)
            throw new PlatformNotSupportedException("The offline revocation check requires the net8.0 build of this library.");
#else
        if (options.RevocationMode == ModbusRevocationMode.Offline)
        {
            // The offline check is part of the built-in validation against the trusted certificates.
            if (options.RemoteCertificateValidationCallback is not null || options.TrustedRootCertificates is not { Count: > 0 })
                throw new ArgumentException($"The offline revocation check requires {nameof(ModbusTcpSecurityOptions.TrustedRootCertificates)} and cannot be combined with a custom validation callback.", nameof(options));

            if (options.RevocationLists is null)
                throw new ArgumentException($"The offline revocation check requires {nameof(ModbusTcpSecurityOptions.RevocationLists)}.", nameof(options));
        }
#endif
    }

    /// <summary>
    /// Builds a peer-certificate validation callback. If the user provided one, it is used as-is.
    /// Otherwise, if a set of trusted certificates is given, the peer certificate is validated
    /// against exactly those (typical for private-CA Modbus deployments). If neither is set,
    /// <see langword="null"/> is returned so the operating system's default validation applies.
    /// </summary>
    /// <param name="options">The options of the validating side.</param>
    /// <param name="requireNameMatch">When true, a certificate name mismatch is also rejected (server-name validation on the client).</param>
    /// <param name="requiredUsage">The extended key usage the peer certificate must be valid for.</param>
    /// <param name="rejection">Receives the reason when the built-in validation rejects a certificate.</param>
    public static RemoteCertificateValidationCallback? BuildValidationCallback(
        ModbusTcpSecurityOptions options,
        bool requireNameMatch,
        string requiredUsage,
        RejectionReason rejection)
    {
        if (options.RemoteCertificateValidationCallback is not null)
            return options.RemoteCertificateValidationCallback;

        var trustedRoots = options.TrustedRootCertificates;

        if (trustedRoots is null || trustedRoots.Count == 0)
            return null;

        return (sender, certificate, chain, sslPolicyErrors) =>
        {
            if (certificate is null)
                return rejection.Set("the peer presented no certificate");

            // Server-name validation (the subject alternative name must match the target host).
            if (requireNameMatch && (sslPolicyErrors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0)
                return rejection.Set("the name in the certificate does not match the host the client connects to");

            using var customChain = new X509Chain();
            var policy = customChain.ChainPolicy;

            // The offline check against the application's lists follows below.
            policy.RevocationMode = options.RevocationMode == ModbusRevocationMode.Online ? X509RevocationMode.Online : X509RevocationMode.NoCheck;

            // The trusted certificates are not in the system store, so the "unknown authority"
            // error is expected; that the chain contains a trusted certificate is verified below.
            policy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;

            // A certificate issued for another purpose (for example a client certificate presented
            // by a server) must not be accepted, even though it chains to the same CA.
            policy.ApplicationPolicy.Add(new System.Security.Cryptography.Oid(requiredUsage));

            policy.ExtraStore.AddRange(trustedRoots);

            // Intermediate certificates the peer sent along. They are only candidates for building
            // the chain; they do not become trusted.
            if (chain is not null)
            {
                policy.ExtraStore.AddRange(chain.ChainPolicy.ExtraStore);

                foreach (var element in chain.ChainElements)
                    policy.ExtraStore.Add(element.Certificate);
            }

            using var peerCertificate = new X509Certificate2(certificate);

            try
            {
                if (!customChain.Build(peerCertificate))
                {
                    var status = string.Join(", ", customChain.ChainStatus.Select(entry => entry.Status.ToString()).Distinct());
                    return rejection.Set($"the certificate '{LogText.Sanitize(peerCertificate.Subject)}' is not valid: {status}");
                }

                // Every link of the built chain is signature-checked, so the chain is anchored if
                // any of its certificates is one of the trusted ones.
                var anchorIndex = -1;

                for (var i = 0; i < customChain.ChainElements.Count && anchorIndex < 0; i++)
                {
                    foreach (var trusted in trustedRoots)
                    {
                        if (trusted.RawData.AsSpan().SequenceEqual(customChain.ChainElements[i].Certificate.RawData))
                        {
                            anchorIndex = i;
                            break;
                        }
                    }
                }

                if (anchorIndex < 0)
                    return rejection.Set($"the certificate '{LogText.Sanitize(peerCertificate.Subject)}' was not issued by a trusted CA");

#if NET8_0_OR_GREATER
                if (options.RevocationMode == ModbusRevocationMode.Offline)
                {
                    var lists = options.RevocationLists ?? Array.Empty<ModbusCertificateRevocationList>();
                    var now = DateTimeOffset.UtcNow;

                    // every certificate below the trusted one, each against the list of its issuer
                    for (var i = 0; i < anchorIndex; i++)
                    {
                        var reason = ModbusCertificateRevocationList.Check(
                            lists,
                            customChain.ChainElements[i].Certificate,
                            customChain.ChainElements[i + 1].Certificate,
                            options.AllowExpiredRevocationLists,
                            now);

                        if (reason is not null)
                            return rejection.Set(reason);
                    }
                }
#endif

                return true;
            }
            finally
            {
                // the chain elements are copies that hold native handles
                foreach (var element in customChain.ChainElements)
                    element.Certificate.Dispose();
            }
        };
    }

    /// <summary>Carries the reason of a rejected certificate out of the validation callback.</summary>
    public sealed class RejectionReason
    {
        public string? Value { get; private set; }

        public bool Set(string reason)
        {
            // The reason names the subject of the certificate, which the peer chooses. It ends
            // up in exception messages and log entries.
            Value = LogText.Sanitize(reason, maxLength: 1024);
            return false;
        }
    }

    /// <summary>
    /// Wraps the given network stream in a client-side <see cref="SslStream"/> and performs the
    /// TLS handshake (blocking, matching the synchronous client connect flow).
    /// </summary>
    public static Stream UpgradeClient(NetworkStream innerStream, ModbusTcpClientSecurityOptions options, string targetHost)
    {
        var rejection = new RejectionReason();
        var validationCallback = BuildValidationCallback(options, options.ValidateServerName, ServerAuthenticationOid, rejection);

        var sslStream = new SslStream(innerStream, leaveInnerStreamOpen: false, validationCallback);

        var authOptions = new SslClientAuthenticationOptions
        {
            TargetHost = options.TargetHost ?? targetHost,
            EnabledSslProtocols = options.SslProtocols,
            CertificateRevocationCheckMode = options.RevocationMode == ModbusRevocationMode.Online ? X509RevocationMode.Online : X509RevocationMode.NoCheck,

            // the server must ask for the client certificate in the initial handshake
            AllowRenegotiation = false
        };

        if (options.Certificate is not null)
        {
#if NET8_0_OR_GREATER
            // the context also carries the intermediate certificates to send
            authOptions.ClientCertificateContext = SslStreamCertificateContext.Create(options.Certificate, options.IntermediateCertificates, offline: true);
#else
            authOptions.ClientCertificates = new X509CertificateCollection { options.Certificate };
#endif
        }

        ApplyCipherSuites(authOptions, options);

        try
        {
            // Bound the handshake with a cancellation token so a stalled server cannot block forever.
            using var timeoutCts = new CancellationTokenSource(options.HandshakeTimeout);
            sslStream.AuthenticateAsClientAsync(authOptions, timeoutCts.Token).GetAwaiter().GetResult();
        }
        catch (AuthenticationException ex) when (rejection.Value is not null)
        {
            sslStream.Dispose();
            throw new AuthenticationException($"The server certificate was rejected: {rejection.Value}.", ex);
        }
        catch
        {
            sslStream.Dispose();
            throw;
        }

        return sslStream;
    }

    /// <summary>
    /// Prepares what is the same for every connection of a secure server. On net8.0 this is the
    /// certificate context that also carries the intermediate certificates to send.
    /// </summary>
    public static object? CreateServerContext(ModbusTcpServerSecurityOptions options)
    {
#if NET8_0_OR_GREATER
        return SslStreamCertificateContext.Create(options.Certificate, options.IntermediateCertificates, offline: true);
#else
        return null;
#endif
    }

    /// <summary>
    /// Wraps the accepted TCP client's stream in a server-side <see cref="SslStream"/>, performs the
    /// mutual-TLS handshake, and extracts the client's certificate role into a
    /// <see cref="ModbusSecureSession"/>.
    /// </summary>
    public static async Task<(Stream Stream, object? Session)> UpgradeServerAsync(TcpClient tcpClient, ModbusTcpServerSecurityOptions options, object? serverContext, ILogger logger, CancellationToken cancellationToken)
    {
        var rejection = new RejectionReason();
        var validationCallback = BuildValidationCallback(options, requireNameMatch: false, ClientAuthenticationOid, rejection);

        var sslStream = new SslStream(tcpClient.GetStream(), leaveInnerStreamOpen: false, validationCallback);

        X509Certificate2? clientCertificate = null;

        var authOptions = new SslServerAuthenticationOptions
        {
            ClientCertificateRequired = options.RequireClientCertificate,
            EnabledSslProtocols = options.SslProtocols,
            CertificateRevocationCheckMode = options.RevocationMode == ModbusRevocationMode.Online ? X509RevocationMode.Online : X509RevocationMode.NoCheck,
            AllowRenegotiation = false
        };

#if NET8_0_OR_GREATER
        authOptions.ServerCertificateContext = (SslStreamCertificateContext)serverContext!;
#else
        authOptions.ServerCertificate = options.Certificate;
#endif

        ApplyCipherSuites(authOptions, options);

        try
        {
            // Bound the handshake: a client that stalls the TLS handshake would otherwise hold its
            // connection slot forever. A server that stops also ends the handshakes in progress.
            using (var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                timeoutCts.CancelAfter(options.HandshakeTimeout);
                await sslStream.AuthenticateAsServerAsync(authOptions, timeoutCts.Token).ConfigureAwait(false);
            }

            clientCertificate = sslStream.RemoteCertificate is null
                ? null
                : new X509Certificate2(sslStream.RemoteCertificate);

            // A certificate with a broken role extension is not the same as one without a role:
            // the connection is refused instead of continuing with the NULL role.
            if (!ModbusRoleCertificate.TryGetRole(clientCertificate, out var role))
                throw new AuthenticationException("The Modbus role extension of the client certificate is malformed.");

            var session = new ModbusSecureSession(options, role, clientCertificate);

            logger.LogInformation(
                ModbusSecurityEventIds.ConnectionEstablished,
                "Secure connection established: client {RemoteEndPoint}, subject {Subject}, thumbprint {Thumbprint}, role {Role}, {Protocol}, {CipherSuite}",
                tcpClient.Client.RemoteEndPoint,
                clientCertificate is null ? "(no certificate)" : LogText.Sanitize(clientCertificate.Subject),
                clientCertificate?.Thumbprint ?? "-",
                role is null ? "(none)" : LogText.Sanitize(role),
                sslStream.SslProtocol,
#if NET8_0_OR_GREATER
                sslStream.NegotiatedCipherSuite);
#else
                sslStream.CipherAlgorithm);
#endif

            return (sslStream, session);
        }
        catch (Exception ex)
        {
            // Dispose everything on any failure (handshake abort/timeout or role extraction), so the
            // SslStream and the per-connection certificate copy never leak.
            clientCertificate?.Dispose();
            sslStream.Dispose();

            // name the reason of the built-in validation, for the log of the server
            if (ex is AuthenticationException && rejection.Value is not null)
                throw new AuthenticationException($"The client certificate was rejected: {rejection.Value}.", ex);

            throw;
        }
    }

    // Cipher-suite enforcement is only available on net8.0 (CipherSuitesPolicy is not part of the
    // netstandard2.1 surface) and not on Windows (Schannel throws on CipherSuitesPolicy).
    private static void ApplyCipherSuites(SslClientAuthenticationOptions authOptions, ModbusTcpSecurityOptions options)
    {
#if NET8_0_OR_GREATER
        if (options.EnforceSpecCipherSuites && !RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            authOptions.CipherSuitesPolicy = new CipherSuitesPolicy(SpecCipherSuites);
#endif
    }

    private static void ApplyCipherSuites(SslServerAuthenticationOptions authOptions, ModbusTcpSecurityOptions options)
    {
#if NET8_0_OR_GREATER
        if (options.EnforceSpecCipherSuites && !RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            authOptions.CipherSuitesPolicy = new CipherSuitesPolicy(SpecCipherSuites);
#endif
    }

#if NET8_0_OR_GREATER
    // Modbus Security mandatory minimum (TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) plus other modern
    // AEAD suites (ECDSA variants and the TLS 1.3 suites).
    private static readonly System.Net.Security.TlsCipherSuite[] SpecCipherSuites =
    {
        System.Net.Security.TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        System.Net.Security.TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        System.Net.Security.TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        System.Net.Security.TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        System.Net.Security.TlsCipherSuite.TLS_AES_128_GCM_SHA256,
        System.Net.Security.TlsCipherSuite.TLS_AES_256_GCM_SHA384,
        System.Net.Security.TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256,
    };
#endif
}
#endif
