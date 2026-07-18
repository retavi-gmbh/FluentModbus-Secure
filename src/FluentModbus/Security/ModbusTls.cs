#if !NETSTANDARD2_0
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace FluentModbus;

/// <summary>
/// Internal helper that performs the TLS handshake for Modbus/TCP Security connections.
/// Uses only APIs available on both netstandard2.1 and net8.0 (cipher-suite enforcement is net8.0 only).
/// </summary>
internal static class ModbusTls
{
    /// <summary>
    /// Builds a peer-certificate validation callback. If the user provided one, it is used as-is.
    /// Otherwise, if a set of trusted roots is given, the peer certificate is validated against
    /// exactly those roots (typical for private-CA / self-signed Modbus deployments). If neither is
    /// set, <see langword="null"/> is returned so the operating system's default trust applies.
    /// </summary>
    /// <param name="userCallback">A user-supplied validation callback that, when set, fully replaces the built-in validation.</param>
    /// <param name="trustedRoots">The set of trusted root certificates to validate the peer against.</param>
    /// <param name="checkRevocation">Whether to check the peer certificate's revocation status.</param>
    /// <param name="requireNameMatch">When true, a certificate name mismatch is also rejected (server-name validation on the client).</param>
    public static RemoteCertificateValidationCallback? BuildValidationCallback(
        RemoteCertificateValidationCallback? userCallback,
        X509Certificate2Collection? trustedRoots,
        bool checkRevocation,
        bool requireNameMatch)
    {
        if (userCallback is not null)
            return userCallback;

        if (trustedRoots is null || trustedRoots.Count == 0)
            return null;

        return (sender, certificate, chain, sslPolicyErrors) =>
        {
            if (certificate is null)
                return false;

            // Optional strict server-name validation (SAN/CN must match TargetHost).
            if (requireNameMatch && (sslPolicyErrors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0)
                return false;

            using var customChain = new X509Chain();
            customChain.ChainPolicy.RevocationMode = checkRevocation ? X509RevocationMode.Online : X509RevocationMode.NoCheck;
            customChain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
            customChain.ChainPolicy.ExtraStore.AddRange(trustedRoots);

            using var peerCertificate = new X509Certificate2(certificate);
            var built = customChain.Build(peerCertificate);

            // Ensure the chain actually terminates at one of the trusted roots (AllowUnknownCertificateAuthority
            // suppresses the untrusted-root error, so we verify the root ourselves).
            var root = customChain.ChainElements[customChain.ChainElements.Count - 1].Certificate;
            var rootTrusted = false;

            foreach (var trusted in trustedRoots)
            {
                if (trusted.RawData.AsSpan().SequenceEqual(root.RawData))
                {
                    rootTrusted = true;
                    break;
                }
            }

            return built && rootTrusted;
        };
    }

    /// <summary>
    /// Wraps the given network stream in a client-side <see cref="SslStream"/> and performs the
    /// TLS handshake (blocking, matching the synchronous client connect flow).
    /// </summary>
    public static Stream UpgradeClient(NetworkStream innerStream, ModbusTcpClientSecurityOptions options, string targetHost)
    {
        var validationCallback = BuildValidationCallback(options.RemoteCertificateValidationCallback, options.TrustedRootCertificates, options.CheckCertificateRevocation, options.ValidateServerName);
        var sslStream = new SslStream(innerStream, leaveInnerStreamOpen: false, validationCallback);

        var clientCertificates = new X509CertificateCollection();

        if (options.Certificate is not null)
            clientCertificates.Add(options.Certificate);

        var authOptions = new SslClientAuthenticationOptions
        {
            TargetHost = options.TargetHost ?? targetHost,
            ClientCertificates = clientCertificates,
            EnabledSslProtocols = options.SslProtocols,
            CertificateRevocationCheckMode = options.CheckCertificateRevocation ? X509RevocationMode.Online : X509RevocationMode.NoCheck
        };

        ApplyCipherSuites(authOptions, options);

        try
        {
            // Bound the handshake with a cancellation token so a stalled server cannot block forever.
            using var timeoutCts = new CancellationTokenSource(options.HandshakeTimeout);
            sslStream.AuthenticateAsClientAsync(authOptions, timeoutCts.Token).GetAwaiter().GetResult();
        }
        catch
        {
            sslStream.Dispose();
            throw;
        }

        return sslStream;
    }

    /// <summary>
    /// Wraps the accepted TCP client's stream in a server-side <see cref="SslStream"/>, performs the
    /// mutual-TLS handshake, and extracts the client's certificate role into a
    /// <see cref="ModbusSecureSession"/>.
    /// </summary>
    public static async Task<(Stream Stream, object? Session)> UpgradeServerAsync(TcpClient tcpClient, ModbusTcpServerSecurityOptions options)
    {
        var validationCallback = BuildValidationCallback(options.RemoteCertificateValidationCallback, options.TrustedRootCertificates, options.CheckCertificateRevocation, requireNameMatch: false);
        var sslStream = new SslStream(tcpClient.GetStream(), leaveInnerStreamOpen: false, validationCallback);

        X509Certificate2? clientCertificate = null;

        var authOptions = new SslServerAuthenticationOptions
        {
            ServerCertificate = options.Certificate,
            ClientCertificateRequired = options.RequireClientCertificate,
            EnabledSslProtocols = options.SslProtocols,
            CertificateRevocationCheckMode = options.CheckCertificateRevocation ? X509RevocationMode.Online : X509RevocationMode.NoCheck
        };

        ApplyCipherSuites(authOptions, options);

        try
        {
            // Bound the handshake: a client that stalls the TLS handshake would otherwise hold its
            // connection slot forever.
            using (var timeoutCts = new CancellationTokenSource(options.HandshakeTimeout))
            {
                await sslStream.AuthenticateAsServerAsync(authOptions, timeoutCts.Token).ConfigureAwait(false);
            }

            clientCertificate = sslStream.RemoteCertificate is null
                ? null
                : new X509Certificate2(sslStream.RemoteCertificate);

            var role = ModbusRoleCertificate.GetRole(clientCertificate);
            var session = new ModbusSecureSession(options, role, clientCertificate);

            return (sslStream, session);
        }
        catch
        {
            // Dispose everything on any failure (handshake abort/timeout or role extraction), so the
            // SslStream and the per-connection certificate copy never leak.
            clientCertificate?.Dispose();
            sslStream.Dispose();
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
