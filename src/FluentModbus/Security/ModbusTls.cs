#if !NETSTANDARD2_0
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;

namespace FluentModbus;

/// <summary>
/// Internal helper that performs the TLS handshake for Modbus/TCP Security connections.
/// Uses only APIs available on both netstandard2.1 and net8.0.
/// </summary>
internal static class ModbusTls
{
    /// <summary>
    /// Builds a peer-certificate validation callback. If the user provided one, it is used as-is.
    /// Otherwise, if a set of trusted roots is given, the peer certificate is validated against
    /// exactly those roots (typical for private-CA / self-signed Modbus deployments). If neither is
    /// set, <see langword="null"/> is returned so the operating system's default trust applies.
    /// </summary>
    public static RemoteCertificateValidationCallback? BuildValidationCallback(
        RemoteCertificateValidationCallback? userCallback,
        X509Certificate2Collection? trustedRoots,
        bool checkRevocation)
    {
        if (userCallback is not null)
            return userCallback;

        if (trustedRoots is null || trustedRoots.Count == 0)
            return null;

        return (sender, certificate, chain, sslPolicyErrors) =>
        {
            if (certificate is null)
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
        var validationCallback = BuildValidationCallback(options.RemoteCertificateValidationCallback, options.TrustedRootCertificates, options.CheckCertificateRevocation);
        var sslStream = new SslStream(innerStream, leaveInnerStreamOpen: false, validationCallback);

        try
        {
            var clientCertificates = new X509CertificateCollection();

            if (options.Certificate is not null)
                clientCertificates.Add(options.Certificate);

            // Bound the handshake: if it stalls, the timeout disposes the stream, which aborts the
            // blocking AuthenticateAsClient call.
            using (var timeoutCts = new CancellationTokenSource(options.HandshakeTimeout))
            using (timeoutCts.Token.Register(() => sslStream.Dispose()))
            {
                sslStream.AuthenticateAsClient(options.TargetHost ?? targetHost, clientCertificates, options.SslProtocols, options.CheckCertificateRevocation);
            }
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
        var validationCallback = BuildValidationCallback(options.RemoteCertificateValidationCallback, options.TrustedRootCertificates, options.CheckCertificateRevocation);
        var sslStream = new SslStream(tcpClient.GetStream(), leaveInnerStreamOpen: false, validationCallback);

        X509Certificate2? clientCertificate = null;

        try
        {
            // Bound the handshake: a client that stalls the TLS handshake would otherwise hold its
            // connection slot forever. The timeout disposes the stream, aborting the handshake.
            using (var timeoutCts = new CancellationTokenSource(options.HandshakeTimeout))
            using (timeoutCts.Token.Register(() => sslStream.Dispose()))
            {
                await sslStream
                    .AuthenticateAsServerAsync(options.Certificate, options.RequireClientCertificate, options.SslProtocols, options.CheckCertificateRevocation)
                    .ConfigureAwait(false);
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
}
#endif
