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
            options.TrustedPeerCertificates is { Count: > 0 } ||
            options.UseSystemTrustStore;

        if (options.RequireClientCertificate && !hasTrustDecision)
        {
            throw new ArgumentException(
                $"The server does not know which client certificates to trust. Set {nameof(ModbusTcpSecurityOptions.TrustedRootCertificates)}, " +
                $"{nameof(ModbusTcpSecurityOptions.TrustedPeerCertificates)} or a {nameof(ModbusTcpSecurityOptions.RemoteCertificateValidationCallback)}, or opt into the trust store of the operating system " +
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

        var usesBuiltInValidation = options.RemoteCertificateValidationCallback is null;
        var hasTrustedRoots = options.TrustedRootCertificates is { Count: > 0 };

#if !NET8_0_OR_GREATER
        if (options.IntermediateCertificates is { Count: > 0 })
            throw new PlatformNotSupportedException("Sending intermediate certificates requires the net8.0 build of this library.");

        if (options.RevocationMode == ModbusRevocationMode.Offline)
            throw new PlatformNotSupportedException("The offline revocation check requires the net8.0 build of this library.");

        // Without a way to declare the private CA as trusted, the operating system does not
        // fetch revocation information for its certificates.
        if (options.RevocationMode == ModbusRevocationMode.Online && usesBuiltInValidation && hasTrustedRoots)
            throw new PlatformNotSupportedException($"The online revocation check together with {nameof(ModbusTcpSecurityOptions.TrustedRootCertificates)} requires the net8.0 build of this library.");
#else
        if (options.RevocationMode == ModbusRevocationMode.Offline)
        {
            // The offline check is part of the built-in validation against the trusted certificates.
            if (!usesBuiltInValidation || !hasTrustedRoots)
                throw new ArgumentException($"The offline revocation check requires {nameof(ModbusTcpSecurityOptions.TrustedRootCertificates)} and cannot be combined with a custom validation callback.", nameof(options));

            if (options.RevocationLists is null)
                throw new ArgumentException($"The offline revocation check requires {nameof(ModbusTcpSecurityOptions.RevocationLists)}.", nameof(options));
        }

        if (options.RevocationMode == ModbusRevocationMode.Online && usesBuiltInValidation && hasTrustedRoots)
        {
            // The operating system only fetches revocation information for a chain that ends in
            // a root it was told to trust, and a root is a self-signed certificate.
            foreach (var trusted in options.TrustedRootCertificates!)
            {
                if (!trusted.SubjectName.RawData.AsSpan().SequenceEqual(trusted.IssuerName.RawData))
                {
                    throw new ArgumentException(
                        $"The online revocation check requires that {nameof(ModbusTcpSecurityOptions.TrustedRootCertificates)} only contains self-signed root certificates; " +
                        $"'{LogText.Sanitize(trusted.Subject)}' is not one. Use the offline check to trust an intermediate CA directly.",
                        nameof(options));
                }
            }
        }
#endif
    }

    /// <summary>
    /// Builds a peer-certificate validation callback. If the user provided one, it is used as-is.
    /// Otherwise, if trusted certificates are given, the peer certificate is validated against
    /// exactly those (typical for private-CA Modbus deployments). If neither is set,
    /// <see langword="null"/> is returned so the operating system's default validation applies.
    /// </summary>
    /// <param name="options">The options of the validating side.</param>
    /// <param name="requireNameMatch">When true, a certificate name mismatch is also rejected (server-name validation on the client).</param>
    /// <param name="allowNoCertificate">When true, a peer without a certificate is accepted (a server that does not require client certificates).</param>
    /// <param name="requiredUsage">The extended key usage the peer certificate must be valid for.</param>
    /// <param name="outcome">Receives the reason when the built-in validation rejects a certificate, and what it found out otherwise.</param>
    public static RemoteCertificateValidationCallback? BuildValidationCallback(
        ModbusTcpSecurityOptions options,
        bool requireNameMatch,
        bool allowNoCertificate,
        string requiredUsage,
        ValidationOutcome outcome)
    {
        if (options.RemoteCertificateValidationCallback is not null)
            return options.RemoteCertificateValidationCallback;

        var trustedRoots = options.TrustedRootCertificates;
        var trustedPeers = options.TrustedPeerCertificates;
        var hasTrustedRoots = trustedRoots is { Count: > 0 };
        var hasTrustedPeers = trustedPeers is { Count: > 0 };

        if (!hasTrustedRoots && !hasTrustedPeers)
            return null;

        return (sender, certificate, chain, sslPolicyErrors) =>
        {
            if (certificate is null)
                return allowNoCertificate || outcome.Reject("the peer presented no certificate");

            // Server-name validation (the subject alternative name must match the target host).
            if (requireNameMatch && (sslPolicyErrors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0)
                return outcome.Reject("the name in the certificate does not match the host the client connects to");

            using var peerCertificate = new X509Certificate2(certificate);
            var subject = LogText.Sanitize(peerCertificate.Subject);

            // A pinned certificate is trusted as it is; no chain has to lead anywhere.
            var isPinned = hasTrustedPeers && Contains(trustedPeers!, peerCertificate);

            using var customChain = new X509Chain();
            var policy = customChain.ChainPolicy;

            // Never fetch a missing issuer certificate from the address a certificate names: the
            // peer has not proven anything yet and would decide where this side connects to.
            DisableCertificateDownloads(policy);

            // A certificate issued for another purpose (for example a client certificate presented
            // by a server) must not be accepted, even though it chains to the same CA.
            policy.ApplicationPolicy.Add(new System.Security.Cryptography.Oid(requiredUsage));

            var toleratedStatus = X509ChainStatusFlags.NoError;

#if NET8_0_OR_GREATER
            if (!isPinned && hasTrustedRoots && options.RevocationMode == ModbusRevocationMode.Online)
            {
                // The operating system only fetches revocation information for a chain it
                // considers trusted, so the private roots are declared as the trusted roots of
                // this chain (the options were checked for self-signed roots).
                policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                policy.CustomTrustStore.AddRange(trustedRoots!);
                policy.RevocationMode = X509RevocationMode.Online;
                policy.RevocationFlag = X509RevocationFlag.ExcludeRoot;

                // The fetch runs inside the handshake but is not ended by its timeout.
                policy.UrlRetrievalTimeout = options.HandshakeTimeout;
            }
            else
#endif
            {
                // The offline check against the application's lists follows below.
                policy.RevocationMode = X509RevocationMode.NoCheck;

                // The trusted certificates are not in the system store, so the "unknown authority"
                // error is expected; that the chain contains a trusted certificate is verified below.
                policy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
                toleratedStatus = X509ChainStatusFlags.UntrustedRoot | X509ChainStatusFlags.PartialChain;

                if (hasTrustedRoots)
                    policy.ExtraStore.AddRange(trustedRoots!);
            }

            // Intermediate certificates the peer sent along. They are only candidates for building
            // the chain; they do not become trusted.
            if (chain is not null && !isPinned)
            {
                policy.ExtraStore.AddRange(chain.ChainPolicy.ExtraStore);

                foreach (var element in chain.ChainElements)
                    policy.ExtraStore.Add(element.Certificate);
            }

            try
            {
                if (!customChain.Build(peerCertificate) && !IsRejectedOnlyForCriticalRoleExtension(customChain, peerCertificate, toleratedStatus))
                {
                    var status = string.Join(", ", customChain.ChainStatus.Select(entry => entry.Status.ToString()).Distinct());
                    return outcome.Reject($"the certificate '{subject}' is not valid: {status}");
                }

                if (isPinned)
                {
                    outcome.ChainExpiresAtUtc = peerCertificate.NotAfter.ToUniversalTime();
                    return true;
                }

                if (!hasTrustedRoots)
                    return outcome.Reject($"the certificate '{subject}' is not one of the trusted peer certificates");

                // Every link of the built chain is signature-checked, so the chain is anchored if
                // one of the certificates ABOVE the peer certificate is a trusted one. The peer
                // certificate itself does not count: the trusted certificates are authorities, and
                // a certificate that is meant to be trusted as a peer could otherwise be used by
                // its holder to issue certificates with any role.
                var anchorIndex = -1;

                for (var i = 1; i < customChain.ChainElements.Count && anchorIndex < 0; i++)
                {
                    if (Contains(trustedRoots!, customChain.ChainElements[i].Certificate))
                        anchorIndex = i;
                }

                if (anchorIndex < 0)
                {
                    return Contains(trustedRoots!, peerCertificate)
                        ? outcome.Reject(
                            $"the certificate '{subject}' is listed in {nameof(ModbusTcpSecurityOptions.TrustedRootCertificates)}, which holds certificate authorities; " +
                            $"to trust a single peer certificate, add it to {nameof(ModbusTcpSecurityOptions.TrustedPeerCertificates)}")
                        : outcome.Reject($"the certificate '{subject}' was not issued by a trusted CA");
                }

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
                            return outcome.Reject(reason);
                    }
                }
#endif

                // the connection must not outlive any certificate it was accepted for
                var expiresAt = DateTime.MaxValue;

                for (var i = 0; i <= anchorIndex; i++)
                {
                    var notAfter = customChain.ChainElements[i].Certificate.NotAfter.ToUniversalTime();

                    if (notAfter < expiresAt)
                        expiresAt = notAfter;
                }

                outcome.ChainExpiresAtUtc = expiresAt;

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

    private static bool Contains(X509Certificate2Collection certificates, X509Certificate2 certificate)
    {
        var rawData = certificate.RawData;

        foreach (var candidate in certificates)
        {
            if (candidate.RawData.AsSpan().SequenceEqual(rawData))
                return true;
        }

        return false;
    }

    // critical extensions every platform processes
    private static readonly string[] _knownCriticalExtensions =
    {
        "2.5.29.15", // key usage
        "2.5.29.17", // subject alternative name
        "2.5.29.19", // basic constraints
        "2.5.29.37"  // extended key usage
    };

    /// <summary>
    /// A role extension that is marked critical is unknown to the operating system, which
    /// therefore rejects the certificate. This library does process the extension. The rejection
    /// is overruled only if it is the single objection, concerns the peer certificate alone, and
    /// the role extension is the only critical extension the platform might not know.
    /// </summary>
    private static bool IsRejectedOnlyForCriticalRoleExtension(X509Chain chain, X509Certificate2 peerCertificate, X509ChainStatusFlags toleratedStatus)
    {
        const X509ChainStatusFlags unsupportedExtension = X509ChainStatusFlags.HasNotSupportedCriticalExtension;

        var status = X509ChainStatusFlags.NoError;

        foreach (var entry in chain.ChainStatus)
            status |= entry.Status;

        if ((status & unsupportedExtension) == 0 || (status & ~(toleratedStatus | unsupportedExtension)) != 0)
            return false;

        if (chain.ChainElements.Count == 0)
            return false;

        for (var i = 1; i < chain.ChainElements.Count; i++)
        {
            foreach (var entry in chain.ChainElements[i].ChainElementStatus)
            {
                if ((entry.Status & unsupportedExtension) != 0)
                    return false;
            }
        }

        var hasCriticalRole = false;

        foreach (var extension in peerCertificate.Extensions)
        {
            if (!extension.Critical)
                continue;

            if (extension.Oid?.Value == ModbusRoleCertificate.RoleOid)
                hasCriticalRole = true;

            else if (Array.IndexOf(_knownCriticalExtensions, extension.Oid?.Value) < 0)
                return false;
        }

        return hasCriticalRole;
    }

    private static void DisableCertificateDownloads(X509ChainPolicy policy)
    {
#if NET8_0_OR_GREATER
        policy.DisableCertificateDownloads = true;
#else
        // not part of netstandard2.1, but there on the runtimes that have the feature
        typeof(X509ChainPolicy).GetProperty("DisableCertificateDownloads")?.SetValue(policy, true);
#endif
    }

    /// <summary>
    /// The policy for the chain SslStream builds on its own before it calls the validation
    /// callback. It must not fetch issuer certificates either.
    /// </summary>
    private static X509ChainPolicy CreateTransportChainPolicy(ModbusTcpSecurityOptions options, bool hasBuiltInValidation)
    {
        var policy = new X509ChainPolicy();

        DisableCertificateDownloads(policy);

        // The built-in validation checks revocation itself. Otherwise this chain is the one that
        // counts (trust store of the operating system) or the one a custom callback is given.
        policy.RevocationMode = !hasBuiltInValidation && options.RevocationMode == ModbusRevocationMode.Online
            ? X509RevocationMode.Online
            : X509RevocationMode.NoCheck;

        policy.RevocationFlag = X509RevocationFlag.ExcludeRoot;

        return policy;
    }

    private static bool HasBuiltInValidation(ModbusTcpSecurityOptions options)
    {
        return
            options.RemoteCertificateValidationCallback is null &&
            (options.TrustedRootCertificates is { Count: > 0 } || options.TrustedPeerCertificates is { Count: > 0 });
    }

    /// <summary>Carries the result of the built-in validation out of the validation callback.</summary>
    public sealed class ValidationOutcome
    {
        /// <summary>Why the certificate was rejected.</summary>
        public string? RejectionReason { get; private set; }

        /// <summary>The earliest end of validity among the certificates the chain was accepted for.</summary>
        public DateTime? ChainExpiresAtUtc { get; set; }

        public bool Reject(string reason)
        {
            // The reason names the subject of the certificate, which the peer chooses. It ends
            // up in exception messages and log entries.
            RejectionReason = LogText.Sanitize(reason, maxLength: 1024);
            return false;
        }
    }

    /// <summary>
    /// Wraps the given network stream in a client-side <see cref="SslStream"/> and performs the
    /// TLS handshake (blocking, matching the synchronous client connect flow).
    /// </summary>
    public static Stream UpgradeClient(NetworkStream innerStream, ModbusTcpClientSecurityOptions options, string targetHost)
    {
        var outcome = new ValidationOutcome();
        var validationCallback = BuildValidationCallback(options, options.ValidateServerName, allowNoCertificate: false, ServerAuthenticationOid, outcome);

        var sslStream = new SslStream(innerStream, leaveInnerStreamOpen: false, validationCallback);
        var chainPolicy = CreateTransportChainPolicy(options, HasBuiltInValidation(options));

        var authOptions = new SslClientAuthenticationOptions
        {
            TargetHost = options.TargetHost ?? targetHost,
            EnabledSslProtocols = options.SslProtocols,
            CertificateRevocationCheckMode = chainPolicy.RevocationMode,

            // the server must ask for the client certificate in the initial handshake
            AllowRenegotiation = false
        };

#if NET8_0_OR_GREATER
        authOptions.CertificateChainPolicy = chainPolicy;
#else
        // not part of netstandard2.1, but there on the runtimes that have the feature
        typeof(SslClientAuthenticationOptions).GetProperty("CertificateChainPolicy")?.SetValue(authOptions, chainPolicy);
#endif

        if (options.Certificate is not null)
        {
#if NET8_0_OR_GREATER
            // the context also carries the intermediate certificates to send
            authOptions.ClientCertificateContext = SslStreamCertificateContext.Create(options.Certificate, options.IntermediateCertificates, offline: true);
#else
            // Given as a plain certificate, SslStream looks for its issuers on its own and fetches
            // them from the address the certificate names.
            var context = TryCreateOfflineCertificateContext(options.Certificate);
            var contextProperty = typeof(SslClientAuthenticationOptions).GetProperty("ClientCertificateContext");

            if (context is not null && contextProperty is not null)
                contextProperty.SetValue(authOptions, context);

            else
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
        catch (AuthenticationException ex) when (outcome.RejectionReason is not null)
        {
            sslStream.Dispose();
            throw new AuthenticationException($"The server certificate was rejected: {outcome.RejectionReason}.", ex);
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
        return TryCreateOfflineCertificateContext(options.Certificate);
#endif
    }

#if !NET8_0_OR_GREATER
    /// <summary>
    /// The certificate this side presents, prepared so that SslStream does not go looking for its
    /// issuers on the network. The type is not part of netstandard2.1, but there on the runtimes
    /// that have the feature (.NET 5 and later); elsewhere the result is <see langword="null"/>.
    /// </summary>
    private static object? TryCreateOfflineCertificateContext(X509Certificate2 certificate)
    {
        try
        {
            var create = typeof(SslStream).Assembly
                .GetType("System.Net.Security.SslStreamCertificateContext")?
                .GetMethod("Create", new[] { typeof(X509Certificate2), typeof(X509Certificate2Collection), typeof(bool) });

            return create?.Invoke(null, new object?[] { certificate, null, true });
        }
        catch (Exception)
        {
            // The certificate is then passed the plain way, which reports what is wrong with it.
            return null;
        }
    }
#endif

    /// <summary>
    /// Wraps the accepted TCP client's stream in a server-side <see cref="SslStream"/>, performs the
    /// mutual-TLS handshake, and extracts the client's certificate role into a
    /// <see cref="ModbusSecureSession"/>.
    /// </summary>
    public static async Task<(Stream Stream, object? Session)> UpgradeServerAsync(TcpClient tcpClient, ModbusTcpServerSecurityOptions options, object? serverContext, ILogger logger, CancellationToken cancellationToken)
    {
        var outcome = new ValidationOutcome();
        var validationCallback = BuildValidationCallback(options, requireNameMatch: false, allowNoCertificate: !options.RequireClientCertificate, ClientAuthenticationOid, outcome);

        // Without a callback SslStream validates against the trust store of the operating system.
        // That must be a decision of the application, never the result of an empty collection.
        if (validationCallback is null && options.RequireClientCertificate && !options.UseSystemTrustStore)
            throw new AuthenticationException("The server has no certificates to validate client certificates against.");

        var sslStream = new SslStream(tcpClient.GetStream(), leaveInnerStreamOpen: false, validationCallback);
        var chainPolicy = CreateTransportChainPolicy(options, HasBuiltInValidation(options));

        X509Certificate2? clientCertificate = null;

        var authOptions = new SslServerAuthenticationOptions
        {
            ClientCertificateRequired = options.RequireClientCertificate,
            EnabledSslProtocols = options.SslProtocols,
            CertificateRevocationCheckMode = chainPolicy.RevocationMode,
            AllowRenegotiation = false
        };

#if NET8_0_OR_GREATER
        authOptions.CertificateChainPolicy = chainPolicy;
#else
        // not part of netstandard2.1, but there on the runtimes that have the feature
        typeof(SslServerAuthenticationOptions).GetProperty("CertificateChainPolicy")?.SetValue(authOptions, chainPolicy);
#endif

#if NET8_0_OR_GREATER
        authOptions.ServerCertificateContext = (SslStreamCertificateContext)serverContext!;
#else
        var contextProperty = typeof(SslServerAuthenticationOptions).GetProperty("ServerCertificateContext");

        if (serverContext is not null && contextProperty is not null)
            contextProperty.SetValue(authOptions, serverContext);

        else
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

            var session = new ModbusSecureSession(options, role, clientCertificate, outcome.ChainExpiresAtUtc);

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
            if (ex is AuthenticationException && outcome.RejectionReason is not null)
                throw new AuthenticationException($"The client certificate was rejected: {outcome.RejectionReason}.", ex);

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
