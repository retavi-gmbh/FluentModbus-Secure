using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using FluentModbus;

// Maps command line options of the host to the security options of the library. Kept in one place
// because this is the part that changes when the library's options change.
internal static class HostSecurity
{
    public static void ApplyServerOptions(ModbusTcpServerSecurityOptions securityOptions, HostOptions options)
    {
        // Clients without a role are rejected by default; this lets them reach the callback.
        if (options.Has("allow-null-role"))
            securityOptions.DenyByDefault = false;

        if (options.Has("intermediate"))
            securityOptions.IntermediateCertificates = LoadPem(options.Get("intermediate"));

        // An authorization callback is mandatory. Without --authorize-roles everything is allowed.
        securityOptions.Authorize = _ => true;

        if (options.TryGetInt("max-session-seconds", out var sessionSeconds))
            securityOptions.MaxSessionLifetime = TimeSpan.FromSeconds(sessionSeconds);

        if (options.TryGetInt("handshake-timeout-seconds", out var handshakeSeconds))
            securityOptions.HandshakeTimeout = TimeSpan.FromSeconds(handshakeSeconds);

        if (options.TryGetInt("max-pending-handshakes-per-address", out var perAddress))
            securityOptions.MaxPendingHandshakesPerAddress = perAddress;

        ApplyRevocationOptions(securityOptions, options);

        if (options.Has("no-client-certificate"))
            securityOptions.RequireClientCertificate = false;

        if (options.Has("enforce-ciphers"))
            securityOptions.EnforceSpecCipherSuites = true;

        if (options.Has("tls13-only"))
            securityOptions.SslProtocols = SslProtocols.Tls13;

        if (options.Has("tls12-only"))
            securityOptions.SslProtocols = SslProtocols.Tls12;

        // Example roles-to-rights mapping: "operator" may do everything, every other role may only
        // read. A throwing callback can be requested to test the error handling.
        if (options.Has("authorize-roles"))
        {
            securityOptions.Authorize = context =>
            {
                if (context.Role == "thrower")
                    throw new InvalidOperationException("The authorization callback failed.");

                if (context.Role == "operator")
                    return true;

                return context.FunctionCode is
                    ModbusFunctionCode.ReadHoldingRegisters or
                    ModbusFunctionCode.ReadInputRegisters or
                    ModbusFunctionCode.ReadCoils or
                    ModbusFunctionCode.ReadDiscreteInputs;
            };
        }
    }

    public static void ApplyClientOptions(ModbusTcpClientSecurityOptions securityOptions, HostOptions options)
    {
        ApplyRevocationOptions(securityOptions, options);

        if (options.Has("no-server-name-check"))
            securityOptions.ValidateServerName = false;

        if (options.Has("intermediate"))
            securityOptions.IntermediateCertificates = LoadPem(options.Get("intermediate"));

        if (options.Has("tls12-only"))
            securityOptions.SslProtocols = SslProtocols.Tls12;
    }

    // --crl <file>[,<file>...] turns the offline revocation check on
    private static void ApplyRevocationOptions(ModbusTcpSecurityOptions securityOptions, HostOptions options)
    {
        if (!options.Has("crl"))
            return;

        securityOptions.RevocationMode = ModbusRevocationMode.Offline;
        securityOptions.RevocationLists = LoadRevocationLists(options.Get("crl"));
        securityOptions.AllowExpiredRevocationLists = options.Has("allow-expired-crl");
    }

    public static ModbusCertificateRevocationList[] LoadRevocationLists(string paths)
        => paths.Split(',', StringSplitOptions.RemoveEmptyEntries).Select(ModbusCertificateRevocationList.LoadFromFile).ToArray();

    private static X509Certificate2Collection LoadPem(string path)
    {
        var collection = new X509Certificate2Collection();
        collection.ImportFromPemFile(path);
        return collection;
    }
}
