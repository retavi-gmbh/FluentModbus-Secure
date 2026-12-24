namespace FluentModbus.E2E;

/// <summary>Starts the programs taking part in an end-to-end test.</summary>
internal static class Programs
{
    /// <summary>
    /// Returns the log of a host server once it matches the pattern. A rejected handshake is
    /// logged after the client has already seen its connection fail, so the entry may not be
    /// there yet when the client returns. Gives the log as it is after the timeout.
    /// </summary>
    public static string WaitForLog(ManagedProcess server, string pattern, int timeoutMilliseconds = 5000)
    {
        var stopwatch = System.Diagnostics.Stopwatch.StartNew();

        while (true)
        {
            var log = server.Command("log");

            if (System.Text.RegularExpressions.Regex.IsMatch(log, pattern) || stopwatch.ElapsedMilliseconds > timeoutMilliseconds)
                return log;

            Thread.Sleep(50);
        }
    }

    public static ManagedProcess StartHost(string mode, int port, params string[] arguments)
    {
        var all = new List<string> { E2EEnvironment.HostAssembly, mode, "--port", port.ToString() };
        all.AddRange(arguments);

        return ManagedProcess.Start("dotnet", all, new Dictionary<string, string> { ["DOTNET_ROLL_FORWARD"] = "LatestMajor" });
    }

    /// <summary>Starts our server in its own process and waits until it listens.</summary>
    public static ManagedProcess StartServer(PkiFixture pki, int port, params string[] arguments)
        => StartServerWithCertificate(pki, port, "server", arguments);

    public static ManagedProcess StartServerWithCertificate(PkiFixture pki, int port, string certificate, params string[] arguments)
    {
        var all = new List<string> { "--pfx", pki.Pfx(certificate), "--ca", pki.CaPem };
        all.AddRange(arguments);

        var server = StartHost("server", port, all.ToArray());
        var line = server.ExpectLine(TimeSpan.FromSeconds(30));

        if (line != "READY")
            throw new InvalidOperationException($"The server host did not start: {line}\n{server.StandardError}");

        return server;
    }

    /// <summary>Starts our client in its own process. The first output line is READY or CONNECT-ERR.</summary>
    public static ManagedProcess StartClient(PkiFixture pki, int port, string? certificate, params string[] arguments)
    {
        var all = new List<string> { "--ca", pki.CaPem };

        if (certificate is not null)
        {
            all.Add("--pfx");
            all.Add(pki.Pfx(certificate));
        }

        all.AddRange(arguments);

        return StartHost("client", port, all.ToArray());
    }

    /// <summary>Runs the pymodbus client to completion and returns its output lines.</summary>
    public static string[] RunPymodbusClient(PkiFixture pki, int port, string? certificate, params string[] operations)
        => RunPymodbusClient(pki, port, certificate, unit: 1, operations);

    public static string[] RunPymodbusClient(PkiFixture pki, int port, string? certificate, int unit, string[] operations)
    {
        var all = new List<string> { Path.Combine(E2EEnvironment.ScriptsDirectory, "pymodbus_client.py"), "--port", port.ToString(), "--ca", pki.CaPem, "--unit", unit.ToString() };

        if (certificate is not null)
        {
            // a chain file is used when the fixture wrote one
            all.Add("--cert");
            all.Add(File.Exists(pki.ChainPem(certificate)) ? pki.ChainPem(certificate) : pki.Pem(certificate));
            all.Add("--key");
            all.Add(pki.Key(certificate));
        }

        all.AddRange(operations);

        using var process = ManagedProcess.Start(E2EEnvironment.Python, all);

        if (!process.WaitForExit(TimeSpan.FromSeconds(60)))
            throw new TimeoutException($"The pymodbus client did not finish.\n{process.StandardOutput}\n{process.StandardError}");

        var lines = process.StandardOutput.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        // pymodbus reports the reason for a failed connection only in its log
        if (lines.Length > 0 && lines[0] == "CONNECT-ERR not connected")
            lines[0] += ": " + process.StandardError.Trim().Replace('\n', ' ');

        return lines;
    }

    public static ManagedProcess StartPymodbusServer(PkiFixture pki, int port, string certificate = "server", string? ca = null)
    {
        var server = ManagedProcess.Start(E2EEnvironment.Python, new[]
        {
            Path.Combine(E2EEnvironment.ScriptsDirectory, "pymodbus_server.py"),
            "--port", port.ToString(),
            "--ca", ca ?? pki.CaPem,
            "--cert", pki.Pem(certificate),
            "--key", pki.Key(certificate)
        });

        var line = server.ExpectLine(TimeSpan.FromSeconds(30));

        if (line != "READY")
            throw new InvalidOperationException($"The pymodbus server did not start: {line}\n{server.StandardError}");

        return server;
    }

    /// <summary>
    /// Runs <c>openssl s_client</c> against the given port. The optional request is written to the
    /// TLS connection; everything the peer sends back is returned as bytes.
    /// </summary>
    public static OpenSslResult RunOpenSslClient(PkiFixture pki, int port, string? certificate, string[] extraArguments, byte[]? request = null)
    {
        var all = new List<string> { "s_client", "-connect", $"127.0.0.1:{port}", "-CAfile", pki.CaPem, "-brief", "-quiet", "-no_ign_eof", "-servername", "localhost" };

        if (certificate is not null)
        {
            all.Add("-cert");
            all.Add(pki.Pem(certificate));
            all.Add("-key");
            all.Add(pki.Key(certificate));

            if (File.Exists(pki.ChainPem(certificate)))
            {
                all.Add("-cert_chain");
                all.Add(pki.Pem("intermediate"));
            }
        }

        all.AddRange(extraArguments);

        var startInfo = new System.Diagnostics.ProcessStartInfo("openssl")
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };

        foreach (var argument in all)
            startInfo.ArgumentList.Add(argument);

        using var process = System.Diagnostics.Process.Start(startInfo)!;

        var errorTask = process.StandardError.ReadToEndAsync();
        var output = new MemoryStream();
        var outputTask = process.StandardOutput.BaseStream.CopyToAsync(output);

        try
        {
            if (request is not null)
            {
                // give the handshake time to finish before the application data is written
                Thread.Sleep(700);
                process.StandardInput.BaseStream.Write(request, 0, request.Length);
                process.StandardInput.BaseStream.Flush();
                Thread.Sleep(1200);
            }

            process.StandardInput.Close();
        }
        catch (IOException)
        {
            // the process has already ended because the handshake failed
        }

        if (!process.WaitForExit(15000))
            process.Kill(entireProcessTree: true);

        process.WaitForExit();
        outputTask.Wait(5000);

        return new OpenSslResult(process.ExitCode, errorTask.Result, output.ToArray());
    }
}

internal sealed record OpenSslResult(int ExitCode, string Diagnostics, byte[] Received);
