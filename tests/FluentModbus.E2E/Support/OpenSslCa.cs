using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;
using FluentModbus.Tests;

namespace FluentModbus.E2E;

/// <summary>
/// Runs a CA of the fixture with <c>openssl ca</c>, to obtain revocation lists that were produced
/// by another implementation than the one that reads them.
/// </summary>
internal sealed class OpenSslCa
{
    private readonly PkiFixture _pki;
    private readonly string _directory;
    private readonly string _certificate;
    private readonly string _key;
    private readonly string _config;
    private int _counter;

    public OpenSslCa(PkiFixture pki, string name, X509Certificate2 ca)
    {
        _pki = pki;
        _directory = pki.File_("openssl-ca-" + name + "-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_directory);

        _certificate = Path.Combine(_directory, "ca.pem");
        _key = Path.Combine(_directory, "ca.key");
        _config = Path.Combine(_directory, "ca.cnf");

        File.WriteAllText(_certificate, TestPki.ToPem(ca));
        File.WriteAllText(_key, TestPki.PrivateKeyToPem(ca));
        File.WriteAllText(Path.Combine(_directory, "index.txt"), "");
        File.WriteAllText(Path.Combine(_directory, "crlnumber"), "01\n");

        File.WriteAllText(_config, string.Join('\n',
            "[ ca ]",
            "default_ca = this_ca",
            "[ this_ca ]",
            // with forward slashes: a backslash is an escape character in this file
            $"database = {Path.Combine(_directory, "index.txt").Replace('\\', '/')}",
            $"crlnumber = {Path.Combine(_directory, "crlnumber").Replace('\\', '/')}",
            "default_md = sha256",
            "default_crl_days = 7",
            "crl_extensions = crl_ext",
            "[ crl_ext ]",
            "authorityKeyIdentifier = keyid:always",
            ""));
    }

    /// <summary>Marks the certificate of the fixture with the given name as revoked.</summary>
    public void Revoke(string certificateName)
        => Run("ca", "-config", _config, "-cert", _certificate, "-keyfile", _key, "-revoke", _pki.Pem(certificateName));

    /// <summary>Issues a revocation list with what has been revoked so far and returns its path.</summary>
    public string IssueList(bool der = false, string? validity = null)
    {
        var pem = Path.Combine(_directory, $"list-{++_counter}.pem");
        var arguments = new List<string> { "ca", "-config", _config, "-cert", _certificate, "-keyfile", _key, "-gencrl", "-out", pem };

        // e.g. "-crlsec 1" for a list that expires at once
        if (validity is not null)
            arguments.AddRange(validity.Split(' '));

        Run(arguments.ToArray());

        if (!der)
            return pem;

        var derPath = Path.ChangeExtension(pem, ".der");
        Run("crl", "-in", pem, "-outform", "DER", "-out", derPath);

        return derPath;
    }

    private static void Run(params string[] arguments)
    {
        var startInfo = new ProcessStartInfo("openssl") { RedirectStandardError = true, RedirectStandardOutput = true, UseShellExecute = false };

        foreach (var argument in arguments)
            startInfo.ArgumentList.Add(argument);

        using var process = Process.Start(startInfo)!;
        var error = process.StandardError.ReadToEnd();
        process.StandardOutput.ReadToEnd();
        process.WaitForExit();

        if (process.ExitCode != 0)
            throw new InvalidOperationException($"openssl {string.Join(' ', arguments)} failed: {error}");
    }
}
