using System.Security.Cryptography.X509Certificates;
using FluentModbus.Tests;

namespace FluentModbus.E2E;

/// <summary>
/// One set of certificates per test class, written to a temporary directory as PEM (for the foreign
/// programs) and PFX (for the host process). The directory is deleted afterwards.
/// </summary>
public sealed class PkiFixture : IDisposable
{
    private readonly List<X509Certificate2> _certificates = new();

    public PkiFixture()
    {
        Directory = Path.Combine(Path.GetTempPath(), "fluentmodbus-e2e-" + Guid.NewGuid().ToString("N"));
        System.IO.Directory.CreateDirectory(Directory);

        Root = Track(TestPki.CreateRootCa());
        OtherRoot = Track(TestPki.CreateRootCa("FluentModbus Test Other CA"));

        Write("ca", Root, withKey: false);
        Write("other-ca", OtherRoot, withKey: false);

        Add("server", Root, CertificateSpec.Server());
        Add("operator", Root, CertificateSpec.Client("operator-client", "operator"));
        Add("reader", Root, CertificateSpec.Client("reader-client", "reader"));
        Add("norole", Root, CertificateSpec.Client("norole-client", role: null));
        Add("thrower", Root, CertificateSpec.Client("thrower-client", "thrower"));
        Add("rogue", OtherRoot, CertificateSpec.Client("rogue-client", "operator"));
        Add("rogue-server", OtherRoot, CertificateSpec.Server());
    }

    public string Directory { get; }

    public X509Certificate2 Root { get; }

    public X509Certificate2 OtherRoot { get; }

    public string CaPem => PathOf("ca.pem");

    public string Pem(string name) => PathOf(name + ".pem");

    public string Key(string name) => PathOf(name + ".key");

    public string Pfx(string name) => PathOf(name + ".pfx");

    /// <summary>Issues an additional certificate and writes it under the given name.</summary>
    internal X509Certificate2 Add(string name, X509Certificate2 issuer, CertificateSpec spec)
    {
        var certificate = Track(TestPki.Issue(issuer, spec));
        Write(name, certificate, withKey: true);

        return certificate;
    }

    internal void Write(string name, X509Certificate2 certificate, bool withKey)
    {
        File.WriteAllText(PathOf(name + ".pem"), TestPki.ToPem(certificate));

        if (withKey)
        {
            File.WriteAllText(PathOf(name + ".key"), TestPki.PrivateKeyToPem(certificate));
            File.WriteAllBytes(PathOf(name + ".pfx"), TestPki.ToPfx(certificate));
        }
    }

    internal X509Certificate2 Track(X509Certificate2 certificate)
    {
        _certificates.Add(certificate);
        return certificate;
    }

    private string PathOf(string fileName) => Path.Combine(Directory, fileName);

    public void Dispose()
    {
        foreach (var certificate in _certificates)
            certificate.Dispose();

        try { System.IO.Directory.Delete(Directory, recursive: true); }
        catch { /* best effort */ }
    }
}
