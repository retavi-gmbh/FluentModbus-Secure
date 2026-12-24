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

        // certificates issued for the wrong purpose
        Add("server-usage-as-client", Root, new CertificateSpec { CommonName = "a-server", ExtendedKeyUsages = new[] { CertificateSpec.ServerAuth }, Role = "operator" });
        Add("client-usage-as-server", Root, new CertificateSpec { CommonName = "localhost", ExtendedKeyUsages = new[] { CertificateSpec.ClientAuth }, DnsNames = new[] { "localhost" }, IpAddresses = new[] { System.Net.IPAddress.Loopback } });

        // a server certificate for another host, and a client with a broken role extension
        Add("other-host-server", Root, new CertificateSpec { CommonName = "plc-17.example", ExtendedKeyUsages = new[] { CertificateSpec.ServerAuth }, DnsNames = new[] { "plc-17.example" } });
        Add("bad-role", Root, new CertificateSpec { CommonName = "bad-role-client", ExtendedKeyUsages = new[] { CertificateSpec.ClientAuth }, RawRoleExtension = new byte[] { 0x0C, 0x02, 0x41, 0x42, 0xFF, 0xFF } });

        // a two-level PKI
        Intermediate = Track(TestPki.CreateIntermediateCa(Root));
        Write("intermediate", Intermediate, withKey: false);

        AddWithChain("operator-2", Intermediate, CertificateSpec.Client("operator-2-client", "operator"));
        AddWithChain("server-2", Intermediate, CertificateSpec.Server());
    }

    public X509Certificate2 Intermediate { get; }

    /// <summary>
    /// Windows only: takes the intermediate CA of this fixture out of the store "Intermediate
    /// Certification Authorities", where .NET puts every intermediate certificate a side sends
    /// and where Windows looks when a peer does not send its chain. An earlier test of the same
    /// class that sent the chain would otherwise decide what a test without the chain sees.
    /// </summary>
    public void ForgetIntermediate() => TestPki.RemoveFromIntermediateStore(Intermediate);

    /// <summary>The certificate followed by its intermediate CA, as most programs expect a chain file.</summary>
    public string ChainPem(string name) => PathOf(name + "-chain.pem");

    private void AddWithChain(string name, X509Certificate2 issuer, CertificateSpec spec)
    {
        var certificate = Add(name, issuer, spec);
        File.WriteAllText(PathOf(name + "-chain.pem"), TestPki.ToPem(certificate) + "\n" + TestPki.ToPem(issuer) + "\n");
    }

    public string Directory { get; }

    /// <summary>A path inside the directory of the fixture.</summary>
    public string File_(string fileName) => PathOf(fileName);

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
