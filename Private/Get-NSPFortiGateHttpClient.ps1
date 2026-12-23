function Get-NSPFortiGateHttpClient {
    # An HttpClient that never follows redirects. Without a pin, the certificate must be valid for
    # the address in the usual way. With one, the certificate must have exactly that SHA-256
    # fingerprint. The check is compiled because a script block cannot run on the TLS thread.
    param([string]$CertificateFingerprint, [int]$TimeoutSeconds = 20)

    if (-not ('NSP.FortiGate.PinnedHandler' -as [type])) {
        Add-Type -AssemblyName System.Net.Http
        $references = if ($PSVersionTable.PSVersion.Major -ge 6) {
            'System.Net.Http', 'System.Net.Security', 'System.Net.Primitives', 'System.Security.Cryptography', 'System.Runtime'
        } else { 'System.Net.Http' }
        Add-Type -ReferencedAssemblies $references -TypeDefinition @'
using System;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
namespace NSP.FortiGate {
    public class PinnedHandler : HttpClientHandler {
        private readonly string pin;
        public string PresentedFingerprint { get; private set; }
        public PinnedHandler(string pin) {
            this.pin = pin;
            AllowAutoRedirect = false;
            UseCookies = false;
            ServerCertificateCustomValidationCallback = Check;
        }
        private bool Check(HttpRequestMessage request, X509Certificate2 certificate, X509Chain chain, SslPolicyErrors errors) {
            if (certificate == null) { return false; }
            using (SHA256 sha = SHA256.Create()) {
                PresentedFingerprint = BitConverter.ToString(sha.ComputeHash(certificate.RawData)).Replace("-", "");
            }
            if (!string.IsNullOrEmpty(pin)) { return string.Equals(pin, PresentedFingerprint, StringComparison.OrdinalIgnoreCase); }
            return errors == SslPolicyErrors.None;
        }
    }
}
'@
    }
    $handler = New-Object NSP.FortiGate.PinnedHandler -ArgumentList $CertificateFingerprint
    if ($PSVersionTable.PSVersion.Major -lt 6) { $handler.SslProtocols = [Security.Authentication.SslProtocols]::Tls12 }
    $client = New-Object System.Net.Http.HttpClient -ArgumentList $handler
    $client.Timeout = [TimeSpan]::FromSeconds($TimeoutSeconds)
    [pscustomobject]@{ Client = $client; Handler = $handler }
}
