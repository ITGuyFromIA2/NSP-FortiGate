function Get-NSPFortiGateStatus {
    <#
    .SYNOPSIS
        Reads the live status of a FortiGate over its REST API: firmware, health, HA, licenses,
        certificates, VPN tunnels and interfaces. Read-only.
    .DESCRIPTION
        Sends GET requests only, to a fixed list of monitor endpoints. The API token comes from the
        NSP secret store (NSP.Bootstrap) or -ApiToken, and is sent in a header, never in the URL.

        Create the token on the FortiGate under System > Administrators > REST API Admin, with a
        read-only administrator profile and the trusted hosts limited to where this runs.

        A part the token cannot read, or the model does not have, is listed in Unavailable and the
        rest is still returned. Problems lists what needs attention: a newer patch on the running
        branch, high CPU or memory, HA out of sync, tunnels down, and licenses or certificates that
        have expired or soon will. An empty Problems list only covers the parts that could be read.

        Throws if the FortiGate cannot be reached or refuses the token.
    .PARAMETER ComputerName
        Host name or IPv4 address of the management interface.
    .PARAMETER Port
        HTTPS administration port. Default 443.
    .PARAMETER SecretName
        Name of the stored secret holding the API token.
    .PARAMETER SecretSource
        Where the secret must come from: Vault (default), EnvironmentVariable or File.
    .PARAMETER Vault
        SecretManagement vault name. Default NSP.
    .PARAMETER ApiToken
        The API token itself, instead of a stored secret.
    .PARAMETER CertificateFingerprint
        SHA-256 fingerprint of the FortiGate's certificate, for one this computer does not trust (a
        self-signed one, for example). There is no option to skip the check.
    .PARAMETER Vdom
        Read this VDOM instead of the token's default one.
    .PARAMETER Name
        A label for the output. Default: the computer name.
    .PARAMETER ExpiryWarningDays
        Report licenses and certificates that expire within this many days. Default 60.
    .PARAMETER TimeoutSeconds
        Limit for each request. Default 20.
    .EXAMPLE
        Get-NSPFortiGateStatus -ComputerName fw.example.com -SecretName 'FGT.Example.ApiToken'
    .EXAMPLE
        (Get-NSPFortiGateStatus -ComputerName 192.0.2.1 -Port 8443 -SecretName 'FGT.Example.ApiToken' -CertificateFingerprint $pin).Problems
    #>
    [CmdletBinding(DefaultParameterSetName = 'Secret')]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory, Position = 0)][ValidatePattern('^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$')][string]$ComputerName,
        [ValidateRange(1, 65535)][int]$Port = 443,
        [Parameter(Mandatory, ParameterSetName = 'Secret')][ValidateNotNullOrEmpty()][string]$SecretName,
        [Parameter(ParameterSetName = 'Secret')][ValidateSet('Vault', 'EnvironmentVariable', 'File')][string]$SecretSource = 'Vault',
        [Parameter(ParameterSetName = 'Secret')][string]$Vault = 'NSP',
        [Parameter(Mandatory, ParameterSetName = 'Token')][securestring]$ApiToken,
        [string]$CertificateFingerprint,
        [string]$Vdom,
        [string]$Name = $ComputerName,
        [ValidateRange(0, 3650)][int]$ExpiryWarningDays = 60,
        [ValidateRange(1, 300)][int]$TimeoutSeconds = 20
    )

    $pin = $CertificateFingerprint -replace '[:\s]'
    if ($pin -and $pin -notmatch '^[0-9A-Fa-f]{64}$') { throw 'CertificateFingerprint must be a SHA-256 fingerprint (64 hexadecimal digits).' }
    if ($PSCmdlet.ParameterSetName -eq 'Secret') { $ApiToken = Get-NSPFortiGateToken -SecretName $SecretName -SecretSource $SecretSource -Vault $Vault }

    $connection = Get-NSPFortiGateHttpClient -CertificateFingerprint $pin -TimeoutSeconds $TimeoutSeconds
    try {
        $call = @{ Connection = $connection; BaseUri = "https://${ComputerName}:$Port"; ApiToken = $ApiToken; Vdom = $Vdom }
        $answers = @{ 'system/status' = Invoke-NSPFortiGateApi @call -Path 'system/status' }
        if ($answers['system/status'].Error) { throw "${Name}: $($answers['system/status'].Error)" }
        foreach ($path in 'system/firmware', 'system/resource/usage', 'web-ui/state', 'system/ha-checksums', 'license/status', 'vpn/ipsec', 'system/interface', 'system/available-certificates') {
            $answers[$path] = Invoke-NSPFortiGateApi @call -Path $path
        }
        ConvertTo-NSPFortiGateStatus -Name $Name -Address $ComputerName -Answers $answers -ExpiryWarningDays $ExpiryWarningDays
    } finally { $connection.Client.Dispose() }
}
