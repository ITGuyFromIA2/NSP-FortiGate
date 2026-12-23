# New-NSPFortiGateApiUser against a simulated FortiGate on 127.0.0.1, signed in to by a real,
# hidden Edge. Run by Smoke.ps1; also runs on its own. Needs NSP.Toolkit 0.1.13 and Edge.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$env:NSP_NO_AUTOINSTALL = '1'
Import-Module (Join-Path $root 'NSP.FortiGate.psd1') -Force
function Assert-Equal($Actual, $Expected, $Message) { if ($Actual -ne $Expected) { throw "$Message. Expected '$Expected', got '$Actual'." } }
function Get-ErrorText([scriptblock]$Script) { try { $null = & $Script; '' } catch { $_.Exception.Message } }

$output = Join-Path ([IO.Path]::GetTempPath()) "nsp-fgt-apiuser-$PID"
$list = Join-Path $output 'firewalls.csv'
$base = @{ ComputerName = '127.0.0.1'; InventoryPath = $list; Confirm = $false; InformationAction = 'SilentlyContinue'; WarningAction = 'SilentlyContinue'; TimeoutSeconds = 30 }

# Refused before anything is opened.
Assert-Equal ((Get-ErrorText { New-NSPFortiGateApiUser @base -TrustedHost '0.0.0.0/0' }) -match 'too wide') $true 'ApiUser: open trusted host refused'
Assert-Equal ((Get-ErrorText { New-NSPFortiGateApiUser @base -TrustedHost 'fw.example.com' }) -match 'Not an IPv4') $true 'ApiUser: host name refused'
$null = New-NSPFortiGateApiUser @base -TrustedHost '192.0.2.50' -WhatIf
Assert-Equal (Test-Path -LiteralPath $output) $false 'ApiUser: WhatIf changes nothing'
$denied = Get-ErrorText { & (Get-Module NSP.FortiGate) { Invoke-NSPFortiGateBrowserApi -Session 1 -Method POST -Path 'cmdb/system/admin' } }
Assert-Equal ($denied -match 'not allowed') $true 'ApiUser: unlisted call refused'

try { & (Get-Module NSP.FortiGate) { Import-NSPToolkitModule -Name NSP.Toolkit -MinimumVersion 0.1.13 } }
catch { Write-Warning "API user sign-in checks SKIPPED: $($_.Exception.Message)"; return }

$rsa = [Security.Cryptography.RSA]::Create(2048)
$certificateRequest = New-Object Security.Cryptography.X509Certificates.CertificateRequest -ArgumentList 'CN=fgt.invalid', $rsa, ([Security.Cryptography.HashAlgorithmName]::SHA256), ([Security.Cryptography.RSASignaturePadding]::Pkcs1)
$certificate = New-Object Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $certificateRequest.CreateSelfSigned([DateTimeOffset]::Now.AddDays(-1), [DateTimeOffset]::Now.AddDays(2)).Export('Pfx', 'x'), 'x'
$sha = [Security.Cryptography.SHA256]::Create()
$pin = [BitConverter]::ToString($sha.ComputeHash($certificate.RawData)).Replace('-', '')

$shared = [hashtable]::Synchronized(@{ Certificate = $certificate; Key = 'key-fixture'; Log = [Collections.ArrayList]::Synchronized((New-Object Collections.ArrayList)); Objects = [hashtable]::Synchronized(@{}); Vdom = 'no-vdom'; Widen = $false })
$listener = New-Object Net.Sockets.TcpListener -ArgumentList ([Net.IPAddress]::Loopback), 0
$listener.Start()
$base.Port = $listener.LocalEndpoint.Port
$pool = [runspacefactory]::CreateRunspacePool(1, 12)
$pool.Open()
$handler = {
    # One request per connection. The login page signs itself in after a moment, as a person would.
    param($Client, $Shared)
    try {
        $Client.ReceiveTimeout = 5000
        $tls = New-Object Net.Security.SslStream -ArgumentList $Client.GetStream(), $false
        $tls.AuthenticateAsServer($Shared.Certificate, $false, [Security.Authentication.SslProtocols]::Tls12, $false)
        $reader = New-Object IO.StreamReader -ArgumentList $tls
        $method, $path, $null = $reader.ReadLine() -split ' '
        $headers = @{}
        while ($line = $reader.ReadLine()) { $name, $value = $line -split ':\s*', 2; $headers[$name.ToLowerInvariant()] = $value }
        $body = ''
        if ([int]$headers['content-length']) { $chars = New-Object char[] ([int]$headers['content-length']); $null = $reader.ReadBlock($chars, 0, $chars.Length); $body = -join $chars }
        $null = $Shared.Log.Add("$method $path")
        $admin = $headers['cookie'] -match 'session=admin-fixture' -and $headers['x-csrftoken'] -eq 'csrf fixture'
        $code = 200; $type = 'application/json'; $extra = ''; $answer = '{}'
        if ($path -eq '/') { $code = 302; $extra = "Location: /login`r`n" }
        elseif ($path -eq '/login') { $type = 'text/html'; $answer = '<script>setTimeout(() => location = "/signin", 1500)</script>' }
        elseif ($path -eq '/signin') { $code = 302; $extra = "Location: /ng/`r`nSet-Cookie: session=admin-fixture; Path=/; Secure; HttpOnly`r`nSet-Cookie: ccsrf_token_1=`"csrf%20fixture`"; Path=/; Secure`r`n" }
        elseif ($path -eq '/ng/') { $type = 'text/html'; $answer = '<p>dashboard</p>' }
        elseif ($path -eq '/api/v2/monitor/system/status') { if ($headers['authorization'] -eq "Bearer $($Shared.Key)") { $answer = '{"results":{"model":"FGT60F","hostname":"fw-sample"},"version":"v7.4.4","serial":"FGT60FTK00000000","build":2662}' } else { $code = 401 } }
        elseif ($path -like '/api/v2/monitor/*' -and $method -eq 'GET') { $code = 403 }
        elseif ($path -like '/api/v2/*' -and -not $admin) { $code = 403 }
        elseif ($path -eq '/api/v2/cmdb/system/global') { $answer = "{`"results`":{`"vdom-mode`":`"$($Shared.Vdom)`"}}" }
        elseif ($path -eq '/api/v2/monitor/system/api-user/generate-key') { $answer = "{`"results`":{`"access_token`":`"$($Shared.Key)`"}}" }
        elseif ($method -eq 'POST' -and $path -match '^/api/v2/cmdb/system/(accprofile|api-user)$') {
            if ($Shared.Widen) { $body = $body -replace '"netgrp":"read"', '"netgrp":"read-write"' }
            $Shared.Objects["$path/$(($body | ConvertFrom-Json).name)"] = $body
        }
        elseif ($Shared.Objects[$path]) { $answer = "{`"results`":[$($Shared.Objects[$path])]}" }
        elseif ($path -ne '/logout') { $code = 404 }
        $bytes = [Text.Encoding]::UTF8.GetBytes("HTTP/1.1 $code X`r`nContent-Type: $type`r`n${extra}Content-Length: $([Text.Encoding]::UTF8.GetByteCount($answer))`r`nConnection: close`r`n`r`n$answer")
        $tls.Write($bytes, 0, $bytes.Length); $tls.Flush()
    } catch { $null = $_ } finally { $Client.Close() }
}
$server = [powershell]::Create().AddScript({
    param($Listener, $Shared, $Pool, $Handler)
    while ($true) {
        try { $client = $Listener.AcceptTcpClient() } catch { return }
        $worker = [powershell]::Create().AddScript($Handler).AddArgument($client).AddArgument($Shared)
        $worker.RunspacePool = $Pool
        $null = $worker.BeginInvoke()
    }
}).AddArgument($listener).AddArgument($shared).AddArgument($pool).AddArgument("$handler")
$null = $server.BeginInvoke()

# A stand-in secret store, so no real vault is touched.
$store = New-Module -Name NSP.Bootstrap -ScriptBlock {
    $script:Saved = @{}
    function Set-NSPSecret { [CmdletBinding(SupportsShouldProcess)] param($Name, [securestring]$Secret, $Vault, [switch]$NonInteractive) $null = $Vault, $NonInteractive; if ($PSCmdlet.ShouldProcess($Name)) { $script:Saved[$Name] = (New-Object Net.NetworkCredential -ArgumentList '', $Secret).Password } }
    function Get-SavedSecret { $script:Saved }
}
Remove-Module NSP.Bootstrap -Force -ErrorAction SilentlyContinue
Import-Module $store -Force
& (Get-Module NSP.FortiGate) {
    function script:Test-NSPFortiGateSecretSlot { param($SecretName, $Vault) $null = $SecretName, $Vault }
    function script:Read-NSPFortiGateAnswer { param($Prompt) throw "Unexpected question: $Prompt" }
    $script:NSPFortiGateBrowserArgument = '--headless=new', '--ignore-certificate-errors'
}
try {
    $before = @(Get-ChildItem -LiteralPath ([IO.Path]::GetTempPath()) -Filter "nsp-browser-$PID-*" -Directory).Count
    $result = New-NSPFortiGateApiUser @base -TrustedHost '192.0.2.50', '198.51.100.0/24' -Name 'fw one'
    Assert-Equal "$($result.Working) $($result.Firmware) $($result.SecretName)" 'True 7.4.4 FGT.fw-one.ApiToken' 'ApiUser: set up and working'
    Assert-Equal $result.CertificateFingerprint $pin 'ApiUser: pins the certificate the administrator signed in to'
    Assert-Equal (Get-SavedSecret)['FGT.fw-one.ApiToken'] 'key-fixture' 'ApiUser: token stored'
    $userSent = $shared.Objects['/api/v2/cmdb/system/api-user/nsp-status-ro'] | ConvertFrom-Json
    Assert-Equal (($userSent.trusthost | ForEach-Object { $_.'ipv4-trusthost' }) -join '|') '192.0.2.50 255.255.255.255|198.51.100.0 255.255.255.0' 'ApiUser: trusted hosts'
    Assert-Equal ($shared.Objects['/api/v2/cmdb/system/accprofile/nsp-status-ro'] -match 'write') $false 'ApiUser: profile is read-only'
    $row = @(Import-Csv -LiteralPath $list)
    Assert-Equal "$($row.Count) $($row[0].Name) $($row[0].CertificateFingerprint)" "1 fw one $pin" 'ApiUser: added to the list'
    Assert-Equal @(Get-ChildItem -LiteralPath $output | Select-String -Pattern 'key-fixture' -SimpleMatch).Count 0 'ApiUser: no token on disk'
    Assert-Equal (($result | Out-String) -match 'key-fixture') $false 'ApiUser: no token in the output'
    Assert-Equal ($shared.Log -contains 'GET /logout') $true 'ApiUser: signed out'
    Assert-Equal @(Get-ChildItem -LiteralPath ([IO.Path]::GetTempPath()) -Filter "nsp-browser-$PID-*" -Directory).Count $before 'ApiUser: browser profile deleted'

    # Existing objects are never touched.
    $shared.Log.Clear()
    Assert-Equal ((Get-ErrorText { New-NSPFortiGateApiUser @base -TrustedHost '192.0.2.50' -Name 'two' }) -match 'already has a accprofile') $true 'ApiUser: existing name refused'
    Assert-Equal @($shared.Log | Where-Object { $_ -like 'POST*' }).Count 0 'ApiUser: nothing written after a refusal'
    Assert-Equal ((Get-ErrorText { New-NSPFortiGateApiUser @base -TrustedHost '192.0.2.50' -Name 'fw one' }) -match 'already in') $true 'ApiUser: duplicate list name refused'

    # If what was saved is not read-only, no token is made.
    $shared.Objects.Clear(); $shared.Widen = $true; $shared.Log.Clear()
    Assert-Equal ((Get-ErrorText { New-NSPFortiGateApiUser @base -TrustedHost '192.0.2.50' -Name 'three' }) -match 'not read-only') $true 'ApiUser: writable profile refused'
    Assert-Equal @($shared.Log | Where-Object { $_ -like '*generate-key' }).Count 0 'ApiUser: no token for a writable profile'

    $shared.Objects.Clear(); $shared.Widen = $false; $shared.Vdom = 'multi-vdom'
    Assert-Equal ((Get-ErrorText { New-NSPFortiGateApiUser @base -TrustedHost '192.0.2.50' -Name 'four' }) -match 'multiple VDOMs') $true 'ApiUser: multiple VDOMs refused'
    Assert-Equal $shared.Objects.Count 0 'ApiUser: nothing created with multiple VDOMs'
} finally {
    $listener.Stop(); $server.Dispose(); $pool.Dispose()
    Remove-Module NSP.Bootstrap -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $output -Recurse -Force -ErrorAction SilentlyContinue
}
"$($PSVersionTable.PSVersion): API user checks passed."
