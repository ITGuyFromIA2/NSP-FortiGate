# Live-status checks against a small HTTPS server on 127.0.0.1 with a self-signed certificate.
# Run by Smoke.ps1; also runs on its own.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $root 'NSP.FortiGate.psd1') -Force
function Assert-Equal($Actual, $Expected, $Message) { if ($Actual -ne $Expected) { throw "$Message. Expected '$Expected', got '$Actual'." } }
function Get-ErrorText([scriptblock]$Script) { try { $null = & $Script; '' } catch { $_.Exception.Message } }

$rsa = [Security.Cryptography.RSA]::Create(2048)
$certificateRequest = New-Object Security.Cryptography.X509Certificates.CertificateRequest -ArgumentList 'CN=fgt.invalid', $rsa, ([Security.Cryptography.HashAlgorithmName]::SHA256), ([Security.Cryptography.RSASignaturePadding]::Pkcs1)
$temporary = $certificateRequest.CreateSelfSigned([DateTimeOffset]::Now.AddDays(-1), [DateTimeOffset]::Now.AddDays(2))
$certificate = New-Object Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $temporary.Export('Pfx', 'x'), 'x'
$sha = [Security.Cryptography.SHA256]::Create()
$pin = [BitConverter]::ToString($sha.ComputeHash($certificate.RawData)).Replace('-', ':')

$epoch = { param($days) [DateTimeOffset]::Now.AddDays($days).ToUnixTimeSeconds() }
$envelope = { param($results) (@{ http_method = 'GET'; results = $results; vdom = 'root'; status = 'success'; serial = 'FGT60FTK00000000'; version = 'v7.4.4'; build = 2662 } | ConvertTo-Json -Depth 8 -Compress) }
$shared = [hashtable]::Synchronized(@{ Log = [Collections.ArrayList]::Synchronized((New-Object Collections.ArrayList)); Certificate = $certificate; Token = 'token-fixture'; Codes = @{ 'vpn/ipsec' = 403 }; Bodies = @{
    'system/status' = & $envelope @{ model = 'FGT60F'; model_name = 'FortiGate'; model_number = '60F'; hostname = 'fw-sample' }
    'system/firmware' = & $envelope @{ current = @{ version = 'v7.4.4' }; available = @(@{ version = 'v7.6.2' }, @{ version = 'v7.4.10' }, @{ version = 'v7.4.9' }) }
    'system/resource/usage' = & $envelope @{ cpu = @(@{ current = 3 }); mem = @(@{ current = 85 }); session = @(@{ current = 120 }) }
    'web-ui/state' = & $envelope @{ utc_last_reboot = 1700000000000 }
    'system/ha-checksums' = & $envelope @(@{ serial_no = 'A'; checksum = @{ all = '11' } }, @{ serial_no = 'B'; checksum = @{ all = '22' } })
    'license/status' = & $envelope @{ forticare = @{ status = 'registered'; support = @{ enhanced = @{ status = 'licensed'; expires = (& $epoch 400) } } }; antivirus = @{ status = 'licensed'; expires = (& $epoch 10) }; vm = @{ status = 'no_license' } }
    'vpn/ipsec' = & $envelope @(@{ name = 'HQ'; proxyid = @(@{ status = 'up' }, @{ status = 'down' }) }, @{ name = 'Branch'; proxyid = @(@{ status = 'up' }) }, @{ name = 'DialUp'; proxyid = @() })
    'system/interface' = & $envelope @{ wan1 = @{ name = 'wan1'; link = $true; speed = 1000; ip = '192.0.2.1' } }
    'system/available-certificates' = & $envelope @(@{ name = 'Fortinet_Factory'; valid_to = (& $epoch 5) }, @{ name = 'vpn-cert'; valid_to = (& $epoch -3) })
} })
$listener = New-Object Net.Sockets.TcpListener -ArgumentList ([Net.IPAddress]::Loopback), 0
$listener.Start()
$port = $listener.LocalEndpoint.Port
$server = [powershell]::Create().AddScript({
    param($Listener, $Shared)
    while ($true) {
        try { $client = $Listener.AcceptTcpClient() } catch { return }
        try {
            $client.ReceiveTimeout = 3000
            $tls = New-Object Net.Security.SslStream -ArgumentList $client.GetStream(), $false
            $tls.AuthenticateAsServer($Shared.Certificate, $false, [Security.Authentication.SslProtocols]::Tls12, $false)
            $reader = New-Object IO.StreamReader -ArgumentList $tls
            while ($first = $reader.ReadLine()) {
                $authorization = ''
                while ($line = $reader.ReadLine()) { if ($line -like 'Authorization:*') { $authorization = $line.Substring(14).Trim() } }
                $null = $Shared.Log.Add($first)
                $path = ($first -split ' ')[1] -replace '^/api/v2/monitor/|\?.*$'
                $code = 200
                if ($authorization -ne "Bearer $($Shared.Token)") { $code = 401 } elseif ($Shared.Codes[$path]) { $code = $Shared.Codes[$path] } elseif (-not $Shared.Bodies[$path]) { $code = 404 }
                $body = if ($code -eq 200) { $Shared.Bodies[$path] } else { '{}' }
                $extra = if ($code -eq 302) { "Location: https://127.0.0.1:$($Listener.LocalEndpoint.Port)/api/v2/monitor/redirected`r`n" }
                $bytes = [Text.Encoding]::UTF8.GetBytes("HTTP/1.1 $code X`r`nContent-Type: application/json`r`n${extra}Content-Length: $([Text.Encoding]::UTF8.GetByteCount($body))`r`n`r`n$body")
                $tls.Write($bytes, 0, $bytes.Length); $tls.Flush()
            }
        } catch { $null = $Shared.Log.Add('CONNECTION FAILED') } finally { $client.Close() }
    }
}).AddArgument($listener).AddArgument($shared)
$null = $server.BeginInvoke()
$output = Join-Path ([IO.Path]::GetTempPath()) "nsp-fgt-status-$PID"

try {
    $token = New-Object Security.SecureString
    'token-fixture'.ToCharArray() | ForEach-Object { $token.AppendChar($_) }
    $target = @{ ComputerName = '127.0.0.1'; Port = $port; ApiToken = $token; TimeoutSeconds = 10 }

    # An untrusted certificate stops the request before the token is sent, and names the fingerprint.
    $message = Get-ErrorText { Get-NSPFortiGateStatus @target }
    Assert-Equal ($message -match $pin.Replace(':', '')) $true "Status: untrusted certificate reports its fingerprint ($message)"
    Assert-Equal ((Get-ErrorText { Get-NSPFortiGateStatus @target -CertificateFingerprint ('0' * 64) }) -match 'not trusted') $true 'Status: wrong pin refused'
    Assert-Equal @($shared.Log | Where-Object { $_ -like 'GET*' }).Count 0 'Status: nothing sent to an untrusted certificate'

    $status = Get-NSPFortiGateStatus @target -CertificateFingerprint $pin
    Assert-Equal "$($status.Hostname) $($status.Model) $($status.SerialNumber) $($status.Firmware) $($status.Build)" 'fw-sample FGT60F FGT60FTK00000000 7.4.4 2662' 'Status: identity'
    Assert-Equal $status.LatestPatch '7.4.10' 'Status: newest patch on the running branch, compared as a version'
    Assert-Equal "$($status.CpuPercent) $($status.MemoryPercent) $($status.Sessions)" '3 85 120' 'Status: health'
    Assert-Equal "$($status.HaState) $($status.HaMembers)" 'OutOfSync 2' 'Status: HA'
    Assert-Equal $status.LastReboot.ToUniversalTime().ToString('yyyy-MM-dd') '2023-11-14' 'Status: reboot time in milliseconds'
    Assert-Equal $status.Interfaces[0].Name 'wan1' 'Status: interfaces'
    Assert-Equal @($status.Certificates).Count 1 'Status: factory certificates ignored'
    Assert-Equal (@($status.Unavailable) -join '|') "vpn/ipsec: HTTP 403: the administrator profile does not allow this read." 'Status: a refused part is reported, not fatal'
    $problems = $status.Problems -join '|'
    foreach ($expected in 'Firmware 7.4.10 is available', 'Memory 85%', 'HA members are out of sync', 'License (antivirus) expires', 'Certificate vpn-cert expired') { Assert-Equal $problems.Contains($expected) $true "Status: problem '$expected' in '$problems'" }
    Assert-Equal ($problems -match 'support_enhanced|Factory') $false 'Status: no false problems'
    Assert-Equal @($shared.Log | Where-Object { $_ -like 'GET*' -and $_ -match 'token' }).Count 0 'Status: token never in the URL'

    $shared.Codes.Clear()
    $status = Get-NSPFortiGateStatus @target -CertificateFingerprint $pin -Vdom 'root'
    Assert-Equal "$($status.VpnUp)/$($status.VpnTotal)" '1/2' 'Status: tunnels, dial-up parents not counted'
    Assert-Equal ($status.Problems -contains 'VPN HQ is partial') $true 'Status: partial tunnel'
    Assert-Equal ([bool]($shared.Log[-1] -match 'vdom=root')) $true 'Status: VDOM passed'

    # Redirects are not followed: that would carry the token elsewhere.
    $shared.Codes['system/status'] = 302
    Assert-Equal ((Get-ErrorText { Get-NSPFortiGateStatus @target -CertificateFingerprint $pin }) -match 'HTTP 302') $true 'Status: redirect refused'
    Assert-Equal @($shared.Log | Where-Object { $_ -match 'redirected' }).Count 0 'Status: redirect not followed'
    $shared.Codes.Clear()

    $denied = Get-ErrorText { & (Get-Module NSP.FortiGate) { Invoke-NSPFortiGateApi -Connection 1 -BaseUri 'https://x' -ApiToken $args[0] -Path 'system/config/backup' } $token }
    Assert-Equal ($denied -match 'not allowed') $true 'Status: unlisted endpoint refused'

    # The report: a bad token on one device does not stop the others. Secrets come from a stand-in store.
    & (Get-Module NSP.FortiGate) {
        function script:Get-NSPFortiGateToken { param($SecretName, $SecretSource, $Vault) $null = $SecretSource, $Vault
            $secure = New-Object Security.SecureString; $(if ($SecretName -eq 'good') { 'token-fixture' } else { 'wrong' }).ToCharArray() | ForEach-Object { $secure.AppendChar($_) }; $secure }
    }
    $null = New-Item -ItemType Directory -Path $output -Force
    $list = Join-Path $output 'list.csv'
    'bad', 'good' | ForEach-Object { [pscustomobject]@{ Name = "fw-$_"; Address = '127.0.0.1'; Port = $port; SecretName = $_; CertificateFingerprint = $pin } } | Export-Csv -LiteralPath $list -NoTypeInformation
    $report = @(Export-NSPFortiGateStatusReport -InventoryPath $list -OutputDirectory $output -WarningAction SilentlyContinue)
    Assert-Equal (($report | ForEach-Object Reachable) -join ',') 'False,True' 'Report: one failure does not stop the rest'
    $csv = @(Import-Csv -LiteralPath (Get-ChildItem -LiteralPath $output -Filter 'FortiGateStatus-*.csv').FullName)
    Assert-Equal "$($csv.Count) $($csv[1].Firmware) $($csv[0].Error -match '401')" '2 7.4.4 True' 'Report: CSV rows'
    Assert-Equal @(Get-ChildItem -LiteralPath $output | Select-String -Pattern 'token-fixture' -SimpleMatch).Count 0 'Report: no token on disk'
    $null = New-Item -ItemType Directory -Path (Join-Path $output 'repo\.git') -Force
    Assert-Equal ((Get-ErrorText { Export-NSPFortiGateStatusReport -InventoryPath $list -OutputDirectory (Join-Path $output 'repo\out') }) -match 'Git repository') $true 'Report: refuses a Git folder'
} finally {
    $listener.Stop()
    $server.Dispose()
    Remove-Item -LiteralPath $output -Recurse -Force -ErrorAction SilentlyContinue
}
"$($PSVersionTable.PSVersion): live status checks passed."
