function New-NSPFortiGateApiUser {
    <#
    .SYNOPSIS
        Creates a read-only REST API administrator on a FortiGate, using your own admin sign-in, and
        stores its token as an NSP secret for the live status commands.
    .DESCRIPTION
        Opens the FortiGate's login page in a separate, temporary Edge window. Sign in there as
        usual, MFA included. The rest runs inside that signed-in page, so your password and session
        never reach PowerShell. SSH is not used.

        It adds two things to the FortiGate and changes nothing that already exists:
        - an administrator profile that can only read, limited to system, network and VPN
        - a REST API administrator with that profile, accepted only from -TrustedHost

        Both are read back and checked before a token is generated. The token goes straight into the
        secret store and is never shown. The FortiGate is then added to the list that
        Export-NSPFortiGateStatusReport reads, and checked once with the new token.

        Run it as the Windows user, and on the computer, that will run the status checks. Your admin
        account needs permission to manage administrators (normally super_admin). FortiGates with
        multiple VDOMs are not supported yet.

        Management access is not changed: HTTPS administration must already be reachable from here.
    .PARAMETER ComputerName
        Host name or IPv4 address of the FortiGate's web administration.
    .PARAMETER Port
        HTTPS administration port. Default 443.
    .PARAMETER TrustedHost
        The only addresses the token works from, as IPv4 addresses or ranges (/16 or smaller): this
        computer as the FortiGate sees it. Over the Internet, that is your public address.
    .PARAMETER Name
        A label for this FortiGate in the list and in reports. Default: the computer name.
    .PARAMETER SecretName
        Name to store the token under. Default: FGT.<Name>.ApiToken.
    .PARAMETER ApiUserName
        Name for both the API administrator and its profile on the FortiGate. Default nsp-status-ro.
    .PARAMETER Vault
        SecretManagement vault name. Default NSP.
    .PARAMETER InventoryPath
        The CSV list to add this FortiGate to. Default: %LOCALAPPDATA%\NSP\FortiGate\firewalls.csv.
    .PARAMETER TimeoutSeconds
        How long to wait for the sign-in. Default 300.
    .EXAMPLE
        New-NSPFortiGateApiUser -ComputerName fw.example.com -Port 8443 -TrustedHost 203.0.113.9 -Name Example
    .EXAMPLE
        New-NSPFortiGateApiUser -ComputerName 192.0.2.1 -TrustedHost 192.0.2.50 -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory, Position = 0)][ValidatePattern('^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$')][string]$ComputerName,
        [ValidateRange(1, 65535)][int]$Port = 443,
        [Parameter(Mandatory)][string[]]$TrustedHost,
        [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9 ._-]*$')][string]$Name = $ComputerName,
        [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]*$')][string]$SecretName = "FGT.$($Name -replace ' ', '-').ApiToken",
        [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_-]{0,34}$')][string]$ApiUserName = 'nsp-status-ro',
        [string]$Vault = 'NSP',
        [string]$InventoryPath = (Join-Path $env:LOCALAPPDATA 'NSP\FortiGate\firewalls.csv'),
        [ValidateRange(30, 3600)][int]$TimeoutSeconds = 300
    )

    $trusted = @(foreach ($entry in $TrustedHost) {
        $address, $prefix = $entry.Trim() -split '/', 2
        $parsed = $null
        if ($address -notmatch '^\d+\.\d+\.\d+\.\d+$' -or -not [Net.IPAddress]::TryParse($address, [ref]$parsed) -or ($prefix -and $prefix -notmatch '^\d{1,2}$')) { throw "Not an IPv4 address or range: $entry." }
        if (-not $prefix) { $prefix = 32 }
        if ([int]$prefix -lt 16 -or [int]$prefix -gt 32 -or $address -eq '0.0.0.0') { throw "Trusted host $entry is too wide. Use /16 to /32." }
        "$parsed $(ConvertTo-NSPFortiGateSubnetMask -PrefixLength $prefix)"
    })
    $userProfile = @{ name = $ApiUserName; comments = 'NSP status checks, read-only'; sysgrp = 'custom'; netgrp = 'read'; vpngrp = 'read'
        'sysgrp-permission' = @{ admin = 'none'; upd = 'read'; cfg = 'read'; mnt = 'read' } }
    $id = 0
    $user = @{ name = $ApiUserName; comments = 'NSP status checks, read-only'; accprofile = $ApiUserName; vdom = @(@{ name = 'root' })
        trusthost = @(foreach ($entry in $trusted) { $id++; @{ id = $id; type = 'ipv4-trusthost'; 'ipv4-trusthost' = $entry } }) }

    # Everything local is checked first: a token that cannot be stored would be lost.
    $InventoryPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($InventoryPath)
    $rows = @(if (Test-Path -LiteralPath $InventoryPath) { Import-Csv -LiteralPath $InventoryPath })
    if (@($rows | Where-Object Name -EQ $Name).Count) { throw "$Name is already in $InventoryPath. Use another -Name, or remove that row first." }

    $target = "https://${ComputerName}:$Port"
    $action = "Create read-only profile and API administrator '$ApiUserName' (trusted hosts: $($trusted -join ', ')) and store its token as '$SecretName'"
    if (-not $PSCmdlet.ShouldProcess($target, $action)) { return }
    Test-NSPFortiGateSecretSlot -SecretName $SecretName -Vault $Vault
    Import-NSPToolkitModule -Name NSP.Toolkit -MinimumVersion 0.1.13

    Write-Information "Sign in to the FortiGate in the Edge window as an administrator (waiting up to $TimeoutSeconds seconds)." -InformationAction Continue
    # Signed in = the FortiGate has set its CSRF cookie and the page has left the login screens.
    $signedIn = '!/^\/(login|logindisclaimer|remote)/.test(location.pathname) && /(^|; )ccsrf_?token/i.test(document.cookie)'
    $browser = NSP.Toolkit\Start-NSPBrowserSession -Url $target -SignedInTest $signedIn -SignOutPath '/logout' -TimeoutSeconds $TimeoutSeconds -BrowserArgument @($script:NSPFortiGateBrowserArgument | Where-Object { $_ })
    $created = @()
    $stored = $false
    try {
        $global = Invoke-NSPFortiGateBrowserApi -Session $browser -Path 'cmdb/system/global'
        if ((Get-NSPFortiGateProperty $global 'vdom-mode') -in 'multi-vdom', 'split-vdom') { throw 'This FortiGate uses multiple VDOMs, which this command does not support yet. Nothing was changed.' }
        foreach ($kind in 'accprofile', 'api-user') {
            if (Invoke-NSPFortiGateBrowserApi -Session $browser -Path "cmdb/system/$kind/$ApiUserName") { throw "The FortiGate already has a $kind named $ApiUserName. Nothing was changed. Use another -ApiUserName, or remove the old one first." }
        }

        $null = Invoke-NSPFortiGateBrowserApi -Session $browser -Method POST -Path 'cmdb/system/accprofile' -Body $userProfile
        $created += 'administrator profile'
        $null = Invoke-NSPFortiGateBrowserApi -Session $browser -Method POST -Path 'cmdb/system/api-user' -Body $user
        $created += 'REST API administrator'

        # Trust what the FortiGate saved, not what was sent.
        $savedProfile = @(Invoke-NSPFortiGateBrowserApi -Session $browser -Path "cmdb/system/accprofile/$ApiUserName")[0]
        $savedUser = @(Invoke-NSPFortiGateBrowserApi -Session $browser -Path "cmdb/system/api-user/$ApiUserName")[0]
        if (-not $savedProfile -or (ConvertTo-Json -InputObject $savedProfile -Depth 6) -match '"read-write"') { throw 'The saved administrator profile is not read-only, so no token was generated.' }
        $savedHosts = @(Get-NSPFortiGateProperty $savedUser 'trusthost' | ForEach-Object { Get-NSPFortiGateProperty $_ 'ipv4-trusthost' })
        if ((Get-NSPFortiGateProperty $savedUser 'accprofile') -ne $ApiUserName -or (($savedHosts | Sort-Object) -join ',') -ne (($trusted | Sort-Object) -join ',')) {
            throw 'The saved API administrator does not have the requested profile and trusted hosts, so no token was generated.'
        }

        $key = [string](Get-NSPFortiGateProperty (Invoke-NSPFortiGateBrowserApi -Session $browser -Method POST -Path 'monitor/system/api-user/generate-key' -Body @{ 'api-user' = $ApiUserName }) 'access_token')
        if (-not $key) { throw 'The FortiGate did not return a token.' }
        $token = New-Object Security.SecureString
        foreach ($character in $key.ToCharArray()) { $token.AppendChar($character) }
        $key = $null
        NSP.Bootstrap\Set-NSPSecret -Name $SecretName -Secret $token -Vault $Vault -NonInteractive -Confirm:$false | Out-Null
        $stored = $true
        $pageFingerprint = $browser.CertificateFingerprint
    } catch {
        if ($created.Count -and -not $stored) { Write-Warning "Setup did not finish. Remove the $($created[-1..-$created.Count] -join ', then the ') named $ApiUserName from the FortiGate before trying again." }
        throw
    } finally { NSP.Toolkit\Stop-NSPBrowserSession -Session $browser }

    # First check with the new token. A certificate this computer does not trust is pinned only if
    # it is the same one the administrator just signed in to.
    $pin = ''
    $status = $null
    $failure = $null
    $check = @{ ComputerName = $ComputerName; Port = $Port; Name = $Name; ApiToken = $token }
    try { $status = Get-NSPFortiGateStatus @check }
    catch {
        $failure = $_.Exception.Message
        if ($failure -match 'fingerprint ([0-9A-F]{64})') {
            $seen = $Matches[1]
            $same = $seen -eq $pageFingerprint
            if (-not $pageFingerprint) { $same = (Read-NSPFortiGateAnswer "Certificate SHA-256 fingerprint: $seen. Type yes if this matches the FortiGate's certificate") -eq 'yes' }
            if ($same) {
                $pin = $seen
                $failure = $null
                try { $status = Get-NSPFortiGateStatus @check -CertificateFingerprint $pin } catch { $failure = $_.Exception.Message }
            } else { $failure = 'The certificate is not the one shown at sign-in, so the token was not sent.' }
        }
    }

    $null = New-Item -ItemType Directory -Path (Split-Path -Parent $InventoryPath) -Force
    $rows += [pscustomobject]@{ Name = $Name; Address = $ComputerName; Port = $Port; SecretName = $SecretName; CertificateFingerprint = $pin; Vdom = '' }
    $rows | Select-Object Name, Address, Port, SecretName, CertificateFingerprint, Vdom | Export-Csv -LiteralPath $InventoryPath -NoTypeInformation -Encoding UTF8
    if ($failure) { Write-Warning "The API user and token are in place, but the first check failed: $failure" }
    [pscustomobject]@{
        PSTypeName = 'NSP.FortiGate.ApiUser'; Name = $Name; Address = $ComputerName; Port = $Port; ApiUserName = $ApiUserName; TrustedHost = $trusted; SecretName = $SecretName
        CertificateFingerprint = $pin; InventoryPath = $InventoryPath; Working = [bool]$status; Firmware = $(if ($status) { $status.Firmware }); Unavailable = @(if ($status) { $status.Unavailable })
    }
}
