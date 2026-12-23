function ConvertTo-NSPFortiGateStatus {
    # Turns the raw API answers for one FortiGate into a single status object. $Answers is a
    # hashtable of path -> Invoke-NSPFortiGateApi result.
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Address, [Parameter(Mandatory)][hashtable]$Answers,
        [int]$ExpiryWarningDays = 60, [datetime]$Now = (Get-Date))

    $problems = New-Object System.Collections.Generic.List[string]
    $results = @{}
    foreach ($path in $Answers.Keys) { if ($Answers[$path].Data) { $results[$path] = $Answers[$path].Data.results } }
    $unavailable = @($Answers.Keys | Where-Object { $Answers[$_].Error } | Sort-Object | ForEach-Object { "$($_): $($Answers[$_].Error)" })
    $envelope = $Answers['system/status'].Data
    $status = $results['system/status']
    $soon = $Now.AddDays($ExpiryWarningDays)
    $describe = { param($what, $when) if ($when -lt $Now) { "$what expired $($when.ToString('yyyy-MM-dd'))" } else { "$what expires $($when.ToString('yyyy-MM-dd'))" } }

    # Firmware: only a newer patch on the running branch counts as an update.
    $current = $null
    if ([string]$envelope.version -match '(\d+)\.(\d+)\.(\d+)') { $current = [version]$Matches[0] }
    $latest = $null
    $firmware = $results['system/firmware']
    if ($current -and $firmware) {
        $latest = @(Get-NSPFortiGateProperty $firmware 'available') | ForEach-Object {
            if ([string](Get-NSPFortiGateProperty $_ 'version') -match '(\d+)\.(\d+)\.(\d+)') { [version]$Matches[0] }
        } | Where-Object { $_.Major -eq $current.Major -and $_.Minor -eq $current.Minor } | Sort-Object -Descending | Select-Object -First 1
        if (-not $latest -or $latest -lt $current) { $latest = $current }
        if ($latest -gt $current) { $problems.Add("Firmware $latest is available") }
    }

    $usage = $results['system/resource/usage']
    $reading = { param($resource) $first = @(Get-NSPFortiGateProperty $usage $resource)[0]; if ($null -ne $first) { Get-NSPFortiGateProperty $first 'current' } }
    $cpu = & $reading 'cpu'
    $memory = & $reading 'mem'
    if ($null -ne $cpu -and $cpu -ge 90) { $problems.Add("CPU $cpu%") }
    if ($null -ne $memory -and $memory -ge 82) { $problems.Add("Memory $memory%") }

    # HA: every member must report the same overall checksum.
    $members = @($results['system/ha-checksums'] | Where-Object { $_ })
    $haState = 'Unknown'
    if ($results.ContainsKey('system/ha-checksums')) {
        if ($members.Count -lt 2) { $haState = 'Standalone' }
        else {
            $sums = @($members | ForEach-Object { [string](Get-NSPFortiGateProperty $_ 'checksum/all') })
            if ($sums -contains '') { $haState = 'Unknown' }
            elseif (@($sums | Sort-Object -Unique).Count -eq 1) { $haState = 'InSync' }
            else { $haState = 'OutOfSync'; $problems.Add('HA members are out of sync') }
        }
    }

    $licenses = @(
        if ($results['license/status']) {
            foreach ($property in $results['license/status'].PSObject.Properties) {
                if ($property.Name -eq 'forticare') {
                    $support = Get-NSPFortiGateProperty $property.Value 'support'
                    if ($support) { foreach ($level in $support.PSObject.Properties) { [pscustomobject]@{ Name = "support_$($level.Name)"; Status = Get-NSPFortiGateProperty $level.Value 'status'; Expires = ConvertFrom-NSPFortiGateEpoch (Get-NSPFortiGateProperty $level.Value 'expires') } } }
                } else {
                    [pscustomobject]@{ Name = $property.Name; Status = Get-NSPFortiGateProperty $property.Value 'status'; Expires = ConvertFrom-NSPFortiGateEpoch (Get-NSPFortiGateProperty $property.Value 'expires') }
                }
            }
        }
    ) | Where-Object { $_.Expires }
    foreach ($group in @($licenses | Where-Object { $_.Expires -lt $soon } | Group-Object { $_.Expires.ToString('yyyy-MM-dd') } | Sort-Object Name)) {
        $problems.Add((& $describe "License ($(@($group.Group.Name) -join ', '))" $group.Group[0].Expires))
    }

    $tunnels = @(
        foreach ($tunnel in @($results['vpn/ipsec'] | Where-Object { $_ })) {
            $selectors = @(Get-NSPFortiGateProperty $tunnel 'proxyid' | Where-Object { $_ })
            if (-not $selectors.Count) { continue }
            $up = @($selectors | Where-Object { (Get-NSPFortiGateProperty $_ 'status') -eq 'up' }).Count
            [pscustomobject]@{ Name = Get-NSPFortiGateProperty $tunnel 'name'; State = $(if ($up -eq $selectors.Count) { 'Up' } elseif ($up) { 'Partial' } else { 'Down' }); SelectorsUp = $up; Selectors = $selectors.Count }
        }
    )
    foreach ($tunnel in $tunnels | Where-Object State -NE 'Up') { $problems.Add("VPN $($tunnel.Name) is $($tunnel.State.ToLowerInvariant())") }

    $interfaces = @(
        if ($results['system/interface']) {
            foreach ($property in $results['system/interface'].PSObject.Properties) {
                [pscustomobject]@{ Name = $property.Name; Alias = Get-NSPFortiGateProperty $property.Value 'alias'; Link = Get-NSPFortiGateProperty $property.Value 'link'
                    Speed = Get-NSPFortiGateProperty $property.Value 'speed'; IP = Get-NSPFortiGateProperty $property.Value 'ip' }
            }
        }
    )

    $certificates = @(
        foreach ($certificate in @($results['system/available-certificates'] | Where-Object { $_ })) {
            $expires = ConvertFrom-NSPFortiGateEpoch (Get-NSPFortiGateProperty $certificate 'valid_to')
            $certificateName = [string](Get-NSPFortiGateProperty $certificate 'name')
            # Factory certificates are not something to renew.
            if (-not $expires -or $certificateName -like 'Fortinet_*' -or (Get-NSPFortiGateProperty $certificate 'is_built_in')) { continue }
            [pscustomobject]@{ Name = $certificateName; Expires = $expires }
        }
    )
    foreach ($certificate in $certificates | Where-Object { $_.Expires -lt $soon }) { $problems.Add((& $describe "Certificate $($certificate.Name)" $certificate.Expires)) }

    [pscustomobject]@{
        PSTypeName      = 'NSP.FortiGate.Status'
        Name            = $Name
        Address         = $Address
        Reachable       = $true
        Hostname        = Get-NSPFortiGateProperty $status 'hostname'
        Model           = Get-NSPFortiGateProperty $status 'model'
        ModelNumber     = Get-NSPFortiGateProperty $status 'model_number'
        SerialNumber    = Get-NSPFortiGateProperty $envelope 'serial'
        Firmware        = $(if ($current) { "$current" })
        Build           = Get-NSPFortiGateProperty $envelope 'build'
        LatestPatch     = $(if ($latest) { "$latest" })
        LastReboot      = ConvertFrom-NSPFortiGateEpoch (Get-NSPFortiGateProperty $results['web-ui/state'] 'utc_last_reboot')
        CpuPercent      = $cpu
        MemoryPercent   = $memory
        Sessions        = & $reading 'session'
        HaState         = $haState
        HaMembers       = $members.Count
        VpnUp           = @($tunnels | Where-Object State -EQ 'Up').Count
        VpnTotal        = $tunnels.Count
        NextExpiry      = @(@($licenses) + $certificates | Where-Object { $_ } | Sort-Object Expires | ForEach-Object Expires)[0]
        Problems        = @($problems)
        Unavailable     = $unavailable
        Licenses        = @($licenses)
        Certificates    = $certificates
        Tunnels         = $tunnels
        Interfaces      = $interfaces
        Checked         = $Now
        Error           = $null
    }
}
