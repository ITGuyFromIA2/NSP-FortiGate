function Export-NSPFortiGateStatusReport {
    <#
    .SYNOPSIS
        Checks every FortiGate in a CSV list and writes one status row per device, plus full details as JSON.
    .DESCRIPTION
        Runs Get-NSPFortiGateStatus for each row of the list. One device that fails is reported and
        the rest still run. Returns the status objects, so the result can also be used directly.

        List columns: Name, Address and SecretName are required. Port, CertificateFingerprint and
        Vdom are optional. The list holds secret names, never tokens.

        The files are confidential: they describe the firewalls and what is wrong with them.
        Writing inside a Git repository is refused.
    .PARAMETER InventoryPath
        The CSV list of FortiGates. Default: %LOCALAPPDATA%\NSP\FortiGate\firewalls.csv, which
        New-NSPFortiGateApiUser adds to.
    .PARAMETER OutputDirectory
        Folder for FortiGateStatus-<time>.csv and .json. Default: %LOCALAPPDATA%\NSP\FortiGate\Status.
    .PARAMETER SecretSource
        Where secrets must come from: Vault (default), EnvironmentVariable or File.
    .PARAMETER Vault
        SecretManagement vault name. Default NSP.
    .PARAMETER ExpiryWarningDays
        Report licenses and certificates that expire within this many days. Default 60.
    .PARAMETER TimeoutSeconds
        Limit for each request. Default 20.
    .EXAMPLE
        Export-NSPFortiGateStatusReport -InventoryPath .\firewalls.csv | Where-Object { $_.Problems -or -not $_.Reachable }
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [string]$InventoryPath = (Join-Path $env:LOCALAPPDATA 'NSP\FortiGate\firewalls.csv'),
        [string]$OutputDirectory = (Join-Path $env:LOCALAPPDATA 'NSP\FortiGate\Status'),
        [ValidateSet('Vault', 'EnvironmentVariable', 'File')][string]$SecretSource = 'Vault',
        [string]$Vault = 'NSP',
        [ValidateRange(0, 3650)][int]$ExpiryWarningDays = 60,
        [ValidateRange(1, 300)][int]$TimeoutSeconds = 20
    )

    $rows = @(Import-Csv -LiteralPath $InventoryPath)
    if (-not $rows.Count) { throw 'The list has no FortiGates in it.' }
    foreach ($column in 'Name', 'Address', 'SecretName') {
        if (-not $rows[0].PSObject.Properties[$column]) { throw "The list has no $column column." }
        if (@($rows | Where-Object { [string]::IsNullOrWhiteSpace($_.$column) }).Count) { throw "A row in the list has no $column." }
    }
    $OutputDirectory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
    for ($folder = $OutputDirectory; $folder; $folder = Split-Path -Parent $folder) {
        if (Test-Path -LiteralPath (Join-Path $folder '.git')) { throw "$OutputDirectory is inside the Git repository $folder. These files are confidential; choose another folder." }
    }
    $null = New-Item -ItemType Directory -Path $OutputDirectory -Force

    $statuses = @(
        foreach ($row in $rows) {
            Write-Verbose "Checking $($row.Name)."
            try {
                $params = @{ ComputerName = $row.Address; Name = $row.Name; SecretName = $row.SecretName; SecretSource = $SecretSource; Vault = $Vault
                    ExpiryWarningDays = $ExpiryWarningDays; TimeoutSeconds = $TimeoutSeconds }
                foreach ($optional in 'Port', 'CertificateFingerprint', 'Vdom') { if ($row.PSObject.Properties[$optional] -and $row.$optional) { $params[$optional] = $row.$optional } }
                Get-NSPFortiGateStatus @params
            } catch {
                Write-Warning "$($row.Name) was not checked: $($_.Exception.Message)"
                [pscustomobject]@{ PSTypeName = 'NSP.FortiGate.Status'; Name = $row.Name; Address = $row.Address; Reachable = $false; Problems = @('Not checked'); Unavailable = @(); Checked = Get-Date; Error = $_.Exception.Message }
            }
        }
    )

    $base = Join-Path $OutputDirectory ('FortiGateStatus-{0:yyyyMMdd-HHmmss}' -f (Get-Date))
    $columns = 'Name', 'Address', 'Reachable', 'Hostname', 'Model', 'ModelNumber', 'SerialNumber', 'Firmware', 'Build', 'LatestPatch', 'LastReboot', 'CpuPercent', 'MemoryPercent',
        'Sessions', 'HaState', 'HaMembers', 'VpnUp', 'VpnTotal', 'NextExpiry', @{ n = 'Problems'; e = { $_.Problems -join '; ' } }, @{ n = 'Unavailable'; e = { $_.Unavailable -join '; ' } }, 'Checked', 'Error'
    $statuses | Select-Object $columns | Export-Csv -LiteralPath "$base.csv" -NoTypeInformation -Encoding UTF8
    ConvertTo-Json -InputObject $statuses -Depth 6 | Set-Content -LiteralPath "$base.json" -Encoding UTF8
    Write-Verbose "Wrote $base.csv and .json."
    $statuses
}
