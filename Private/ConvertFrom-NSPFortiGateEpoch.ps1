function ConvertFrom-NSPFortiGateEpoch {
    # FortiOS times are Unix seconds, or milliseconds in a few places. $null for absent or zero.
    param($Value)
    $number = 0.0
    if ($null -eq $Value -or -not [double]::TryParse([string]$Value, [ref]$number) -or $number -le 0) { return $null }
    if ($number -gt 100000000000) { $number = $number / 1000 }
    [DateTimeOffset]::FromUnixTimeSeconds([long]$number).LocalDateTime
}
