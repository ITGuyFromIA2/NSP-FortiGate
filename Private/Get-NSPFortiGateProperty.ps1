function Get-NSPFortiGateProperty {
    # Reads 'support/enhanced/expires' style paths from API data; $null when any part is absent.
    param($InputObject, [Parameter(Mandatory)][string]$Path)
    $value = $InputObject
    foreach ($name in $Path -split '/') {
        if ($null -eq $value) { return $null }
        $property = $value.PSObject.Properties[$name]
        if (-not $property) { return $null }
        $value = $property.Value
    }
    $value
}
