function Get-NSPFortiGateToken {
    # The API token from the NSP secret store, as a SecureString.
    param([Parameter(Mandatory)][string]$SecretName, [string]$SecretSource = 'Vault', [string]$Vault = 'NSP')
    try { Import-Module NSP.Bootstrap -ErrorAction Stop }
    catch { throw 'Reading a stored secret needs the NSP.Bootstrap module. Install it, or pass -ApiToken.' }
    $command = Get-Command Get-NSPSecret -Module NSP.Bootstrap -ErrorAction Stop
    if (-not $command.Parameters.ContainsKey('Source')) { throw 'This NSP.Bootstrap version lacks Get-NSPSecret -Source. Update it.' }
    NSP.Bootstrap\Get-NSPSecret -Name $SecretName -Source $SecretSource -Vault $Vault
}
