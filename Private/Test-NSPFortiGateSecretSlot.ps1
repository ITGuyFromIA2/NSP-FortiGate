function Test-NSPFortiGateSecretSlot {
    # Throws unless a new secret of this name can be stored: the store is ready and the name is free.
    param([Parameter(Mandatory)][string]$SecretName, [Parameter(Mandatory)][string]$Vault)
    try { Import-Module NSP.Bootstrap, Microsoft.PowerShell.SecretManagement -ErrorAction Stop }
    catch { throw 'Storing the token needs NSP.Bootstrap and its secret store. Install NSP.Bootstrap and run Initialize-NSPSecretStore.' }
    if (-not (Get-SecretVault -Name $Vault -ErrorAction SilentlyContinue) -or -not (Test-SecretVault -Name $Vault -ErrorAction SilentlyContinue)) { throw "The secret vault '$Vault' is not ready. Run Initialize-NSPSecretStore." }
    if (Get-SecretInfo -Name $SecretName -Vault $Vault -ErrorAction Stop | Where-Object Name -EQ $SecretName) { throw "A secret named $SecretName already exists. Use another -SecretName, or remove it with Remove-NSPSecret." }
}
