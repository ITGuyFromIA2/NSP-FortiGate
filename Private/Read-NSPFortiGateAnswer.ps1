function Read-NSPFortiGateAnswer {
    # One typed answer. Separate so the tests can stand in for the person.
    param([Parameter(Mandatory)][string]$Prompt)
    ([string](Read-Host -Prompt $Prompt)).Trim()
}
