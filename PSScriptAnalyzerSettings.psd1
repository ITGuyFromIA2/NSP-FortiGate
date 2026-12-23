@{
    IncludeDefaultRules = $true
    Severity = @('Error', 'Warning')
    # The shared sibling-module loader announces installs with Write-Host on purpose.
    ExcludeRules = @('PSAvoidUsingWriteHost')
}
