function Invoke-NSPFortiGateBrowserApi {
    # One REST call with the signed-in administrator's session. Only the calls needed to add an API
    # user are allowed. Returns the results, or $null for a GET of something that does not exist.
    param([Parameter(Mandatory)]$Session, [ValidateSet('GET', 'POST')][string]$Method = 'GET', [Parameter(Mandatory)][string]$Path, [hashtable]$Body)
    $allowed = '^(GET cmdb/system/(global|(accprofile|api-user)/[A-Za-z0-9_-]+)|POST cmdb/system/(accprofile|api-user)|POST monitor/system/api-user/generate-key)$'
    if ("$Method $Path" -cnotmatch $allowed) { throw "Call not allowed: $Method $Path." }
    $reply = NSP.Toolkit\Invoke-NSPBrowserRequest -Session $Session -Method $Method -Path "/api/v2/$Path" -Body $Body -CsrfCookie '^ccsrf_?token'
    if ($reply.StatusCode -eq 404 -and $Method -eq 'GET') { return $null }
    if ($reply.StatusCode -ne 200 -or -not $reply.Data) {
        $detail = @(Get-NSPFortiGateProperty $reply.Data 'error'; Get-NSPFortiGateProperty $reply.Data 'cli_error') | Where-Object { $_ }
        throw "The FortiGate refused $Method $Path (HTTP $($reply.StatusCode)$(if ($detail) { ", error $($detail -join ', ')" }))."
    }
    Get-NSPFortiGateProperty $reply.Data 'results'
}
