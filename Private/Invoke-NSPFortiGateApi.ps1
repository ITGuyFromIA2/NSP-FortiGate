function Invoke-NSPFortiGateApi {
    # One read from a FortiGate's REST API. GET only, and only the paths listed here. Returns
    # StatusCode, Data (the whole response envelope, when 200) and Error. Never includes the token.
    param(
        [Parameter(Mandatory)]$Connection,
        [Parameter(Mandatory)][string]$BaseUri,
        [Parameter(Mandatory)][securestring]$ApiToken,
        [Parameter(Mandatory)][string]$Path,
        [string]$Vdom
    )
    $allowed = 'system/status', 'system/firmware', 'system/resource/usage', 'system/ha-checksums', 'system/interface',
        'system/available-certificates', 'license/status', 'vpn/ipsec', 'web-ui/state'
    if ($Path -notin $allowed) { throw "Endpoint not allowed: $Path." }
    $uri = "$BaseUri/api/v2/monitor/$Path"
    if ($Vdom) { $uri += '?vdom=' + [uri]::EscapeDataString($Vdom) }

    $request = New-Object System.Net.Http.HttpRequestMessage -ArgumentList ([Net.Http.HttpMethod]::Get), $uri
    $response = $null
    try {
        $null = $request.Headers.TryAddWithoutValidation('Authorization', 'Bearer ' + (New-Object Net.NetworkCredential -ArgumentList '', $ApiToken).Password)
        $null = $request.Headers.TryAddWithoutValidation('Accept', 'application/json')
        try { $response = $Connection.Client.SendAsync($request).GetAwaiter().GetResult() }
        catch {
            $seen = $Connection.Handler.PresentedFingerprint
            $inner = $_.Exception
            while ($inner.InnerException) { $inner = $inner.InnerException }
            $message = if ($inner -is [Threading.Tasks.TaskCanceledException] -or $inner -is [TimeoutException]) { 'No answer before the timeout.' }
                elseif ($inner -is [Security.Authentication.AuthenticationException] -or ($seen -and $_.Exception.ToString() -match 'SSL|TLS|certificate')) {
                    "Certificate not trusted. It presented SHA-256 fingerprint $seen. Compare that with the FortiGate's own certificate before using it as the pinned fingerprint."
                }
                else { $inner.Message }
            return [pscustomobject]@{ StatusCode = 0; Data = $null; Error = $message }
        }
        $code = [int]$response.StatusCode
        if ($code -ne 200) {
            $message = switch ($code) {
                401 { 'HTTP 401: token refused. Check the token, and that this computer is in the API administrator''s trusted hosts.' }
                403 { 'HTTP 403: the administrator profile does not allow this read.' }
                404 { 'HTTP 404: not available on this model or FortiOS version.' }
                default { "HTTP $code." }
            }
            return [pscustomobject]@{ StatusCode = $code; Data = $null; Error = $message }
        }
        try {
            $data = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json
            if ($null -eq $data -or -not $data.PSObject.Properties['results']) { throw 'no results' }
        } catch { return [pscustomobject]@{ StatusCode = $code; Data = $null; Error = 'The answer was not FortiOS API data. Check the address and port.' } }
        [pscustomobject]@{ StatusCode = $code; Data = $data; Error = $null }
    } finally {
        if ($response) { $response.Dispose() }
        $request.Dispose()
    }
}
