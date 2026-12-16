. "$PSScriptRoot/LastVN-DNS.ps1"
function Clear-DnsClientCache {}
function Test-Portal([bool]$Fixed) {
    if ($Fixed) { return $true }
    return $script:success -and ([IO.File]::ReadAllText($tmp).Contains($line))
}
$tmp = [IO.Path]::GetTempFileName()
try {
    $raw = [byte[]](35,255,194,10,49,32,97)
    [IO.File]::WriteAllBytes($tmp,$raw)
    $success = $false
    try { Set-PortalHosts $tmp $false; throw 'Missing failure' }
    catch { if ($_.Exception.Message -notlike 'Normal TLS*') {throw} }
    if ([IO.File]::ReadAllBytes($tmp) -join ',' -ne ($raw -join ',')) {throw 'Rollback failed'}
    $success = $true
    Set-PortalHosts $tmp $false
    Set-PortalHosts $tmp $false
    if (([IO.File]::ReadAllText($tmp) -split 'LastVN-DE-managed').Count -ne 2) {throw 'Duplicate'}
    Set-PortalHosts $tmp $true
    if ([IO.File]::ReadAllBytes($tmp) -join ',' -ne ($raw -join ',')) {throw 'Undo failed'}
    try { Edit-PortalHosts '1.2.3.4 other LASTVN.RU # user' $false; throw 'Conflict' }
    catch { if ($_.Exception.Message -notlike 'An existing*') {throw} }
    Write-Host 'TESTS_OK'
} finally {
    Remove-Item -LiteralPath $tmp
    Remove-Item -Path "$tmp.LastVN.*.bak"
}
