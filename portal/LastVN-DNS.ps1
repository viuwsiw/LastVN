# Windows PowerShell 5.1+. Only a local DNS override, never a VPN or firewall change.
param([switch]$Undo)
$ErrorActionPreference = 'Stop'
$address = '83.141.87.71'
$line = "$address lastvn.ru # LastVN-DE-managed"
$codec = [Text.Encoding]::GetEncoding(28591)

function Edit-PortalHosts([string]$Text, [bool]$Remove) {
    if ($Text.Contains([char]0)) { throw 'Unsupported hosts encoding' }
    $entry = "`r`n$line`r`n"
    if ($Remove) { return $Text.Replace($entry, '').Replace($entry.Replace($address, '92.243.74.67'), '') }
    if ($Text.Contains($entry)) { return $Text }
    foreach ($row in ($Text -split '[\r\n]+')) {
        if (($row.Split('#')[0] -split '\s+') -match '^lastvn\.ru\.?$') {
            throw 'An existing lastvn.ru hosts entry was preserved.'
        }
    }
    return $Text + $entry
}

function Test-Portal([bool]$Fixed) {
    $opts = @('-q','--noproxy','*','--connect-timeout','5','--max-time','10','-s','-o','NUL','-w','%{http_code} %{remote_ip} %{content_type}')
    if ($Fixed) { $opts += @('-4','--resolve',"lastvn.ru:443:$address") }
    $result = & "$env:SystemRoot\System32\curl.exe" @opts 'https://lastvn.ru/'
    return ($LASTEXITCODE -eq 0 -and $result -like "200 $address text/html*")
}

function Set-PortalHosts([string]$File, [bool]$Remove) {
    if ((Get-Item -LiteralPath $File -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Unexpected hosts link'
    }
    $original = $codec.GetString([IO.File]::ReadAllBytes($File))
    $updated = Edit-PortalHosts $original $Remove
    if ($updated -ceq $original) { Write-Host 'No change'; return }
    if (!$Remove) {
        if (Test-Portal $false) { Write-Host 'Already reachable on real IPv4'; return }
        if (!(Test-Portal $true)) { throw 'Pinned TLS check failed. Hosts unchanged. Try LastVN.cmd.' }
    }
    $backup = "$File.LastVN.$([guid]::NewGuid().ToString('N')).bak"
    [IO.File]::Copy($File,$backup)
    Write-Host "Backup $backup"
    if ($codec.GetString([IO.File]::ReadAllBytes($File)) -cne $original) { throw 'Concurrent change' }
    try {
        [IO.File]::WriteAllBytes($File,$codec.GetBytes($updated))
        Clear-DnsClientCache
        if (!$Remove -and !(Test-Portal $false)) { throw 'Normal TLS check failed. Try LastVN.cmd.' }
    } catch {
        if ($codec.GetString([IO.File]::ReadAllBytes($File)) -ceq $updated) {
            [IO.File]::WriteAllBytes($File,$codec.GetBytes($original))
            Write-Host 'Rolled back'
            Clear-DnsClientCache
        }
        throw
    }
    if ($Remove) { Write-Host 'Removed LastVN override' }
    else { Write-Host 'LASTVN_443_OK. Fully exit Chrome and reopen it.' }
}

if ($MyInvocation.InvocationName -ne '.') {
    $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run as administrator' }
    Set-PortalHosts "$env:SystemRoot\System32\drivers\etc\hosts" $Undo.IsPresent
}
