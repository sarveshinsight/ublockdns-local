param(
    [Parameter(Position = 0)]
    [string]$url,
    [Parameter()]
    [ValidateSet("enable", "disable")]
    [string]$Action
)

if ($PSBoundParameters.ContainsKey('url') -and $url -notmatch '^ublockdns://(enable|disable)/?$') {
    Write-Error "Invalid ublockdns protocol URL."
    exit 1
}

if (-not $Action) {
    if (-not $url -or $url -notmatch '^ublockdns://(enable|disable)/?$') {
        Write-Error "Invalid ublockdns protocol URL."
        exit 1
    }
    $Action = $Matches[1]
}

# Require Administrator privileges
if (-Not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $safeAction = if ($Action -eq "enable") { "enable" } else { "disable" }
    Start-Process -FilePath "powershell.exe" -Verb RunAs -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ('"{0}"' -f $PSCommandPath), "-Action", $safeAction)
    exit 0
}

# The working directory when launched by protocol handler might be system32.
# We need to switch to the script directory to run proxy.exe.
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location -LiteralPath $scriptDir

if ($Action -eq "enable") {
    # 1. Start the proxy
    Stop-Process -Name "proxy" -ErrorAction SilentlyContinue
    if (-Not (Test-Path ".\proxy.exe")) {
        $goCmd = Get-Command go -ErrorAction SilentlyContinue
        if (-not $goCmd) {
            Add-Type -AssemblyName System.Windows.Forms
            [System.Windows.Forms.MessageBox]::Show("proxy.exe not found and 'go' is not on PATH.", "UblockDNS Error")
            exit 1
        }
        & $goCmd.Source build -o proxy.exe .\cmd\proxy\main.go
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path ".\proxy.exe")) {
            Add-Type -AssemblyName System.Windows.Forms
            [System.Windows.Forms.MessageBox]::Show("Failed to build proxy.exe.", "UblockDNS Error")
            exit 1
        }
    }
    Start-Process -FilePath (Join-Path $scriptDir "proxy.exe") -WindowStyle Hidden

    # 2. Set DNS to 127.0.0.2 (and ::1 for IPv6 to prevent leaks)
    $adapters = Get-NetAdapter | Where-Object { $_.Status -eq "Up" -and $_.Name -notmatch "vEthernet|Virtual|Loopback|Bluetooth" }
    foreach ($adapter in $adapters) {
        try {
            Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses ("127.0.0.2", "::1") -ErrorAction Stop
        } catch {
            Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses ("127.0.0.2") -ErrorAction SilentlyContinue
        }
    }

    Add-Type -AssemblyName System.Windows.Forms
    [System.Windows.Forms.MessageBox]::Show("UblockDNS Enabled! System DNS is now routed through Docker.", "UblockDNS")

} elseif ($Action -eq "disable") {
    # 1. Kill the proxy
    Stop-Process -Name "proxy" -ErrorAction SilentlyContinue

    # 2. Revert DNS
    $adapters = Get-NetAdapter | Where-Object { $_.Status -eq "Up" -and $_.Name -notmatch "vEthernet|Virtual|Loopback|Bluetooth" }
    foreach ($adapter in $adapters) {
        Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ResetServerAddresses
    }
    Clear-DnsClientCache

    Add-Type -AssemblyName System.Windows.Forms
    [System.Windows.Forms.MessageBox]::Show("UblockDNS Disabled! System DNS restored to automatic (DHCP).", "UblockDNS")
}
