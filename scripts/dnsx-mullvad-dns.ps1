<#
.SYNOPSIS
Temporarily permits dnsx's default DNS resolver pool through Mullvad.

.NOTES
Run on the host running Mullvad, not inside a VM that only uses its NAT connection.
Uses the official Mullvad CLI. NullBound never invokes this helper automatically.
Custom DNS overrides Mullvad content blockers while enabled. Restore returns to
Mullvad default DNS with ad blocking, as the original helper did; it does not
restore arbitrary previous custom DNS settings.

.EXAMPLE
.\scripts\dnsx-mullvad-dns.ps1 Enable

.EXAMPLE
.\scripts\dnsx-mullvad-dns.ps1 Restore

.EXAMPLE
.\scripts\dnsx-mullvad-dns.ps1 Run { dnsx -l domains.txt }
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('Enable', 'Restore', 'Run')]
    [string] $Action,

    [Parameter(Position = 1)]
    [scriptblock] $Command
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# dnsx v1.3.1 DefaultResolvers, verified 2026-12-16 (Cloudflare, Google, Quad9, OpenDNS).
# https://github.com/projectdiscovery/dnsx/blob/v1.3.1/libs/dnsx/dnsx.go
$DnsxResolvers = @(
    '1.1.1.1',
    '1.0.0.1',
    '8.8.8.8',
    '8.8.4.4',
    '9.9.9.9',
    '149.112.112.112',
    '208.67.222.222',
    '208.67.220.220'
)

function Find-MullvadCli {
    foreach ($name in @('mullvad', 'mullvad.exe')) {
        $installed = Get-Command $name -ErrorAction SilentlyContinue
        if ($null -ne $installed) {
            return $installed.Source
        }
    }

    $candidates = @()
    if ($env:ProgramFiles) {
        $candidates += Join-Path $env:ProgramFiles 'Mullvad VPN\resources\mullvad.exe'
    }
    if (${env:ProgramFiles(x86)}) {
        $candidates += Join-Path ${env:ProgramFiles(x86)} 'Mullvad VPN\resources\mullvad.exe'
    }

    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return $candidate
        }
    }

    throw 'Mullvad CLI was not found in PATH or the standard Windows installation folders.'
}

function Invoke-Mullvad {
    param([Parameter(Mandatory = $true)][string[]] $Arguments)

    & $script:MullvadCli @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Mullvad CLI exited with code $LASTEXITCODE."
    }
}

function Enable-DnsxResolvers {
    Write-Host "Allowing $($DnsxResolvers.Count) dnsx resolvers through Mullvad..."
    Invoke-Mullvad -Arguments (@('dns', 'set', 'custom') + $DnsxResolvers)
    Invoke-Mullvad -Arguments @('dns', 'get')
}

# shortcut: Restore uses default DNS with ad blocking; capture prior settings if exact restoration is needed.
function Restore-DefaultDns {
    Write-Host 'Restoring default Mullvad DNS with ad blocking enabled...'
    Invoke-Mullvad -Arguments @('dns', 'set', 'default', '--block-ads')
    Invoke-Mullvad -Arguments @('dns', 'get')
}

$MullvadCli = Find-MullvadCli

switch ($Action) {
    'Enable' {
        Enable-DnsxResolvers
    }
    'Restore' {
        Restore-DefaultDns
    }
    'Run' {
        if ($null -eq $Command) {
            throw 'Run requires a script block, for example: Run { dnsx -l domains.txt }'
        }

        $commandExitCode = 0
        $commandError = $null
        $restoreError = $null

        try {
            Enable-DnsxResolvers
            $global:LASTEXITCODE = 0
            & $Command
            $commandExitCode = $LASTEXITCODE
        }
        catch {
            $commandError = $_
            $commandExitCode = 1
        }
        finally {
            try {
                Restore-DefaultDns
            }
            catch {
                $restoreError = $_
                Write-Warning "Automatic Mullvad DNS restoration failed: $($_.Exception.Message)"
            }
        }

        if ($null -ne $commandError) {
            throw $commandError
        }
        if ($null -ne $restoreError) {
            exit 1
        }
        exit $commandExitCode
    }
}
