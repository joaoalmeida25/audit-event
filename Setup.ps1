#Requires -Version 7.4
[CmdletBinding()]
param(
    [string]$ConfigPath,
    [ValidateCount(0,16)][string[]]$ToolDirectory = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (!$IsWindows) {
    Write-Host 'Audit Event requer Windows.'
    exit 10
}
try {
    foreach ($module in @('Configuration','Health')) {
        Import-Module (Join-Path $PSScriptRoot "modules/$module.psm1")
    }
    $config = Get-SamConfig $PSScriptRoot $ConfigPath
    $profiles = Get-SamSources
    $dependencies = [ordered]@{}
    foreach ($command in @('Get-NetAdapter','Get-NetRoute','Get-NetFirewallProfile','Get-MpComputerStatus','Get-AuthenticodeSignature')) {
        $dependencies[$command] = $null -ne (Get-Command $command -ErrorAction SilentlyContinue)
    }
    $dependencies.auditpol = [IO.File]::Exists((Join-Path ([Environment]::SystemDirectory) 'auditpol.exe'))
    $administrator = 'UNKNOWN'
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try {
            $principal = [Security.Principal.WindowsPrincipal]::new($identity)
            $administrator = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        } finally { $identity.Dispose() }
    } catch {}
    $tools = @(
        for ($index = 0; $index -lt $ToolDirectory.Count; $index++) {
            $directory = Resolve-SamLocalPath $ToolDirectory[$index] $PSScriptRoot -Absolute
            Assert-SamDirectoryPath $directory
            if (![IO.Directory]::Exists($directory)) { throw 'Diretório de ferramentas indisponível.' }
            foreach ($name in @('Sysmon.exe','Sysmon64.exe','Sysmon64a.exe','Procmon.exe','Procmon64.exe','Procmon64a.exe',
                    'Autoruns.exe','Autoruns64.exe','Autoruns64a.exe','Autorunsc.exe','Autorunsc64.exe','Autorunsc64a.exe')) {
                $file = [IO.FileInfo]::new((Join-Path $directory $name))
                $status = 'NOT_FOUND'
                if ($file.Exists) {
                    $status = 'UNKNOWN'
                    try {
                        if (!($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                            $status = [string](Get-AuthenticodeSignature -LiteralPath $file.FullName).Status
                        }
                    } catch {}
                }
                [pscustomobject]@{ directoryIndex=$index; file=$name; signature=$status }
            }
        }
    )
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($config.outputPath))
    [ordered]@{
        utc=[DateTime]::UtcNow.ToString('o'); powerShell=$PSVersionTable.PSVersion.ToString()
        administratorToken=$administrator; dependencies=$dependencies
        freeBytes=$drive.AvailableFreeSpace; configuredReserveBytes=$config.reserveDiskBytes
        hostHealth=Get-SamHostHealth $profiles $config.sources
        audit=Get-SamAuditDiagnostic; tools=$tools
        procmon='MANUAL_ONLY_NOT_COLLECTED'; autoruns='MANUAL_ONLY_NOT_COLLECTED'
    } | ConvertTo-Json -Depth 10
} catch {
    Write-Host 'Audit Event | diagnóstico indisponível ou parâmetros inválidos.'
    exit 10
}
