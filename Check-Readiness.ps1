#Requires -Version 7.4
[CmdletBinding()]
param(
    [string]$DiagnosticJson,
    [string]$ConfigPath,
    [switch]$SaclReviewed,
    [switch]$SysmonConfigReviewed
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
try {
    if (!$DiagnosticJson -or $DiagnosticJson.Length -gt 65536) { throw 'Diagnóstico ausente ou acima do limite.' }
    Import-Module (Join-Path $PSScriptRoot 'modules/Configuration.psm1')
    Import-Module (Join-Path $PSScriptRoot 'modules/Readiness.psm1')
    $diagnostic = ConvertFrom-Json -InputObject $DiagnosticJson -AsHashtable -Depth 12
    if ($diagnostic -isnot [Collections.IDictionary]) { throw 'Diagnóstico inválido.' }
    $config = Get-SamConfig $PSScriptRoot $ConfigPath
    Get-SamReadiness $diagnostic $config -SaclReviewed:$SaclReviewed -SysmonConfigReviewed:$SysmonConfigReviewed |
        ConvertTo-Json -Depth 10
    exit 0
} catch {
    [Console]::Error.WriteLine('Audit Event | diagnóstico JSON ou configuração indisponível/inválida.')
    exit 10
}
