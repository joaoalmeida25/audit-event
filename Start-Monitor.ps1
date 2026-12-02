#Requires -Version 7.4
[CmdletBinding()]
param(
    [ValidateSet('Global','Hybrid','OfflineCritical','Targeted')][string]$Mode,
    [ValidateNotNullOrEmpty()][string]$ConfigPath,
    [ValidateNotNullOrEmpty()][string]$OutputPath,
    [ValidateRange(1,604800)][int]$DurationSeconds,
    [ValidateNotNullOrEmpty()][string]$TargetPath,
    [ValidateNotNullOrEmpty()][string]$TargetDirectory,
    [ValidateRange(1,4294967295)][long]$TargetPid,
    [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$TargetSha256,
    [switch]$Version,
    [switch]$ConfirmPhysicalIsolation,
    [switch]$Demo,
    [switch]$DryRun,
    [switch]$EnableContainment,
    [ValidatePattern('^[A-Za-z0-9_-]{1,32}$')][string]$ContainmentTargetTag,
    [switch]$ShowFilePaths,
    [ValidatePattern('^[A-Za-z0-9_-]{1,32}$')][string]$FileTargetTag,
    [ValidateNotNullOrEmpty()][string]$ProcmonCsv,
    [string]$ProcmonDate,
    [ValidateRange(-840,840)][int]$ProcmonUtcOffsetMinutes,
    [Alias('NonInteractive')][switch]$Plain
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($Version) {
    (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'VERSION') -Raw).Trim()
    exit 0
}
if (!$IsWindows) {
    Write-Host 'Audit Event requer Windows.'
    exit 10
}
try {
    foreach ($module in @('Configuration','Telemetry','Health','Detection','Containment','Correlation','Monitor')) {
        Import-Module (Join-Path $PSScriptRoot "modules/$module.psm1")
    }
    $targets = @(
        if ($TargetPath) { [pscustomobject]@{ tag='cli-path'; type='Path'; value=$TargetPath } }
        if ($TargetDirectory) { [pscustomobject]@{ tag='cli-directory'; type='Directory'; value=$TargetDirectory } }
        if ($TargetPid) { [pscustomobject]@{ tag='cli-pid'; type='PID'; value=$TargetPid } }
        if ($TargetSha256) { [pscustomobject]@{ tag='cli-sha256'; type='SHA256'; value=$TargetSha256 } }
    )
    if ($targets.Count -and !$Mode -and !$ConfigPath) { $Mode = 'Targeted' }
    $config = Get-SamConfig $PSScriptRoot $ConfigPath $Mode $OutputPath -AdditionalTargets $targets
    if ($targets.Count -and $config.mode -eq 'Global') { throw 'Seletores diretos requerem Targeted, Hybrid ou OfflineCritical.' }
    if ($ConfirmPhysicalIsolation -and ($Demo -or $config.mode -ne 'OfflineCritical')) {
        throw 'A confirmação se aplica apenas ao OfflineCritical real.'
    }
    if ($EnableContainment.IsPresent -ne [bool]$ContainmentTargetTag -or ($EnableContainment -and ($Demo -or $DryRun -or $ProcmonCsv -or $config.mode -notin @('Hybrid','OfflineCritical')))) {
        throw 'Opções de contenção incompatíveis.'
    }
    if ($FileTargetTag -and ($config.mode -eq 'Global' -or $FileTargetTag -cnotin @($config.targets | ForEach-Object { $_.tag }))) {
        throw 'O filtro de arquivos requer uma tag configurada em Hybrid, OfflineCritical ou Targeted.'
    }
    $options = @{
        Rules=@(Read-SamRules (Join-Path $PSScriptRoot 'rules/default.json'))
        ShowFilePaths=$ShowFilePaths.IsPresent
        FileTargetTag=$FileTargetTag
    }
    if ($TargetPid -and !$Demo) {
        $options.PinnedPid = Get-SamRunningIdentity $TargetPid
        if (!$options.PinnedPid) {
            [Console]::Error.WriteLine('Audit Event | PID informado não está ativo ou seus metadados de identidade estão indisponíveis.')
            exit 10
        }
    }
    $containmentAdapter = $null
    if ($EnableContainment) { $containmentAdapter = New-SamNativeContainmentAdapter }
    $options.Containment = New-SamContainment ($Demo -or $DryRun -or [bool]$ProcmonCsv) $EnableContainment.IsPresent $ContainmentTargetTag $config $containmentAdapter
    if ($ProcmonCsv) {
        [DateOnly]$date = [DateOnly]::MinValue
        if ($config.mode -ne 'Global' -or $ConfirmPhysicalIsolation -or $DurationSeconds -or
            !$PSBoundParameters.ContainsKey('ProcmonUtcOffsetMinutes') -or
            ![DateOnly]::TryParseExact($ProcmonDate, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$date)) {
            throw 'CSV offline requer Global, data e deslocamento UTC explícitos.'
        }
        $options.Procmon = @{ Path=$ProcmonCsv; Root=$PSScriptRoot; Date=$date; Offset=$ProcmonUtcOffsetMinutes }
    } elseif ($PSBoundParameters.ContainsKey('ProcmonDate') -or $PSBoundParameters.ContainsKey('ProcmonUtcOffsetMinutes')) {
        throw 'Data e deslocamento se aplicam apenas ao CSV offline.'
    }
    $plainOutput = $Plain.IsPresent -or [Console]::IsOutputRedirected -or [Console]::IsErrorRedirected -or
        $Host.Name -ne 'ConsoleHost' -or [Environment]::GetCommandLineArgs() -contains '-NonInteractive'
    if ($ProcmonCsv) {
        $adapter = $null
        $health = $null
    } elseif ($Demo) {
        $adapter = New-SamDemoAdapter (Join-Path $PSScriptRoot 'tests/fixtures')
        $health = ${function:Get-SamDemoHealth}
    } else {
        $adapter = New-SamEventAdapter
        $health = ${function:Get-SamHostHealth}
    }
} catch {
    [Console]::Error.WriteLine('Audit Event | configuração ou inicialização inválida. Confira modo, seletores, opções e caminhos locais.')
    exit 10
}
exit (Invoke-SamMonitor $config $adapter $health $Demo.IsPresent $plainOutput $ConfirmPhysicalIsolation.IsPresent $DurationSeconds $options)
