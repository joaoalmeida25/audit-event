Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'Storage.psm1') -ErrorAction Stop

function Get-SamSourceRows {
    param($Profiles, $Cursors, $Health, [bool]$Demo)
    foreach ($name in $Cursors.Keys) {
        $cursor = $Cursors[$name]
        $status = $cursor.Status
        if ($Demo) { $status = 'SIMULATED' }
        [pscustomobject][ordered]@{
            source=$name; channel=$Profiles[$name].Channel; channelStatus=$Health.channels[$name]
            status=$status; backlog=$cursor.Backlog; events=$cursor.Written; errors=$cursor.Errors
            gaps=$cursor.Gaps; resets=$cursor.Resets; clearEvents=$cursor.ClearEvents; providerErrors=$cursor.SourceErrors
            startupUnknown=$cursor.StartupUnknown; recordId=$cursor.LastRecordId; generation=$cursor.Generation
            recoveries=$cursor.Recoveries; lastFailure=$cursor.LastFailure
        }
    }
}

function Write-SamSummary {
    param($Storage, $Summary, [bool]$Csv)
    if ($Csv) {
        try {
            $rows = @($Summary.sources | ConvertTo-Csv)
            Write-SamReportFile $Storage 'summary.csv' ($rows -join [char]10)
        } catch {
            $Summary.exitCode = 30
            $Summary.reason = 'storage_failure'
            $Summary.coverage = 'COMPROMISED'
            $Summary.isolationWarning = 'Mantenha o isolamento físico. A decisão de reconexão é externa ao Audit Event.'
            Write-Host ('Audit Event | CRÍTICO | resumo CSV indisponível | {0}' -f $Summary.isolationWarning)
        }
    }
    Write-SamReportFile $Storage 'summary.json' (ConvertTo-Json -InputObject $Summary -Depth 12)
}

Export-ModuleMember -Function Get-SamSourceRows,Write-SamSummary
