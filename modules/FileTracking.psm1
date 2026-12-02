Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'Correlation.psm1') -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'Configuration.psm1') -ErrorAction Stop

function Get-SamSensitiveCategory {
    param([string]$Path)
    if (Test-SamPattern $Path '(?:^|\\)(?:Credentials|Vault)(?:\\|$)|\\System32\\config\\(?:SAM|SECURITY|SYSTEM)$') { return 'credentials' }
    if (Test-SamPattern $Path '(?:^|\\)(?:\.ssh|\.gnupg)(?:\\|$)|\\Microsoft\\Crypto\\Keys(?:\\|$)') { return 'keys' }
    if (Test-SamPattern $Path '\\(?:Google\\Chrome|Microsoft\\Edge|BraveSoftware\\Brave-Browser)\\User Data\\|\\Mozilla\\Firefox\\Profiles\\') { return 'browser_profile' }
    if (Test-SamPattern $Path '(?:^|\\)(?:TokenBroker|IdentityCache|\.aws|\.azure)(?:\\|$)') { return 'tokens' }
}

function ConvertTo-SamFileActivity {
    param($Event, $Attribution, [bool]$Synthetic=$false)
    $path = Get-SamField $Event file
    $operation = $Event.operation
    $result = 'observed'
    $disposition = $null
    $outcome = $null
    $reason = switch ($operation) {
        'created_or_overwritten' { 'provider_create_or_overwrite'; break }
        'file_delete_observed' { 'provider_delete_observed'; break }
        'file_creation_time_changed' { 'provider_creation_timestamp_change'; break }
        'alternate_stream_observed' { 'provider_named_stream_metadata'; break }
        'pe_creation_detected' { 'provider_pe_creation_detection'; break }
        'pe_creation_blocked' { $result = 'blocked'; 'provider_pe_creation_blocked'; break }
        'file_shredding_blocked' { $result = 'blocked'; 'provider_file_shredding_blocked'; break }
        'image_load' { 'provider_image_loaded'; break }
        'driver_load' { 'provider_driver_loaded'; break }
        'process_start' {
            if ($null -eq $Attribution.relation) { return }
            $operation = 'artifact_execution_correlated'
            $result = 'path_association'
            $path = $Attribution.relation.path
            'same_reported_path_and_order'
            break
        }
        'audited_object_access' {
            $type = Get-SamField $Event objectType
            if ($type -eq 'File') { $operation = 'audited_file_access' }
            elseif (!$type -or $type -notin @('Key','Process','Thread','Token','Mutant','Event','Section','Directory','Device','ObjectType','ALPC Port')) {
                $operation = 'audited_object_type_unknown'
            } else { return }
            $path = Get-SamField $Event object
            $result = 'access_audited'
            'object_access_mask_without_file_outcome'
            break
        }
        default {
            if ($Event.source -ne 'Procmon') { return }
            $result = $Event.result
            $disposition = Get-SamField $Event disposition
            $outcome = Get-SamField $Event outcome
            $Event.reason
        }
    }
    $destination = Get-SamField $Event destinationPath
    $classification = 'file_activity'
    if (!$path -or $operation -eq 'audited_object_type_unknown') { $classification = 'unknown' }
    else {
        $sensitive = Get-SamSensitiveCategory $path
        if ($sensitive) { $classification = $sensitive }
        elseif ($operation -ne 'audited_file_access' -and (Test-SamPattern $path '\\(?:Cache|Code Cache|GPUCache|Logs)\\') -and
            (Test-SamPattern $path '\.(?:log|tmp|cache|etl)$')) { $classification = 'cache_or_log_compatible' }
    }
    $origin = $null
    $reported = $null
    if ($path -match '^(?:[A-Za-z]:[\\/]|\\\\[^\\]+\\[^\\]+|\\Device\\[^\\]+\\|\\\?\?\\)' -and
        $path -notmatch '(?:^|[\\/])\.{1,2}(?:[\\/]|$)') { $origin = $path }
    elseif ($path) { $reported = $path }
    [pscustomobject][ordered]@{
        schemaVersion=2; sessionId=$Event.sessionId; utc=$Event.utc; source=$Event.source; synthetic=$Synthetic
        generation=$Event.generation; recordId=$Event.recordId; actorImage=(Get-SamField $Event image)
        actorName=(Get-SamField $Event actorName); pid=(Get-SamField $Event pid); processGuid=(Get-SamField $Event processGuid)
        ancestry=$Attribution.ancestry; attributionConfidence=$Attribution.confidence
        attributionBasis=$Attribution.basis; targetTags=$Attribution.tags; outOfOrder=$Attribution.outOfOrder
        correlationContinuity=$Attribution.continuity; relation=$Attribution.relation
        operation=$operation; originPath=$origin; reportedPath=$reported; destinationPath=$destination
        result=$result; classification=$classification; reason=$reason; accessMask=(Get-SamField $Event accessMask)
        disposition=$disposition; outcome=$outcome; sha256=(Get-SamField $Event sha256); hashRole=(Get-SamField $Event hashRole)
    }
}

function New-SamFileSummary {
    param([string]$FilterTag)
    [ordered]@{
        observed=[long]0; unattributed=[long]0; targeted=[long]0; linkedExecutions=[long]0
        byOperation=@{}; byClassification=@{}; byResult=@{}; byProcess=@{}; byFolder=@{}
        filterTag=$FilterTag; filterMatches=[long]0
    }
}

function Add-SamFileCount {
    param($Table, [string]$Label, [int]$Limit)
    if (!$Label) { $Label = '[desconhecido]' }
    if ($Label.Length -gt 72 -or (!$Table.ContainsKey($Label) -and $Table.Count -ge $Limit)) { $Label = '[outros]' }
    $Table[$Label] = 1L + $Table[$Label]
}

function Add-SamFileSummary {
    param($Summary, $File)
    $Summary.observed++
    if ($File.attributionConfidence -eq 'UNKNOWN') { $Summary.unattributed++ }
    if (@($File.targetTags).Count) { $Summary.targeted++ }
    if ($Summary.filterTag -and $Summary.filterTag -cin $File.targetTags) { $Summary.filterMatches++ }
    Add-SamFileCount $Summary.byOperation $File.operation 24
    Add-SamFileCount $Summary.byClassification $File.classification 12
    Add-SamFileCount $Summary.byResult $File.result 12
    $actor = $File.actorImage
    if (!$actor) { $actor = $File.actorName }
    Add-SamFileCount $Summary.byProcess $actor 8
    $folder = $null
    if ($File.originPath -match '^(.+)\\[^\\]+$') { $folder = $Matches[1] }
    if ($folder -match '^[A-Za-z]:$') { $folder += '\' }
    Add-SamFileCount $Summary.byFolder $folder 8
}

function Open-SamProcmonInput {
    param([string]$Path, [string]$Root, [long]$MaxBytes)
    $full = Resolve-SamLocalPath $Path $Root
    if ([IO.Path]::GetExtension($full) -ne '.csv') { throw 'A importação requer um CSV local explícito.' }
    if (!('SamV2.ProcmonInput' -as [type])) {
        Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace SamV2 {
    public static class ProcmonInput {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint share,
            IntPtr security, uint creation, uint flags, IntPtr template);
        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int infoClass,
            out ulong attributeTag, uint size);
        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern uint GetFileType(SafeFileHandle file);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern uint QueryDosDeviceW(string device, StringBuilder target, int capacity);

        public static FileStream Open(string path, long maximum) {
            var handles = new List<SafeFileHandle>();
            try {
                string current = Path.GetPathRoot(path);
                var device = new StringBuilder(4096);
                if (QueryDosDeviceW(current.TrimEnd('\\'), device, device.Capacity) == 0 ||
                    !device.ToString().StartsWith(@"\Device\HarddiskVolume", StringComparison.OrdinalIgnoreCase))
                    throw new IOException("CSV requires a directly mounted local disk volume.");
                string[] names = path.Substring(current.Length).Split('\\');
                for (int index = 0; index < names.Length; index++) {
                    current = Path.Combine(current, names[index]);
                    bool leaf = index == names.Length - 1;
                    // OPEN_REPARSE_POINT. Hold each parent without write/delete sharing
                    // while opening the next component. BACKUP_SEMANTICS opens directories.
                    var handle = CreateFileW(current, leaf ? 0x80000000u : 0x80u, 1,
                        IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
                    handles.Add(handle);
                    if (handle.IsInvalid || GetFileType(handle) != 1 ||
                        !GetFileInformationByHandleEx(handle, 9, out ulong attributes, 8) ||
                        (attributes & 0x400) != 0 || ((attributes & 0x10) != 0) == leaf)
                        throw new IOException("CSV input is unavailable or redirected.");
                    if (leaf) {
                        var stream = new FileStream(handle, FileAccess.Read);
                        try {
                            if (stream.Length > maximum) throw new IOException("CSV exceeds byte limit.");
                            handles.RemoveAt(handles.Count - 1);
                            return stream;
                        } catch { stream.Dispose(); throw; }
                    }
                }
                throw new IOException("CSV input is unavailable.");
            } finally { foreach (var handle in handles) handle.Dispose(); }
        }
    }
}
'@
    }
    [SamV2.ProcmonInput]::Open($full, $MaxBytes)
}

function Read-SamCsvLine {
    param([IO.StreamReader]$Reader, [int]$Limit)
    $line = [Text.StringBuilder]::new()
    while (($character = $Reader.Read()) -ge 0) {
        if ($character -eq 10) { return $line.ToString() }
        if ($character -eq 13 -and $Reader.Peek() -eq 10) { $null = $Reader.Read(); return $line.ToString() }
        if (($character -lt 32 -and $character -ne 9) -or $line.Length -ge $Limit) { throw 'Linha CSV inválida ou acima do limite.' }
        $null = $line.Append([char]$character)
    }
    if ($line.Length) { $line.ToString() }
}

function Split-SamCsvLine {
    param([string]$Line, [regex]$Pattern)
    $fields = [Collections.Generic.List[string]]::new()
    $position = 0
    do {
        $field = $Pattern.Match($Line, $position)
        if (!$field.Success -or $fields.Count -ge 7) { throw 'Estrutura CSV inválida.' }
        if ($field.Groups['quoted'].Success) { $fields.Add($field.Groups['quoted'].Value.Replace('""','"')) }
        else { $fields.Add($field.Groups['bare'].Value) }
        $position += $field.Length
    } while ($field.Groups['separator'].Success)
    if ($position -ne $Line.Length -or $fields.Count -ne 7) { throw 'Colunas CSV inválidas.' }
    return ,$fields.ToArray()
}

function Read-SamProcmonCsv {
    param([string]$Path, [string]$Root, [DateOnly]$Date, [int]$OffsetMinutes, [string]$SessionId,
        [ValidateRange(1,104857600)][long]$MaxBytes=16777216, [ValidateRange(1,200000)][int]$MaxRows=50000,
        [ValidateRange(128,32768)][int]$MaxLineChars=8192)
    if ($Date -eq [DateOnly]::MinValue -or $OffsetMinutes -lt -840 -or $OffsetMinutes -gt 840) { throw 'Data ou deslocamento CSV inválido.' }
    $pattern = [regex]::new('\G(?:"(?<quoted>(?:[^"]|"")*)"|(?<bare>[^",]*))(?:(?<separator>,)|\z)', 'CultureInvariant', [TimeSpan]::FromMilliseconds(50))
    $encoding = [Text.UTF8Encoding]::new($false, $true)
    $stream = Open-SamProcmonInput $Path $Root $MaxBytes
    try {
        $reader = [IO.StreamReader]::new($stream, $encoding, $false, 4096, $true)
        try {
            $header = Read-SamCsvLine $reader $MaxLineChars
            if (!$header) { throw 'CSV sem cabeçalho.' }
            if ($header[0] -eq [char]0xfeff) { $header = $header.Substring(1) }
            $columns = Split-SamCsvLine $header $pattern
            if (($columns -join '|') -cne 'Time of Day|Process Name|PID|Operation|Path|Result|Detail') { throw 'Cabeçalho Procmon não reconhecido.' }
            $row = 0
            while ($null -ne ($line = Read-SamCsvLine $reader $MaxLineChars)) {
                $row++
                if ($row -gt $MaxRows) { throw 'Limite de linhas CSV atingido.' }
                $values = Split-SamCsvLine $line $pattern
                $time, $name, $pidText, $operation, $pathText, $rawResult, $detail = $values
                if ($operation -cnotin @('ReadFile','WriteFile','CreateFile','SetRenameInformationFile','SetDispositionInformationFile')) { continue }
                [TimeOnly]$clock = [TimeOnly]::MinValue
                [uint32]$processId = 0
                $formats = [string[]]@('HH:mm:ss','HH:mm:ss.FFFFFFF','h:mm:ss tt','h:mm:ss.FFFFFFF tt')
                if (![TimeOnly]::TryParseExact($time, $formats, [Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$clock) -or
                    ![uint32]::TryParse($pidText, [Globalization.NumberStyles]::None, [Globalization.CultureInfo]::InvariantCulture, [ref]$processId) -or
                    $name.Length -gt 260 -or $name -match '[\x00-\x1f\\/]' -or $pathText.Length -gt 2048 -or $pathText -match '[\x00-\x1f]') {
                    throw 'Metadados Procmon inválidos.'
                }
                $utc = [DateTimeOffset]::new($Date.ToDateTime($clock), [TimeSpan]::FromMinutes($OffsetMinutes)).UtcDateTime.ToString('o')
                $result = 'unknown'
                if ($rawResult -ceq 'SUCCESS') { $result = 'success' }
                elseif ($rawResult -cin @('ACCESS DENIED','NAME NOT FOUND','PATH NOT FOUND','NAME COLLISION','SHARING VIOLATION','DELETE PENDING','INVALID PARAMETER','DISK FULL','NOT A DIRECTORY','CANNOT DELETE')) { $result = 'failure' }
                elseif ($rawResult -ceq 'PENDING') { $result = 'pending' }
                $destination = $null
                $disposition = $null
                $outcome = $null
                $reason = 'procmon_operation_without_final_outcome'
                switch ($operation) {
                    'ReadFile' {
                        $operation = 'file_read_attempt'
                        if ($result -eq 'success') { $operation = 'file_read_reported'; $reason = 'provider_read_success' }
                    }
                    'WriteFile' {
                        $operation = 'file_write_attempt'
                        if ($result -eq 'success') { $operation = 'file_write_reported'; $reason = 'provider_write_success' }
                    }
                    'CreateFile' {
                        $operation = 'file_open_or_create_attempt'
                        $requests = [regex]::Matches($detail, '(?:^|, )Disposition: (Open|Create|OpenIf|Overwrite|OverwriteIf|Supersede)(?=, |$)')
                        if ($requests.Count -eq 1) { $disposition = $requests[0].Groups[1].Value }
                        if ($result -eq 'success') {
                            $operation = 'file_open_or_create_unknown'
                            $reason = 'provider_success_outcome_unspecified'
                            $outcomes = [regex]::Matches($detail, '(?:^|, )OpenResult: (Opened|Created|Overwritten|Superseded)(?=, |$)')
                            $allowed = switch -CaseSensitive ($disposition) {
                                'Open' { 'Opened' }
                                'Create' { 'Created' }
                                'OpenIf' { 'Opened'; 'Created' }
                                'Overwrite' { 'Overwritten' }
                                'OverwriteIf' { 'Overwritten'; 'Created' }
                                'Supersede' { 'Superseded'; 'Created' }
                            }
                            if ($outcomes.Count -eq 1 -and $requests.Count -le 1 -and
                                (!$disposition -or $outcomes[0].Groups[1].Value -cin @($allowed))) {
                                $outcome = $outcomes[0].Groups[1].Value
                                $operation = 'file_' + $outcome.ToLowerInvariant() + '_reported'
                                $reason = 'provider_explicit_open_result'
                            } elseif (!$outcomes.Count) {
                                switch -CaseSensitive ($disposition) {
                                    'Open' { $operation = 'file_opened_reported'; $reason = 'open_only_disposition_success' }
                                    'Create' { $operation = 'file_created_inferred'; $reason = 'create_only_disposition_success' }
                                    'Overwrite' { $operation = 'file_overwritten_inferred'; $reason = 'overwrite_only_disposition_success' }
                                }
                            }
                        }
                    }
                    'SetRenameInformationFile' {
                        $operation = 'file_rename_attempt'
                        if ($result -eq 'success') { $operation = 'file_rename_reported'; $reason = 'provider_rename_success_destination_unknown' }
                        # FileName can contain commas. Accept it only as the final,
                        # explicitly labelled value in the known Procmon layout.
                        if ($detail -cmatch '^(?:ReplaceIfExists: (?:True|False), )?FileName: (.+)$') {
                            $candidate = $Matches[1]
                            if ($candidate.Length -le 2048 -and (Get-SamPathKey $candidate)) {
                                $destination = $candidate
                                if ($result -eq 'success') { $reason = 'provider_rename_success_explicit_destination' }
                            }
                        }
                    }
                    'SetDispositionInformationFile' {
                        $operation = 'file_disposition_attempt'
                        if ($result -eq 'success') {
                            $operation = 'file_disposition_reported'
                            $reason = 'disposition_success_final_deletion_unknown'
                            if ($detail -cmatch '^Delete: True(?:, Flags: [A-Za-z0-9_ ]+)?$') { $operation = 'file_delete_mark_reported' }
                        }
                    }
                }
                [pscustomobject]@{
                    schemaVersion=2; source='Procmon'; sessionId=$SessionId; utc=$utc; generation=0; recordId=$row
                    actorName=$name; pid=$processId; operation=$operation; file=$pathText; destinationPath=$destination
                    result=$result; reason=$reason; disposition=$disposition; outcome=$outcome
                }
            }
        } finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
}

Export-ModuleMember -Function Get-SamSensitiveCategory,ConvertTo-SamFileActivity,New-SamFileSummary,Add-SamFileSummary,Read-SamProcmonCsv
