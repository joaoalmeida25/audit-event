Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'Correlation.psm1') -ErrorAction Stop

function Test-SamProtectedActor {
    param($ProcessId, [string]$Image, [uint32]$MonitorId=$PID)
    $path = Get-SamPathKey $Image
    if (!$ProcessId -or $ProcessId -le 4 -or $ProcessId -eq $MonitorId -or !$path) { return $true }
    foreach ($root in @($env:SystemRoot, $env:ProgramFiles, ([Environment]::GetEnvironmentVariable('ProgramFiles(x86)')))) {
        if ($root -and $path.StartsWith($root.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    $path -match '\\(?:Windows|Program Files(?: \(x86\))?|Windows Defender|Windows Defender Advanced Threat Protection|Sysinternals)\\|\\(?:System|Registry|smss|csrss|wininit|winlogon|services|lsass|lsaiso|svchost|MsMpEng|NisSrv|MsSense|SenseIR|MpCmdRun|SecurityHealthService|SecurityHealthSystray|Sysmon(?:64a?)?|procmon(?:64a?)?|procexp(?:64a?)?|autoruns(?:64a?)?|pwsh|powershell|cmd|codex|wermgr|WerFault)\.exe$'
}

function New-SamContainment {
    param([bool]$Synthetic, [bool]$Arm, [string]$AuthorizedTag, $Config, $Adapter, [ValidateRange(1,8)][int]$Limit=3)
    $mode = 'ALERTA'
    $target = $null
    if ($Synthetic -and $Config.mode -ne 'Targeted') { $mode = 'SIMULADA' }
    if ($Arm) {
        $matches = @($Config.targets | Where-Object { $_.type -ceq 'Path' -and $_.tag -ceq $AuthorizedTag })
        if ($Synthetic -or $Config.mode -notin @('Hybrid','OfflineCritical') -or $matches.Count -ne 1 -or $null -eq $Adapter -or $Adapter.Execute -isnot [scriptblock]) {
            throw 'Contenção requer opção explícita, adaptador e exatamente uma tag de caminho autorizada.'
        }
        if (Test-SamProtectedActor 100 $matches[0].value 0) { throw 'O alvo autorizado está protegido.' }
        $target = $matches[0]
        $mode = 'ARMADA'
    }
    @{ mode=$mode; target=$target; adapter=$Adapter; limit=$Limit; attempted=0; succeeded=0; failed=0; planned=0; blocked=$null }
}

function New-SamContainmentPlan {
    param($State, $Alert, $Event, $Attribution, [bool]$Healthy)
    if ($Alert.action -ne 'termination_review') { return }
    $processId = Get-SamField $Event pid
    $image = Get-SamField $Event image
    $processGuid = Get-SamField $Event processGuid
    $decision = 'manual_review'
    $reason = 'manual_termination_if_appropriate'
    if ($State.mode -eq 'SIMULADA') { $decision='simulated'; $reason='dry_run' }
    elseif ($State.mode -eq 'ARMADA') {
        if (!$Healthy -or !$Attribution.continuity -or $Attribution.outOfOrder -or (Get-SamField $Attribution pidLifetimeUncertain)) {
            $reason = 'monitor_state_uncertain'
        }
        elseif ($State.attempted -ge $State.limit) { $reason = 'session_limit' }
        elseif ($Attribution.confidence -ne 'HIGH' -or !$Attribution.startUtc -or !$processGuid -or
            ([datetimeoffset]::Parse($Event.utc) - [datetimeoffset]::Parse($Attribution.startUtc)).TotalMinutes -gt 5 -or
            $Event.source -cne 'Sysmon' -or $Event.operation -cnotin @('remote_thread','process_tampering_reported') -or
            $Alert.confidence -ne 'HIGH' -or $State.target.tag -cnotin @($Attribution.tags) -or $image -ne $State.target.value) {
            $reason = 'actor_not_individually_authorized'
        } elseif (Test-SamProtectedActor $processId $image) { $reason = 'actor_protected' }
        else { $decision='verify_and_terminate'; $reason='eligible_pending_live_identity_check' }
    }
    $State.planned++
    [pscustomobject][ordered]@{
        schemaVersion=2; utc=[datetime]::UtcNow.ToString('o'); sessionId=$Event.sessionId; ruleId=$Alert.ruleId
        source=$Event.source; operation=$Event.operation; recordId=$Event.recordId; generation=$Event.generation; mode=$State.mode
        pid=$processId; processGuid=$processGuid; image=$image; startUtc=$Attribution.startUtc
        decision=$decision; reason=$reason; result='planned'
    }
}

function Invoke-SamContainmentPlan {
    param($State, $Plan)
    if ($State.mode -ne 'ARMADA' -or $Plan.decision -ne 'verify_and_terminate' -or $State.attempted -ge $State.limit -or
        $Plan.source -cne 'Sysmon' -or $Plan.operation -cnotin @('remote_thread','process_tampering_reported') -or
        !$Plan.startUtc -or !$Plan.processGuid -or $Plan.image -ne $State.target.value -or
        (Test-SamProtectedActor $Plan.pid $Plan.image)) { return }
    $State.attempted++
    $result = 'adapter_failure'
    try {
        $outcome = & $State.adapter.Execute $Plan
        if ($outcome -is [string] -and $outcome -cin @('terminated','identity_mismatch','protected','unavailable','termination_failed','exit_unconfirmed')) {
            $result = $outcome
        }
    } catch { $result = 'adapter_failure' }
    if ($result -eq 'terminated') { $State.succeeded++ } else { $State.failed++ }
    $record = [ordered]@{}
    foreach ($property in $Plan.PSObject.Properties) { $record[$property.Name] = $property.Value }
    $record.utc = [datetime]::UtcNow.ToString('o')
    $record.result = $result
    [pscustomobject]$record
}

function New-SamNativeContainmentAdapter {
    if (!('SamV2.ProcessGuard' -as [type])) {
        Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace SamV2 {
    public sealed class ProcessGuard : IDisposable {
        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, uint pid);
        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern uint GetProcessId(SafeProcessHandle handle);
        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern uint WaitForSingleObject(SafeProcessHandle handle, uint milliseconds);
        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern bool GetProcessTimes(SafeProcessHandle handle, out long created,
            out long exited, out long kernel, out long user);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern bool QueryFullProcessImageNameW(SafeProcessHandle handle, uint flags,
            StringBuilder name, ref uint size);
        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern bool IsProcessCritical(SafeProcessHandle handle, out int critical);
        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern bool GetProcessInformation(SafeProcessHandle handle, int infoClass, out uint protection, uint size);
        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern bool TerminateProcess(SafeProcessHandle handle, uint exitCode);
        [DllImport("advapi32.dll", ExactSpelling = true)]
        private static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);
        [DllImport("advapi32.dll", ExactSpelling = true)]
        private static extern bool GetTokenInformation(SafeAccessTokenHandle token, int type, out uint value,
            uint size, out uint returned);

        private readonly SafeProcessHandle handle;
        public ProcessGuard(uint pid) {
            // Synchronize, query limited information and terminate on the same object.
            handle = OpenProcess(0x101001, false, pid);
        }
        public string Verify(uint pid, long start, string image) {
            if (handle.IsInvalid || WaitForSingleObject(handle, 0) != 258 ||
                !GetProcessTimes(handle, out long created, out _, out _, out _)) return "unavailable";
            var path = new StringBuilder(32768);
            uint length = (uint)path.Capacity;
            if (!QueryFullProcessImageNameW(handle, 0, path, ref length)) return "unavailable";
            if (GetProcessId(handle) != pid || created != start ||
                !String.Equals(image, path.ToString(), StringComparison.OrdinalIgnoreCase)) return "identity_mismatch";
            if (!IsProcessCritical(handle, out int critical) || critical != 0 ||
                !GetProcessInformation(handle, 7, out uint protection, 4) || protection != 0xfffffffe) return "protected";
            if (!OpenProcessToken(handle, 8, out var token)) return "protected";
            using (token)
            using (var owner = new WindowsIdentity(token.DangerousGetHandle()))
            using (var monitor = WindowsIdentity.GetCurrent()) {
                if (!GetTokenInformation(token, 12, out uint session, 4, out _) || session == 0 ||
                    !GetTokenInformation(monitor.AccessToken, 12, out uint ownSession, 4, out _) || session != ownSession ||
                    owner.IsSystem || owner.User == null || !owner.User.Equals(monitor.User) ||
                    owner.User.IsWellKnown(WellKnownSidType.LocalServiceSid) || owner.User.IsWellKnown(WellKnownSidType.NetworkServiceSid))
                    return "protected";
            }
            return "verified";
        }
        public string TerminateVerified(uint pid, long start, string image) {
            string verified = Verify(pid, start, image);
            if (verified != "verified") return verified;
            if (!TerminateProcess(handle, 1)) return "termination_failed";
            return WaitForSingleObject(handle, 1000) == 0 ? "terminated" : "exit_unconfirmed";
        }
        public void Dispose() { handle.Dispose(); }
    }
}
'@
    }
    @{
        Execute = {
            param($plan)
            if (Test-SamProtectedActor $plan.pid $plan.image) { return 'protected' }
            $start = [datetimeoffset]::Parse($plan.startUtc, [Globalization.CultureInfo]::InvariantCulture).UtcDateTime.ToFileTimeUtc()
            $guard = [SamV2.ProcessGuard]::new($plan.pid)
            try { $guard.TerminateVerified($plan.pid, $start, $plan.image) }
            finally { $guard.Dispose() }
        }
    }
}

Export-ModuleMember -Function New-SamContainment,New-SamContainmentPlan,Invoke-SamContainmentPlan,New-SamNativeContainmentAdapter,Test-SamProtectedActor
