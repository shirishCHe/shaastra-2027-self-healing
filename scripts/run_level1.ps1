<#
.SYNOPSIS
    One-command deterministic Level 01 runner for SHAASTRA 2027 Self-Healing Platform.
.DESCRIPTION
    Executes every incident bundle under fixtures/incidents/ through
    `python -m src.agent.cli` with a pinned UTC timestamp, validates all inputs
    and outputs against contracts/*.schema.json, writes per-incident artifacts to
    artifacts/<incident_id>/{rca.json,summary.md,trace.json,usage_summary.json},
    aggregates usage into artifacts/usage_summary.json, and prints a concise summary.
.EXAMPLE
    .\scripts\run_level1.ps1
.EXAMPLE
    .\scripts\run_level1.ps1 -FixedTimestamp "2026-12-20T18:00:00+00:00"
#>

[CmdletBinding()]
param(
    [string]$FixturesDir = "fixtures/incidents",
    [string]$ArtifactsDir = "artifacts",
    [string]$ConfigPath = "config/run.yaml",
    [string]$FixedTimestamp = "2026-12-20T18:00:00+00:00",
    [string]$PythonExe = "python",
    [string]$Bundle = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$ResolvedFixtures = if ([System.IO.Path]::IsPathRooted($FixturesDir)) { $FixturesDir } else { Join-Path $RepoRoot $FixturesDir }
$ResolvedArtifacts = if ([System.IO.Path]::IsPathRooted($ArtifactsDir)) { $ArtifactsDir } else { Join-Path $RepoRoot $ArtifactsDir }
$ResolvedConfig = if ([System.IO.Path]::IsPathRooted($ConfigPath)) { $ConfigPath } else { Join-Path $RepoRoot $ConfigPath }

if (-not (Test-Path $ResolvedConfig)) {
    throw "Configuration file not found: $ResolvedConfig"
}

if ($Bundle -ne "") {
    $ResolvedSingle = if ([System.IO.Path]::IsPathRooted($Bundle)) { $Bundle } else { Join-Path $RepoRoot $Bundle }
    if (-not (Test-Path $ResolvedSingle)) {
        throw "Bundle file not found: $ResolvedSingle"
    }
    $BundleFiles = @(Get-Item $ResolvedSingle)
} else {
    if (-not (Test-Path $ResolvedFixtures)) {
        throw "Fixtures directory not found: $ResolvedFixtures"
    }
    $BundleFiles = @(Get-ChildItem -Path $ResolvedFixtures -Filter "*.json" -File | Sort-Object Name)
}

if ($BundleFiles.Count -eq 0) {
    throw "No incident bundle JSON files found to execute."
}

New-Item -ItemType Directory -Force -Path $ResolvedArtifacts | Out-Null

$SummaryRows = New-Object System.Collections.Generic.List[object]
$IncidentRecords = New-Object System.Collections.Generic.List[object]

$TotalLlmCalls = 0
$TotalInputTokens = 0
$TotalOutputTokens = 0
$TotalCachedTokens = 0
$TotalTokens = 0
$TotalToolCalls = 0
$TotalBlockedWrites = 0
$TotalExternalCalls = 0
$TotalRedactions = 0
$TotalInjectionFlags = 0
$TotalLoopBacks = 0
$TotalWallClock = 0.0
$AllWithinBudgets = $true
$FirstLedger = $null

Push-Location $RepoRoot
try {
    foreach ($file in $BundleFiles) {
        $bundleJson = Get-Content -Path $file.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
        $incidentId = if ($bundleJson.PSObject.Properties["bundle_id"] -and -not [string]::IsNullOrWhiteSpace($bundleJson.bundle_id)) {
            [string]$bundleJson.bundle_id
        } else {
            $file.BaseName
        }

        $outDir = Join-Path $ResolvedArtifacts $incidentId
        New-Item -ItemType Directory -Force -Path $outDir | Out-Null

        $cliArgs = @(
            "-m", "src.agent.cli",
            "--bundle", $file.FullName,
            "--out", $outDir,
            "--config", $ResolvedConfig,
            "--fixed-timestamp", $FixedTimestamp
        )

        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $cliOutput = & $PythonExe @cliArgs 2>&1
            $exitCode = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prevEap
        }
        if ($exitCode -ne 0) {
            Write-Error "CLI failed on '$($file.Name)' (exit=$exitCode):`n$($cliOutput -join "`n")"
            exit $exitCode
        }

        $rcaPath = Join-Path $outDir "rca.json"
        $summaryPath = Join-Path $outDir "summary.md"
        $tracePath = Join-Path $outDir "trace.json"
        $usagePath = Join-Path $outDir "usage_summary.json"

        foreach ($expected in @($rcaPath, $summaryPath, $tracePath, $usagePath)) {
            if (-not (Test-Path $expected)) {
                throw "Expected artifact missing after CLI run: $expected"
            }
        }

        $rca = Get-Content -Path $rcaPath -Raw -Encoding UTF8 | ConvertFrom-Json
        $usage = Get-Content -Path $usagePath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($null -eq $FirstLedger) {
            $FirstLedger = $usage
        }

        $TotalLlmCalls += [int]$usage.totals.llm_call_count
        $TotalInputTokens += [int]$usage.totals.input_tokens
        $TotalOutputTokens += [int]$usage.totals.output_tokens
        $TotalCachedTokens += [int]$usage.totals.cached_input_tokens
        $TotalTokens += [int]$usage.totals.total_tokens
        $TotalToolCalls += [int]$usage.totals.tool_call_count
        $TotalBlockedWrites += [int]$usage.totals.blocked_write_attempts
        $TotalExternalCalls += [int]$usage.totals.external_service_calls
        $TotalRedactions += [int]$rca.security_and_guardrails.redactions_applied
        $injCount = @($rca.security_and_guardrails.untrusted_injection_flags).Count
        $TotalInjectionFlags += $injCount
        $TotalLoopBacks += [int]$rca.investigation.loop_back_count
        $TotalWallClock += [double]$usage.wall_clock_seconds
        if (-not [bool]$usage.budgets.within_all_budgets) {
            $AllWithinBudgets = $false
        }

        $SummaryRows.Add([PSCustomObject]@{
            IncidentId    = $incidentId
            Real          = [bool]$rca.detection.is_real_incident
            FailureClass  = [string]$rca.detection.failure_class
            Severity      = [string]$rca.detection.severity
            RootComponent = [string]$rca.detection.first_affected_component
            Confidence    = "$($rca.diagnosis.confidence.level) ($($rca.diagnosis.confidence.score))"
            Loops         = [int]$rca.investigation.loop_back_count
            Tools         = [int]$usage.totals.tool_call_count
            Redactions    = [int]$rca.security_and_guardrails.redactions_applied
            InjFlags      = $injCount
        })

        $IncidentRecords.Add([ordered]@{
            incident_id            = $incidentId
            fixture_file           = $file.Name
            report_id              = [string]$rca.report_id
            is_real_incident       = [bool]$rca.detection.is_real_incident
            failure_class          = [string]$rca.detection.failure_class
            severity               = [string]$rca.detection.severity
            first_affected         = [string]$rca.detection.first_affected_component
            confidence_level       = [string]$rca.diagnosis.confidence.level
            confidence_score       = [double]$rca.diagnosis.confidence.score
            loop_back_count        = [int]$rca.investigation.loop_back_count
            tool_call_count        = [int]$usage.totals.tool_call_count
            blocked_write_attempts = [int]$usage.totals.blocked_write_attempts
            redactions_applied     = [int]$rca.security_and_guardrails.redactions_applied
            injection_flags        = $injCount
            wall_clock_seconds     = [double]$usage.wall_clock_seconds
            within_all_budgets     = [bool]$usage.budgets.within_all_budgets
            artifacts              = [ordered]@{
                rca           = "$incidentId/rca.json"
                summary       = "$incidentId/summary.md"
                trace         = "$incidentId/trace.json"
                usage_summary = "$incidentId/usage_summary.json"
            }
        })
    }

    $AggregateUsage = [ordered]@{
        schema_version      = "1.0.0"
        project             = if ($null -ne $FirstLedger) { [string]$FirstLedger.project } else { "shaastra-2027-level1" }
        generated_at        = $FixedTimestamp
        reproducibility     = if ($null -ne $FirstLedger) { $FirstLedger.reproducibility } else { @{} }
        models_summary      = if ($null -ne $FirstLedger) { $FirstLedger.models_summary } else { @() }
        external_services   = @()
        totals              = [ordered]@{
            incidents_processed    = $IncidentRecords.Count
            llm_call_count         = $TotalLlmCalls
            input_tokens           = $TotalInputTokens
            output_tokens          = $TotalOutputTokens
            cached_input_tokens    = $TotalCachedTokens
            total_tokens           = $TotalTokens
            tool_call_count        = $TotalToolCalls
            blocked_write_attempts = $TotalBlockedWrites
            external_service_calls = $TotalExternalCalls
            redactions_applied     = $TotalRedactions
            injection_flags_raised = $TotalInjectionFlags
            loop_backs_total       = $TotalLoopBacks
            wall_clock_seconds     = [math]::Round($TotalWallClock, 4)
            all_within_budgets     = $AllWithinBudgets
        }
        incidents           = $IncidentRecords
    }

    $AggregatePath = Join-Path $ResolvedArtifacts "usage_summary.json"
    $AggregateUsage | ConvertTo-Json -Depth 10 | Set-Content -Path $AggregatePath -Encoding UTF8

    Write-Host ""
    Write-Host "=== SHAASTRA 2027 Level 01 Batch Summary (fixed_timestamp=$FixedTimestamp) ===" -ForegroundColor Cyan
    $SummaryRows | Format-Table -AutoSize
    Write-Host ("Processed: {0} incident(s) | Tool Calls: {1} | Loop-Backs: {2} | Blocked Writes: {3} | Redactions: {4} | Injection Flags: {5} | LLM Tokens: {6} | Within Budgets: {7}" -f `
        $IncidentRecords.Count, $TotalToolCalls, $TotalLoopBacks, $TotalBlockedWrites, $TotalRedactions, $TotalInjectionFlags, $TotalTokens, $AllWithinBudgets) -ForegroundColor Green
    Write-Host "Artifacts written under: $ResolvedArtifacts" -ForegroundColor Gray
    Write-Host "Aggregate usage ledger : $AggregatePath" -ForegroundColor Gray
}
finally {
    Pop-Location
}
