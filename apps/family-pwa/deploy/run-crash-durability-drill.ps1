param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^recovery-[A-Za-z0-9._-]+$')]
    [string]$BaselineRecoverySet,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^recovery-[A-Za-z0-9._-]+$')]
    [string]$CandidateRecoverySet,

    [string]$ComposeFile = (Join-Path $PSScriptRoot 'compose.yaml'),

    [string]$RecoveryRoot = '/backups',

    [Parameter(Mandatory = $true)]
    [switch]$SyntheticDisposableEnvironment
)

$ErrorActionPreference = 'Stop'
if (-not $SyntheticDisposableEnvironment) {
    throw 'The crash drill is restricted to synthetic disposable projects.'
}
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw 'Docker CLI is required for the crash durability drill.'
}

$boundaries = @(
    'after_generation_directory_family_pwa',
    'after_origin_family_pwa',
    'after_active_family_pwa',
    'after_generation_directory_canonical_security',
    'after_origin_canonical_security',
    'after_active_canonical_security',
    'after_generation_directory_email_delivery',
    'after_origin_email_delivery',
    'after_active_email_delivery',
    'after_activation_generations_directory',
    'after_generation_marker',
    'after_activation_temp',
    'after_activation_rename',
    'after_activation'
)

$runId = [Guid]::NewGuid().ToString('N').Substring(0, 8)
$index = 0
foreach ($boundary in $boundaries) {
    $index += 1
    $project = ('home-pwa-crash-drill-{0}-{1:d2}' -f $runId, $index)
    $baselineReason = "synthetic crash drill baseline $boundary"
    $candidateReason = "synthetic crash drill candidate $boundary"

    & docker compose -p $project -f $ComposeFile --profile operations run --rm restore `
        "$RecoveryRoot/$BaselineRecoverySet" `
        /data/family-pwa.sqlite3 `
        /security/security.sqlite3 `
        /delivery/delivery.sqlite3 `
        --reason $baselineReason
    if ($LASTEXITCODE -ne 0) {
        throw "Baseline restore failed for $boundary in project $project."
    }

    & docker compose -p $project -f $ComposeFile --profile operations run --rm `
        -e HOME_PWA_ENV=test `
        -e HOME_PWA_CRASH_DRILL_ENABLED=1 `
        -e HOME_PWA_TEST_CRASH_BOUNDARY=$boundary `
        restore `
        "$RecoveryRoot/$CandidateRecoverySet" `
        /data/family-pwa.sqlite3 `
        /security/security.sqlite3 `
        /delivery/delivery.sqlite3 `
        --reason $candidateReason
    if ($LASTEXITCODE -ne 97) {
        throw "Expected injected exit 97 at $boundary; received $LASTEXITCODE."
    }

    # A new container remounts the named volumes and must accept only one complete
    # generation after the killed restore process.
    & docker compose -p $project -f $ComposeFile run --rm app `
        python -m family_pwa.verified_start verify app
    if ($LASTEXITCODE -ne 0) {
        throw "Restart verification failed after $boundary in project $project."
    }

    # Repeating the identical restore must clean/resume/recognize the generation.
    & docker compose -p $project -f $ComposeFile --profile operations run --rm restore `
        "$RecoveryRoot/$CandidateRecoverySet" `
        /data/family-pwa.sqlite3 `
        /security/security.sqlite3 `
        /delivery/delivery.sqlite3 `
        --reason $candidateReason
    if ($LASTEXITCODE -ne 0) {
        throw "Idempotent resume failed after $boundary in project $project."
    }

    & docker compose -p $project -f $ComposeFile run --rm app `
        python -m family_pwa.verified_start verify app
    if ($LASTEXITCODE -ne 0) {
        throw "Final generation verification failed after $boundary in project $project."
    }

    Write-Host "PASS $boundary ($project)"
}

Write-Host 'Crash drill completed. Disposable project volumes were intentionally retained for inspection.'
