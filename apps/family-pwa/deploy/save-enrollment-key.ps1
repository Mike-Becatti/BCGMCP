[CmdletBinding()]
param()

# Run only after copying the one approved key from Tailscale's one-time dialog.
# Never supply the key as a parameter, environment variable, or terminal input.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'save-openai-key.ps1') # Functions only; never invokes its saver.

function Publish-EnrollmentKey([string]$Source, [string]$Target) {
    [IO.File]::Move($Source, $Target) # Exclusive; refuses an existing destination.
}

function Save-EnrollmentKeyFromClipboard([string]$RepositoryRoot) {
    $relative = 'apps/family-pwa/config/tailscale-auth-key'
    $target = Join-Path $RepositoryRoot $relative
    $config = Split-Path -Parent $target
    Assert-OpenAIPathNotRedirected $target
    if (-not (Test-Path -LiteralPath $config -PathType Container)) { throw 'Secret config directory is missing.' }
    & git -C $RepositoryRoot check-ignore -q -- $relative
    if ($LASTEXITCODE -ne 0) { throw 'Enrollment key target must be ignored.' }
    if (& git -C $RepositoryRoot ls-files -- $relative) { throw 'Enrollment key target must not be tracked.' }
    if (Get-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue) { throw 'Key exists; refusing overwrite or rotation.' }

    $value = Get-Clipboard -Raw
    if (-not $value -or $value.Trim() -notmatch '^tskey-auth-[A-Za-z0-9_-]{20,500}$') {
        $value = $null
        throw 'Clipboard does not contain an enrollment key. No file written.'
    }
    $bytes = $null
    try {
        $value = $value.Trim()
        $ownerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $stage = Join-Path $config ('.tailscale-intake-' + [Guid]::NewGuid().ToString('N'))
        $stageKey = Join-Path $stage 'tailscale-auth-key'
        if (Test-Path -LiteralPath $stage) { throw 'Unique staging directory already exists.' }
        New-Item -ItemType Directory -Path $stage | Out-Null
        Set-OpenAIStageAcl $stage $ownerSid
        Assert-OpenAIExactAcl $stage $ownerSid $true # Before secret File.Open.
        Assert-OpenAIPathNotRedirected $stageKey
        $bytes = [Text.Encoding]::ASCII.GetBytes($value)
        $stream = [IO.File]::Open($stageKey, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
        [IO.File]::SetAttributes($stageKey, [IO.FileAttributes]::ReadOnly)
        Set-OpenAIExactAcl $stageKey $ownerSid $false
        Assert-OpenAIExactAcl $stageKey $ownerSid $false
        Assert-OpenAIPathNotRedirected $target
        Publish-EnrollmentKey $stageKey $target
        Assert-OpenAIExactAcl $target $ownerSid $false
    } finally {
        $value = $null
        if ($bytes) { [Array]::Clear($bytes, 0, $bytes.Length) }
        Set-Clipboard -Value ''
    }
    Write-Output 'Enrollment key saved with exact protected owner/SYSTEM ACL and read-only attribute. No enrollment performed.'
}

if ($MyInvocation.InvocationName -ne '.') {
    Save-EnrollmentKeyFromClipboard ([IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../..')))
}
