[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('guard','new-directory','assert-directory','protect-file','assert-file')]
    [string]$Operation,
    [Parameter(Mandatory=$true)][string]$Path
)
$ErrorActionPreference = 'Stop'
# Reuse the reviewed primitives without modifying or invoking OpenAI intake.
. (Join-Path $PSScriptRoot 'save-openai-key.ps1')
Assert-OpenAIPathNotRedirected $Path
$ownerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
switch ($Operation) {
    'guard' { }
    'new-directory' {
        if (Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue) { throw 'Fresh secret stage already exists.' }
        New-Item -ItemType Directory -Path $Path | Out-Null
        Set-OpenAIExactAcl $Path $ownerSid $true
        Assert-OpenAIExactAcl $Path $ownerSid $true
    }
    'assert-directory' {
        if (-not (Test-Path -LiteralPath $Path -PathType Container)) { throw 'Secret stage is not a directory.' }
        Assert-OpenAIExactAcl $Path $ownerSid $true
    }
    'protect-file' {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw 'Secret must be a regular file.' }
        [IO.File]::SetAttributes($Path, [IO.FileAttributes]::ReadOnly)
        Set-OpenAIExactAcl $Path $ownerSid $false
        Assert-OpenAIExactAcl $Path $ownerSid $false
    }
    'assert-file' {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw 'Secret must be a regular file.' }
        Assert-OpenAIExactAcl $Path $ownerSid $false
        if (-not ((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReadOnly)) {
            throw 'Existing secret must be read-only.'
        }
    }
}
