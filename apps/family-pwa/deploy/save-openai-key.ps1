[CmdletBinding()]
param()

# Clipboard-only intake from the explicitly chosen OpenAI account. No secret
# parameters, environment variables, terminal input, output or network calls.
$ErrorActionPreference = 'Stop'

function Assert-OpenAIPathNotRedirected([string]$Path) {
    $current = [IO.Path]::GetFullPath($Path)
    while ($current) {
        $item = Get-Item -LiteralPath $current -Force -ErrorAction SilentlyContinue
        if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Secret intake refuses redirected/reparse paths.'
        }
        $parent = [IO.Directory]::GetParent($current)
        $current = if ($parent) { $parent.FullName } else { $null }
    }
}

function Set-OpenAIExactAcl([string]$Path, [string]$OwnerSid, [bool]$Directory) {
    $owner = [Security.Principal.SecurityIdentifier]::new($OwnerSid)
    $system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $acl = if ($Directory) { [Security.AccessControl.DirectorySecurity]::new() } else { [Security.AccessControl.FileSecurity]::new() }
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($owner)
    if ($Directory) {
        $flags = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
        foreach ($sid in @($owner, $system)) {
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', $flags, 'None', 'Allow'))
        }
    } else {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($owner, 'Read', 'Allow'))
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($system, 'FullControl', 'Allow'))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Assert-OpenAIExactAcl([string]$Path, [string]$OwnerSid, [bool]$Directory) {
    Assert-OpenAIPathNotRedirected $Path
    $acl = Get-Acl -LiteralPath $Path
    $sidType = [Security.Principal.SecurityIdentifier]
    if (-not $acl.AreAccessRulesProtected -or $acl.GetOwner($sidType).Value -ne $OwnerSid) {
        throw 'Secret intake requires an exact protected owner/SYSTEM ACL.'
    }
    $rules = @($acl.GetAccessRules($true, $true, $sidType))
    if ($rules.Count -ne 2) { throw 'Secret intake found unexpected access entries.' }
    foreach ($sid in @($OwnerSid, 'S-1-5-18')) {
        $rule = @($rules | Where-Object { $_.IdentityReference.Value -eq $sid })
        $rights = if ($Directory -or $sid -eq 'S-1-5-18') {
            [Security.AccessControl.FileSystemRights]::FullControl
        } else {
            [Security.AccessControl.FileSystemRights]'Read,Synchronize'
        }
        $inheritance = if ($Directory) { [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit' } else { [Security.AccessControl.InheritanceFlags]::None }
        if ($rule.Count -ne 1 -or $rule[0].IsInherited -or $rule[0].AccessControlType -ne 'Allow' -or
            $rule[0].FileSystemRights -ne $rights -or $rule[0].InheritanceFlags -ne $inheritance -or
            $rule[0].PropagationFlags -ne [Security.AccessControl.PropagationFlags]::None) {
            throw 'Secret intake found unexpected access rights.'
        }
    }
}

function Set-OpenAIStageAcl([string]$Path, [string]$OwnerSid) {
    Set-OpenAIExactAcl $Path $OwnerSid $true
}

function Save-OpenAIKeyFromClipboard([string]$RepositoryRoot) {
    $relative = 'apps/family-pwa/config/openai_api_key.txt'
    $target = Join-Path $RepositoryRoot $relative
    $config = Split-Path -Parent $target
    Assert-OpenAIPathNotRedirected $target
    if (-not (Test-Path -LiteralPath $config -PathType Container)) { throw 'Secret config directory is missing.' }
    & git -C $RepositoryRoot check-ignore -q -- $relative
    if ($LASTEXITCODE -ne 0) { throw 'OpenAI key target must be ignored.' }
    if (& git -C $RepositoryRoot ls-files -- $relative) { throw 'OpenAI key target must not be tracked.' }
    if (Get-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue) { throw 'Key exists; refusing overwrite or rotation.' }

    $value = Get-Clipboard -Raw
    if (-not $value -or $value.Trim() -notmatch '^sk-[A-Za-z0-9_-]{20,512}$') {
        $value = $null
        throw 'Clipboard does not contain an OpenAI key. No file written.'
    }
    # Every operation after valid-key recognition, including staging and ACL
    # setup, is covered by cleanup. No existing stage is ever reused.
    $bytes = $null
    try {
        $value = $value.Trim()
        $ownerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $stage = Join-Path $config ('.openai-intake-' + [Guid]::NewGuid().ToString('N'))
        $stageKey = Join-Path $stage 'openai_api_key.txt'
        if (Test-Path -LiteralPath $stage) { throw 'Unique staging directory already exists.' }
        New-Item -ItemType Directory -Path $stage | Out-Null
        Set-OpenAIStageAcl $stage $ownerSid
        Assert-OpenAIExactAcl $stage $ownerSid $true # Before File.Open/secret bytes.
        Assert-OpenAIPathNotRedirected $stageKey
        $bytes = [Text.Encoding]::ASCII.GetBytes($value)
        $stream = [IO.File]::Open($stageKey, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
        [IO.File]::SetAttributes($stageKey, [IO.FileAttributes]::ReadOnly)
        Set-OpenAIExactAcl $stageKey $ownerSid $false
        Assert-OpenAIExactAcl $stageKey $ownerSid $false
        Assert-OpenAIPathNotRedirected $target
        [IO.File]::Move($stageKey, $target) # No overwrite; ACL travels with file.
        Assert-OpenAIExactAcl $target $ownerSid $false
    } finally {
        $value = $null
        if ($bytes) { [Array]::Clear($bytes, 0, $bytes.Length) }
        Set-Clipboard -Value ''
    }
    Write-Output 'OpenAI key saved to ignored config/openai_api_key.txt with exact protected owner/SYSTEM ACL and read-only attribute. No API request made.'
}

if ($MyInvocation.InvocationName -ne '.') {
    Save-OpenAIKeyFromClipboard ([IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../..')))
}
