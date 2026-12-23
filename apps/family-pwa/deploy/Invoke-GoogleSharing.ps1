#Requires -Version 7.0
# Preview is the default. Execute performs maintenance on an existing deployment.
# No Engine operation or file publication occurs merely by loading this file.
[CmdletBinding()]
param([string]$AppImage,[string]$IngressImage,[string]$OperatorImage,[string]$EnvFile,
      [string]$PolicyFile,[string]$ManagedFile,[string]$WorkDirectory,[switch]$Execute,[switch]$Preview)
$sharingInvocation=@{}+$PSBoundParameters
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'Invoke-GoogleOperator.ps1')

function Get-GoogleSharingHash {
    param([byte[]]$Bytes)
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}

function Get-GoogleSharingBaseFiles {
    param([string]$Root)
    foreach($name in 'compose.login.yaml','compose.chat-readonly.yaml','compose.delivery.yaml','compose.delivery-auto.yaml','compose.tasks.yaml'){
        Join-Path $Root $name
    }
}

function Get-GoogleSharingTaskBoard {
    param([string]$Docker,[string]$AppId)
    # Read just the active, non-secret board identifier. Never dump the environment.
    $format='{{range .Config.Env}}{{if eq (index (split . "=") 0) "HOME_MCP_TRELLO_BOARD_SHORT_LINK"}}{{println (index (split . "=") 1)}}{{end}}{{end}}'
    $value=(Get-GoogleDockerMetadata -Executable $Docker -Arguments @('inspect','--format',$format,$AppId)).Trim()
    if($value -cnotmatch '^[a-f0-9]{24}$'){throw 'Expected one locked Trello board ID from the running app.'}
    return $value
}

function Get-GoogleSharingComposeData {
    param([string]$AppImage,[string]$IngressImage,[string]$OldAppImageId,[string]$BackupDirectory)
    # DATA ONLY. This neither executes Docker nor establishes ownership, approval,
    # stopped writers, signed history or permission. Both entry barriers remain.
    foreach($reference in @($AppImage,$IngressImage)){
        if($reference -cnotmatch '^[a-z0-9]+(?:[._/-][a-z0-9]+)*@sha256:[0-9a-f]{64}$'){throw 'Use immutable reviewed image references.'}
    }
    if($OldAppImageId -cnotmatch '^sha256:[0-9a-f]{64}$'){throw 'Use the actual old local image configuration ID.'}
    if($BackupDirectory -notmatch '^[A-Za-z]:\\' -or $BackupDirectory -cmatch '["\r\n,]' -or [IO.Path]::GetFullPath($BackupDirectory) -cne $BackupDirectory){throw 'Use a physical absolute private backup destination.'}
    $directory=$BackupDirectory.Replace('\','/')
    # The live login/chat and delivery overlays do not define a backup job.
    # Keep the old image offline, with only read-only data and the new evidence directory.
    $images=@"
services:
  app:
    image: "$AppImage"
    build: !reset null
  ingress-proxy:
    image: "$IngressImage"
    build: !reset null
  delivery-reconciler:
    image: "$AppImage"
    build: !reset null
  backup:
    image: "$OldAppImageId"
    profiles: ["operations"]
    network_mode: none
    user: "10001:10001"
    command: ["python", "-m", "family_pwa.verified_start", "backup"]
    environment:
      HOME_PWA_ACTIVATION_MARKER: /activation/current.json
      HOME_PWA_DATABASE: /data/family-pwa.sqlite3
      HOME_MCP_SECURITY_DATABASE: /security/security.sqlite3
      HOME_MCP_SECURITY_DELIVERY_DATABASE: /delivery/delivery.sqlite3
      HOME_MCP_SECURITY_CONTEXT_KEY_FILE: /run/secrets/security_context_key
      HOME_MCP_SECURITY_DELIVERY_KEY_FILE: /run/secrets/home-mcp-delivery-key
      HOME_PWA_BACKUP_DIR: /backups
      HOME_PWA_BACKUP_HMAC_KEY_FILE: /run/secrets/backup_hmac_key
      HOME_PWA_BACKUP_RETENTION: "14"
    volumes:
      - family_pwa_data:/data:ro
      - family_security_data:/security:ro
      - family_delivery_data:/delivery:ro
      - family_restore_activation:/activation:ro
      - type: bind
        source: "$directory"
        target: /backups
        bind: {create_host_path: false}
    secrets:
      - backup_hmac_key
      - security_context_key
      - home-mcp-delivery-key
    read_only: true
    tmpfs:
      - /tmp:size=512m,mode=1777
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
secrets:
  backup_hmac_key:
    file: ../config/backup_hmac_key.bin
"@
    $check=@'
services:
  app:
    network_mode: none
    networks: !reset []
    healthcheck: {disable: true}
    environment:
      HOME_MCP_TODOIST_TOKEN: ""
      HOME_MCP_TRELLO_API_KEY: ""
      HOME_MCP_TRELLO_TOKEN: ""
      OPENAI_API_KEY: ""
    secrets: !override [security_context_key, home-mcp-delivery-key]
    volumes: !override
      - family_pwa_data:/data:ro
      - family_security_data:/security:ro
      - family_delivery_data:/delivery:ro
      - family_restore_activation:/activation:ro
'@
    $init=@'
services:
  app:
    network_mode: none
    networks: !reset []
    healthcheck: {disable: true}
'@
    [pscustomobject]@{
        Images=$images;Check=$check;Init=$init
        BaseFiles=@(Get-GoogleSharingBaseFiles $PSScriptRoot)
        SourceOverlay=(Join-Path $PSScriptRoot 'compose.source-reads.yaml')
        Qualification='Unexecuted data only; not a maintenance permit or a working lifecycle.'
    }
}

function Set-GoogleSharingProtection {
    param([string]$Path,[switch]$Directory,[switch]$ReadOnly)
    # DACL-only native operation; no ownership takeover or Audit/SACL privilege.
    $item=Get-Item -LiteralPath $Path -Force
    if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.PSIsContainer -ne [bool]$Directory){throw 'Unsafe sharing path.'}
    $user=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if((Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $user){throw 'Sharing path must already be owned by the local operator.'}
    $userAce='*'+$user+':'+$(if($Directory){'(OI)(CI)(F)'}elseif($ReadOnly){'(R)'}else{'(F)'})
    $systemAce='*S-1-5-18:'+$(if($Directory){'(OI)(CI)(F)'}else{'(F)'})
    $native=Join-Path ([Environment]::GetFolderPath('Windows')) 'System32/icacls.exe'
    # Caller must have established the parent/new-file profile; do not silently
    # strip/adopt arbitrary existing principals or invoke credential intake.
    $reply=Invoke-GoogleOperatorDocker -Executable $native -Arguments @($Path,'/inheritance:r','/grant:r',$userAce,$systemAce)
    if($reply.ExitCode -ne 0){throw 'Sharing DACL publication failed.'}
}

function Assert-GoogleSharingParent {
    param([string]$Path)
    if(-not $IsWindows -or [IO.Path]::GetFullPath($Path) -cne $Path -or $Path -notmatch '^[A-Za-z]:\\' -or $Path -cmatch '[,\r\n]'){throw 'Use a physical private local sharing directory.'}
    $item=Get-Item -LiteralPath $Path -Force
    if(-not $item.PSIsContainer){throw 'Missing sharing directory.'}
    for($part=$item;$null -ne $part;$part=$part.Parent){if($part.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Reparse ancestry is forbidden.'}}
    $user=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $acl=Get-Acl -LiteralPath $Path
    if(-not $acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $user){throw 'Sharing directory ownership is not established.'}
    $seen=@{}
    foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        $sid=$rule.IdentityReference.Value
        if($rule.IsInherited -or $rule.AccessControlType -ne 'Allow' -or $sid -cnotin @($user,'S-1-5-18') -or $rule.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::FullControl){throw 'Sharing directory DACL is not private.'}
        $seen[$sid]=$true
    }
    if($seen.Count -ne 2){throw 'Sharing directory DACL is incomplete.'}
}

function Read-GoogleSharingFile {
    param([string]$Path)
    $null=Get-GoogleOperatorInputPath $Path
    $before=Get-Item -LiteralPath $Path -Force
    if($before.Length -lt 1 -or $before.Length -gt 1048576){throw 'Sharing file exceeds the closed bound.'}
    $stream=[IO.FileStream]::new($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        if(-not ('HomeGoogleSharingHandleFacts' -as [type])){
            Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class HomeGoogleSharingHandleFacts {
 [StructLayout(LayoutKind.Sequential)] struct Info {
  public uint Attributes,CreationLow,CreationHigh,AccessLow,AccessHigh,WriteLow,WriteHigh,
   VolumeSerial,SizeHigh,SizeLow,Links,IndexHigh,IndexLow;
 }
 [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle handle, out Info info);
 public static bool SingleRegular(SafeFileHandle handle) {
  Info info; return GetFileInformationByHandle(handle,out info) && info.Links==1 && (info.Attributes & 0x410)==0;
 }
}
'@
        }
        if(-not [HomeGoogleSharingHandleFacts]::SingleRegular($stream.SafeFileHandle)){throw 'Sharing file must be regular, non-reparse and single-link.'}
        $acl=Get-Acl -LiteralPath $Path;$user=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;$seen=@{}
        if(-not $acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $user){throw 'Sharing file profile is not established.'}
        foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
            $sid=$rule.IdentityReference.Value
            if($rule.IsInherited -or $rule.AccessControlType -ne 'Allow' -or $sid -cnotin @($user,'S-1-5-18')){throw 'Sharing file DACL is not private.'}
            $read=[Security.AccessControl.FileSystemRights]::Read -bor [Security.AccessControl.FileSystemRights]::Synchronize
            if(($sid -ceq 'S-1-5-18' -and $rule.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::FullControl) -or
               ($sid -ceq $user -and $rule.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::FullControl -and $rule.FileSystemRights -ne $read)){throw 'Sharing file DACL does not match the protected profile.'}
            $seen[$sid]=$true
        }
        if($seen.Count -ne 2){throw 'Sharing file DACL is incomplete.'}
        $bytes=[byte[]]::new([int]$before.Length)
        $offset=0
        while($offset -lt $bytes.Length){$count=$stream.Read($bytes,$offset,$bytes.Length-$offset);if($count -le 0){throw 'Incomplete sharing file.'};$offset+=$count}
        if($stream.ReadByte() -ne -1){throw 'Sharing file grew.'}
        $null=Get-GoogleOperatorInputPath $Path
        $after=Get-Item -LiteralPath $Path -Force
        if($after.Length -ne $before.Length -or $after.LastWriteTimeUtc -ne $before.LastWriteTimeUtc -or $after.CreationTimeUtc -ne $before.CreationTimeUtc){throw 'Sharing file changed.'}
        return ,$bytes
    }finally{$stream.Dispose()}
}

function Protect-GoogleSharingExports {
    param([string]$Exchange)
    # Docker Desktop gives new files the private directory's inherited ACL.
    # Only seal these two fresh, single-link files after checking their origin.
    $null=Get-GoogleOperatorExchangePath $Exchange
    $user=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    foreach($name in 'candidate-policy.json','candidate-managed.json'){
        $path=Join-Path $Exchange $name
        $item=Get-Item -LiteralPath $path -Force
        if($item.LinkType -or $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Invalid export file.'}
        $acl=Get-Acl -LiteralPath $path
        if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $user -or $acl.Access.Count -ne 2){throw 'Unexpected export permissions.'}
        $seen=@{}
        foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
            $sid=$rule.IdentityReference.Value
            if(-not $rule.IsInherited -or $rule.AccessControlType -ne 'Allow' -or $sid -cnotin @($user,'S-1-5-18') -or $rule.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::FullControl){throw 'Export did not inherit the private directory permissions.'}
            $seen[$sid]=$true
        }
        if($seen.Count -ne 2){throw 'Missing export permissions.'}
        Set-GoogleSharingProtection -Path $path -ReadOnly
    }
}

function Assert-GoogleSharingJson {
    param([byte[]]$Bytes,[ValidateSet('policy','managed')][string]$Kind)
    if($Bytes.Length -lt 1 -or $Bytes.Length -gt 1048576){throw 'Sharing JSON exceeds the closed bound.'}
    $document=$null
    try {
        $options=[System.Text.Json.JsonDocumentOptions]::new();$options.MaxDepth=64
        $document=[System.Text.Json.JsonDocument]::Parse([ReadOnlyMemory[byte]]::new($Bytes),$options)
        $root=$document.RootElement
        if($root.ValueKind -ne [System.Text.Json.JsonValueKind]::Object){throw 'schema'}
        $stack=[Collections.Generic.Stack[System.Text.Json.JsonElement]]::new();$stack.Push($root);$nodes=0
        while($stack.Count){
            $node=$stack.Pop();$nodes++;if($nodes -gt 100000){throw 'bound'}
            if($node.ValueKind -eq [System.Text.Json.JsonValueKind]::Object){
                $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
                foreach($property in $node.EnumerateObject()){if(-not $names.Add($property.Name)){throw 'duplicate'};$stack.Push($property.Value)}
            }elseif($node.ValueKind -eq [System.Text.Json.JsonValueKind]::Array){foreach($value in $node.EnumerateArray()){$stack.Push($value)}}
        }
        $keys=@($root.EnumerateObject()|ForEach-Object Name)
        if($Kind -ceq 'policy'){
            $required=@('household','members','descriptors','rules');$allowed=$required+@('person_labels','connector_directories')
            if(@($keys|Where-Object {$_ -cnotin $allowed}).Count -or @($required|Where-Object {$_ -cnotin $keys}).Count){throw 'schema'}
        }else{
            $allowed=@('schema_version','policy_version','policy_digest','descriptor_digest','catalog_pins','catalog_identity_pins','managed_rules','digest')
            if($keys.Count -ne $allowed.Count -or @($keys|Where-Object {$_ -cnotin $allowed}).Count){throw 'schema'}
        }
    }catch{throw 'Sharing export is not bounded closed JSON.'}finally{if($null -ne $document){$document.Dispose()}}
    # Root apply performs the FULL nested public policy/compiler/manifest checks.
    # This structural check is not that authority or an authorization permit.
}

function Publish-GoogleSharingFile {
    param([string]$Target,[byte[]]$Bytes,[AllowNull()][string]$ExpectedHash)
    $parent=[IO.Path]::GetDirectoryName($Target)
    Assert-GoogleSharingParent $parent
    if($Target -cne [IO.Path]::GetFullPath($Target)){throw 'Sharing target must be physical and absolute.'}
    $exists=[IO.File]::Exists($Target)
    if($exists){
        $current=Read-GoogleSharingFile $Target
        if((Get-GoogleSharingHash $current) -cne $ExpectedHash){throw 'Sharing target changed; nothing was published.'}
        if((Get-GoogleSharingHash $current) -ceq (Get-GoogleSharingHash $Bytes)){return}
    }elseif($null -ne $ExpectedHash -and $ExpectedHash -cne ''){throw 'Expected sharing target is missing.'}
    $stage=Join-Path $parent ('.google-sharing-'+[guid]::NewGuid().ToString('N'))
    $null=[IO.Directory]::CreateDirectory($stage)
    Set-GoogleSharingProtection -Path $stage -Directory
    Assert-GoogleSharingParent $stage
    $prepared=Join-Path $stage 'candidate.json'
    $stream=[IO.FileStream]::new($prepared,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{$stream.Write($Bytes,0,$Bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
    Set-GoogleSharingProtection $prepared
    if((Get-GoogleSharingHash (Read-GoogleSharingFile $prepared)) -cne (Get-GoogleSharingHash $Bytes)){throw 'Sharing stage readback failed.'}
    if($exists){
        if((Get-GoogleSharingHash (Read-GoogleSharingFile $Target)) -cne $ExpectedHash){throw 'Sharing target changed; stage retained.'}
        Set-GoogleSharingProtection $Target
        [IO.File]::SetAttributes($Target,([IO.File]::GetAttributes($Target) -band (-bnot [IO.FileAttributes]::ReadOnly)))
        try{[IO.File]::Replace($prepared,$Target,(Join-Path $stage 'previous.json'))}
        finally{
            if([IO.File]::Exists($Target)){
                [IO.File]::SetAttributes($Target,([IO.File]::GetAttributes($Target) -bor [IO.FileAttributes]::ReadOnly))
                Set-GoogleSharingProtection -Path $Target -ReadOnly
            }
        }
        $backup=Join-Path $stage 'previous.json'
        if([IO.File]::Exists($backup)){
            [IO.File]::SetAttributes($backup,([IO.File]::GetAttributes($backup) -bor [IO.FileAttributes]::ReadOnly))
            Set-GoogleSharingProtection -Path $backup -ReadOnly
        }
    }else{
        # Absent-only publication, never replace a concurrent new managed file.
        [IO.File]::Move($prepared,$Target,$false)
        [IO.File]::SetAttributes($Target,([IO.File]::GetAttributes($Target) -bor [IO.FileAttributes]::ReadOnly))
        Set-GoogleSharingProtection -Path $Target -ReadOnly
    }
    if((Get-GoogleSharingHash (Read-GoogleSharingFile $Target)) -cne (Get-GoogleSharingHash $Bytes)){throw 'Sharing publication readback failed; remain stopped.'}
    # Never delete stages, previous bytes or unknown partial evidence here.
}

function Publish-GoogleSharingPair {
    param([string]$PolicyFile,[string]$ManagedFile,[byte[]]$PolicyBytes,[byte[]]$ManagedBytes,
          [string]$ExpectedPolicyHash,[AllowNull()][string]$ExpectedManagedHash)
    if($ManagedFile -cne (Join-Path ([IO.Path]::GetDirectoryName($PolicyFile)) 'calendar-managed.json')){throw 'Managed target must be the fixed private sibling.'}
    Assert-GoogleSharingJson -Bytes $PolicyBytes -Kind policy
    Assert-GoogleSharingJson -Bytes $ManagedBytes -Kind managed
    # Preflight BOTH expected states before the first replacement. No pair-CAS.
    if((Get-GoogleSharingHash (Read-GoogleSharingFile $PolicyFile)) -cne $ExpectedPolicyHash){throw 'Current policy changed.'}
    if([IO.File]::Exists($ManagedFile)){
        if((Get-GoogleSharingHash (Read-GoogleSharingFile $ManagedFile)) -cne $ExpectedManagedHash){throw 'Current managed manifest changed.'}
    }elseif($ExpectedManagedHash){throw 'Current managed manifest is missing.'}
    Publish-GoogleSharingFile -Target $PolicyFile -Bytes $PolicyBytes -ExpectedHash $ExpectedPolicyHash
    Publish-GoogleSharingFile -Target $ManagedFile -Bytes $ManagedBytes -ExpectedHash $ExpectedManagedHash
    'sharing_pair_published_NOT_restarted'
}

function Get-GoogleSharingDeploymentLayout {
    [pscustomobject]@{Root=$PSScriptRoot;Policy=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../config/security-policy.json'))}
}

function Write-GoogleSharingEvidence {
    param([string]$Path,[byte[]]$Bytes)
    $stream=[IO.FileStream]::new($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{$stream.Write($Bytes,0,$Bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
    Set-GoogleSharingProtection -Path $Path -ReadOnly
}

function Get-GoogleSharingBackupProgram {
    @'
import os, shutil, subprocess, sys, tempfile
from pathlib import Path
# Writers have stopped. Preserve the complete SQLite directories, including
# WAL/SHM. Only the old app image sees these copies, on disposable tmpfs.
if sys.argv[1:] != ["backup"] or any(Path("/backups").iterdir()):
    raise SystemExit(1)
paths = {"HOME_PWA_DATABASE": "data/family-pwa.sqlite3",
         "HOME_MCP_SECURITY_DATABASE": "security/security.sqlite3",
         "HOME_MCP_SECURITY_DELIVERY_DATABASE": "delivery/delivery.sqlite3",
         "HOME_PWA_ACTIVATION_MARKER": "activation/current.json"}
with tempfile.TemporaryDirectory(dir="/tmp") as temp:
    scratch = Path(temp) / "snapshot"
    for directory in ("data","security","delivery","activation"):
        shutil.copytree("/" + directory, scratch / directory, symlinks=True)
    env = dict(os.environ, **{k: str(scratch / v) for k,v in paths.items()})
    # Linux permissions are enforced in tmpfs. The destination is the
    # pre-verified private Windows ACL directory, where chmod is unsupported.
    env["HOME_PWA_BACKUP_DIR"] = str(Path(temp) / "signed")
    backup = subprocess.run([sys.executable,"-m","family_pwa.verified_start","backup"],
                            env=env, capture_output=True, check=True)
    signed, = Path(env["HOME_PWA_BACKUP_DIR"]).glob("recovery-*")
    recovery = Path("/backups") / signed.name
    recovery.mkdir(mode=0o700)
    for entry in signed.iterdir():
        if not entry.is_file() or entry.is_symlink():
            raise SystemExit(1)
        with entry.open("rb") as source, (recovery / entry.name).open("xb") as dest:
            shutil.copyfileobj(source, dest)
            dest.flush()
            os.fsync(dest.fileno())
    # Use the same installed restore tool to validate the signature and all
    # three files before allowing publication. Never restore into live roots.
    target = Path(temp) / "verify"
    for directory in ("data","security","delivery","activation"):
        (target / directory).mkdir(parents=True)
    env.update({k: str(target / v) for k,v in paths.items()})
    subprocess.run([sys.executable,"-m","family_pwa.restore",str(recovery),
                    env["HOME_PWA_DATABASE"],env["HOME_MCP_SECURITY_DATABASE"],
                    env["HOME_MCP_SECURITY_DELIVERY_DATABASE"],"--reason",
                    "verify calendar maintenance recovery"],env=env,capture_output=True,check=True)
    if not (target / "activation/current.json").is_file():
        raise SystemExit(1)
sys.stdout.buffer.write(backup.stdout)
'@
}

function Get-GoogleSharingInitProgram {
    # Resolve the same file-backed task credentials as a regular family child.
    @'
import os,runpy,sys
from family_pwa.mcp import family_child_environment
os.environ.update(family_child_environment())
sys.argv=["family_pwa.verified_start","source-read-init"]
runpy.run_module("family_pwa.verified_start",run_name="__main__")
'@
}

function Invoke-GoogleSharingCompose {
    param($Context,[ValidateSet('check','backup','init','recreate')][string]$Operation)
    $arguments=@('--host','npipe:////./pipe/dockerDesktopLinuxEngine','compose','--progress','quiet','--project-name','home-family-pwa','--env-file',$Context.EnvFile)
    foreach($file in Get-GoogleSharingBaseFiles $Context.Layout.Root){$arguments+=@('-f',$file)}
    $bindings=@{SourceAppImage=$Context.AppImage;SourceIngressImage=$Context.IngressImage;TaskBoard=$Context.TaskBoard;TaskImage=$Context.Before.app.image}
    if($Operation -cin @('init','recreate')){$arguments+=@('-f',(Join-Path $Context.Layout.Root 'compose.source-reads.yaml'))}
    $arguments+=@('-f',(Join-Path $Context.Run 'images.yaml'))
    if($Operation -ceq 'check'){$arguments+=@('-f',(Join-Path $Context.Run 'check.yaml'))}
    if($Operation -ceq 'init'){$arguments+=@('-f',(Join-Path $Context.Run 'init.yaml'))}
    if($Operation -ceq 'recreate'){
        $arguments+=@('up','--detach','--no-deps','--no-build','--pull','never','--force-recreate','app','ingress-proxy','delivery-reconciler')
        $reply=Invoke-GoogleOperatorDocker -Executable $Context.Docker -Arguments $arguments @bindings
    }else{
        $service=if($Operation -ceq 'backup'){'backup'}else{'app'}
        $command=switch($Operation){check{'source-read-check'}backup{'backup'}init{'source-read-init'}}
        $arguments+=@('run','--rm','--no-deps','--pull','never','-T','--interactive=false','--user','10001:10001','--entrypoint','python',$service)
        if($Operation -ceq 'backup'){$arguments+=@('-B','-c',(Get-GoogleSharingBackupProgram),'backup')}
        elseif($Operation -ceq 'init'){$arguments+=@('-B','-c',(Get-GoogleSharingInitProgram),$command)}
        else{$arguments+=@('-m','family_pwa.verified_start',$command)}
        if($Operation -ceq 'backup'){$reply=Invoke-GoogleOperatorDocker -Executable $Context.Docker -Arguments $arguments -Backup @bindings}
        else{$expected=if($Operation -ceq 'check'){'source_stores_checked_NOT_ready'}else{'source_runtime_initialized_NOT_ready'};$reply=Invoke-GoogleOperatorDocker -Executable $Context.Docker -Arguments $arguments -Refresh -ExpectedStatus $expected @bindings}
    }
    if($reply.ExitCode -ne 0){throw 'Sharing maintenance operation did not finish; no automatic retry.'}
    $reply.Output
}

function Get-GoogleSharingMarker {
    param($Context,[string]$Id,[ValidateSet('before','after')][string]$Phase)
    $path=Join-Path $Context.Run ('evidence/activation-'+$Phase+'.json')
    $null=Get-GoogleDockerMetadata -Executable $Context.Docker -Arguments @('cp',($Id+':/activation/current.json'),$path)
    Set-GoogleSharingProtection -Path $path -ReadOnly
    $raw=Read-GoogleSharingFile $path
    $marker=[Text.Encoding]::UTF8.GetString($raw)|ConvertFrom-Json -AsHashtable
    if($marker.generation -cnotmatch '^[0-9a-f]{32}$' -or $marker.files.Count -ne 3 -or $marker.authentication.Count -ne 2){throw 'Signed generation metadata is unavailable.'}
    # HMAC/history verification belongs to the actual checker with mounted keys;
    # the copy is protected evidence and is never treated as a new authority.
    [pscustomobject]@{Generation=$marker.generation;Hash=(Get-GoogleSharingHash $raw)}
}

function Assert-GoogleSharingLiveGraph {
    param($Context)
    $roles=Get-GoogleFamilyInventory -Executable $Context.Docker
    foreach($role in $roles.Keys){if($roles[$role].state -cne 'running'){throw 'All six owned services must be running before maintenance.'}}
    $null=Assert-GoogleFamilyBindings -Roles $roles -Policy $Context.PolicyFile
    $requiredNetworks=@('home-family-pwa_app-private','home-family-pwa_app-egress')
    if(@($roles.app.networks).Count -ne 2 -or @($requiredNetworks|Where-Object {$_ -cnotin $roles.app.networks}).Count){throw 'Existing app graph is not the approved read-enabled egress graph.'}
    $json=Get-GoogleDockerMetadata -Executable $Context.Docker -Arguments @('network','inspect','--format','{"internal":{{json .Internal}},"project":{{json (index .Labels "com.docker.compose.project")}},"network":{{json (index .Labels "com.docker.compose.network")}}}','home-family-pwa_app-egress')
    $network=$json|ConvertFrom-Json -AsHashtable
    if($network.internal -isnot [bool] -or $network.internal -or $network.project -cne 'home-family-pwa' -or $network.network -cne 'app-egress'){throw 'Existing approved egress metadata is unavailable; no network will be widened.'}
    foreach($pair in @(@('home-google-operator-private','private'),@('home-google-operator-key','key'),@('home-source-reads','sources'))){
        $format='{"name":{{json .Name}},"driver":{{json .Driver}},"options":{{json .Options}},"labels":{{json .Labels}}}'
        $volume=(Get-GoogleDockerMetadata -Executable $Context.Docker -Arguments @('volume','inspect','--format',$format,$pair[0]))|ConvertFrom-Json -AsHashtable
        if($volume.name -cne $pair[0] -or $volume.driver -cne 'local' -or ($null -ne $volume.options -and $volume.options.Count) -or $volume.labels.Count -ne 2 -or $volume.labels['home.mcp.operator.namespace'] -cne 'home-google-operator-v1' -or $volume.labels['home.mcp.operator.role'] -cne $pair[1]){throw 'Required operator volumes are not the owned preprovisioned profile.'}
    }
    $protected=@('home-family-pwa_family_pwa_data','home-family-pwa_family_security_data','home-family-pwa_family_delivery_data','home-family-pwa_family_restore_activation','home-source-reads')
    $roots=@($roles.app.mounts|Where-Object {$_.name -cin $protected}|ForEach-Object source)
    $roots+=(Get-GoogleDockerMetadata -Executable $Context.Docker -Arguments @('volume','inspect','--format','{{.Mountpoint}}','home-source-reads')).Trim()
    $owned=@($roles.Values|ForEach-Object id)
    $ids=@((Get-GoogleDockerMetadata -Executable $Context.Docker -Arguments @('ps','--no-trunc','--format','{{.ID}}')) -split '\r?\n'|Where-Object {$_})
    if($ids.Count -gt 32){throw 'Pre-downtime writer inventory exceeds the local bound.'}
    foreach($id in $ids){
        if($id -cin $owned){continue}
        $row=Get-GoogleContainerMetadata -Executable $Context.Docker -Id $id
        foreach($mount in $row.mounts){
            if(-not $mount.rw -or $mount.type -ceq 'tmpfs'){continue}
            if($mount.name -cin $protected -or -not $mount.source){throw 'Another writer blocks maintenance before downtime.'}
            foreach($root in $roots){if($mount.source -ceq $root -or $mount.source.StartsWith($root.TrimEnd('/')+'/',[StringComparison]::Ordinal) -or $root.StartsWith($mount.source.TrimEnd('/')+'/',[StringComparison]::Ordinal)){throw 'Another overlapping writer blocks maintenance before downtime.'}}
        }
    }
    return $roles
}

function Stop-GoogleSharingOwnedWriters {
    param($Context)
    foreach($role in @('ingress-proxy','app','delivery-reconciler','email-worker')){
        $row=Get-GoogleContainerMetadata -Executable $Context.Docker -Id $Context.Before[$role].id
        if($row.project -cne 'home-family-pwa' -or $row.service -cne $role -or $row.image -cne $Context.Before[$role].image){throw 'Owned writer identity changed before stop.'}
    }
    foreach($role in @('ingress-proxy','app','delivery-reconciler','email-worker')){
        try{$null=Get-GoogleDockerMetadata -Executable $Context.Docker -Arguments @('stop','--time','20',$Context.Before[$role].id)}catch{}
    }
    $null=Assert-GoogleFamilyStopped -Executable $Context.Docker -PolicyFile $Context.PolicyFile
}

function Get-GoogleSharingHealthyRoles {
    param($Context)
    $watch=[Diagnostics.Stopwatch]::StartNew()
    do{
        $roles=Get-GoogleFamilyInventory -Executable $Context.Docker;$healthy=$true
        foreach($role in $roles.Keys){
            if($roles[$role].state -cne 'running'){$healthy=$false;continue}
            $health=(Get-GoogleDockerMetadata -Executable $Context.Docker -Arguments @('inspect','--format','{{json .State.Health.Status}}',$roles[$role].id)).Trim()
            if($health -cne '"healthy"'){$healthy=$false}
        }
        if($healthy){return $roles}
        Start-Sleep -Milliseconds 500
    }while($watch.Elapsed.TotalSeconds -lt 60)
    throw 'Sharing services did not become healthy.'
}

function Invoke-GoogleSharing {
    [CmdletBinding()]
    param([string]$AppImage,[string]$IngressImage,[string]$OperatorImage,[string]$EnvFile,
          [string]$PolicyFile,[string]$ManagedFile,[string]$WorkDirectory,[switch]$Execute,[switch]$Preview)
    # DEFAULT/PREVIEW IS PURE. Execute selects a future local operation only;
    # it grants no authority and cannot replace any OS/ACL/Root/history check.
    if($Preview -or -not $Execute){return [pscustomobject]@{Executes=$false;Steps=@('read-only-check','owned-stop','signed-backup','Root-export','protected-pair','source-init','recreate-three','health');Status='Preview only; actual rollout requires separate approval and explicit local Execute.'}}
    if(-not $IsWindows){throw 'Use the private Windows operator terminal.'}
    $layout=Get-GoogleSharingDeploymentLayout
    if($PolicyFile -ine $layout.Policy){throw 'Use the fixed actual deployment policy, not a candidate.'}
    $null=Get-GoogleOperatorInputPath $EnvFile;$null=Get-GoogleOperatorInputPath $PolicyFile
    Assert-GoogleSharingParent ([IO.Path]::GetDirectoryName($PolicyFile));Assert-GoogleSharingParent $WorkDirectory
    $fixedManaged=Join-Path ([IO.Path]::GetDirectoryName($PolicyFile)) 'calendar-managed.json'
    if($ManagedFile -and $ManagedFile -ine $fixedManaged){throw 'Use only the fixed current managed target.'}
    $ManagedFile=if([IO.File]::Exists($fixedManaged)){Get-GoogleOperatorInputPath $fixedManaged}else{$null}
    $docker=(Get-Command docker.exe -CommandType Application -ErrorAction Stop).Source
    $ids=@{}
    foreach($pair in @(@('app',$AppImage),@('ingress',$IngressImage),@('operator',$OperatorImage))){
        if($pair[1] -cnotmatch '^[a-z0-9]+(?:[._/-][a-z0-9]+)*@sha256:[0-9a-f]{64}$'){throw 'Use reviewed immutable image references.'}
        $id=(Get-GoogleDockerMetadata -Executable $docker -Arguments @('image','inspect','--format','{{.Id}}',$pair[1])).Trim()
        if($id -cnotmatch '^sha256:[0-9a-f]{64}$'){throw 'Reviewed local image unavailable.'};$ids[$pair[0]]=$id
    }
    $context=[pscustomobject]@{Docker=$docker;Layout=$layout;PolicyFile=$PolicyFile;EnvFile=$EnvFile;Run=$null;Before=$null;AppImage=$AppImage;IngressImage=$IngressImage}
    $before=Assert-GoogleSharingLiveGraph $context;$context.Before=$before
    $context | Add-Member -NotePropertyName TaskBoard -NotePropertyValue (Get-GoogleSharingTaskBoard $docker $before.app.id)
    $run=Join-Path $WorkDirectory ('sharing-'+[guid]::NewGuid().ToString('N'));$context.Run=$run
    $null=New-Item -ItemType Directory -Path $run;Set-GoogleSharingProtection -Path $run -Directory
    foreach($name in @('evidence','exchange','backups')){$path=Join-Path $run $name;$null=New-Item -ItemType Directory -Path $path;Set-GoogleSharingProtection -Path $path -Directory}
    $data=Get-GoogleSharingComposeData -AppImage $AppImage -IngressImage $IngressImage -OldAppImageId $before.app.image -BackupDirectory (Join-Path $run 'backups')
    foreach($name in @('Images','Check','Init')){Write-GoogleSharingEvidence -Path (Join-Path $run ($name.ToLowerInvariant()+'.yaml')) -Bytes ([Text.Encoding]::UTF8.GetBytes($data.$name))}
    $null=Invoke-GoogleSharingCompose -Context $context -Operation check
    $marker=Get-GoogleSharingMarker -Context $context -Id $before.app.id -Phase before
    $oldPolicy=Read-GoogleSharingFile $PolicyFile;$oldManaged=if($ManagedFile){Read-GoogleSharingFile $ManagedFile}else{$null}
    $policyHash=Get-GoogleSharingHash $oldPolicy;$managedHash=if($ManagedFile){Get-GoogleSharingHash $oldManaged}else{$null}
    Write-GoogleSharingEvidence -Path (Join-Path $run 'evidence/old-policy.json') -Bytes $oldPolicy
    if($ManagedFile){Write-GoogleSharingEvidence -Path (Join-Path $run 'evidence/old-managed.json') -Bytes $oldManaged}
    $os=@{generation=$marker.Generation;activation_sha256=$marker.Hash;policy_sha256=$policyHash;managed_sha256=$managedHash;images=@{}}
    foreach($role in $before.Keys){$os.images[$role]=@{id=$before[$role].id;image=$before[$role].image}}
    Write-GoogleSharingEvidence -Path (Join-Path $run 'evidence/os-context.json') -Bytes ([Text.Encoding]::UTF8.GetBytes(($os|ConvertTo-Json -Depth 6 -Compress)))
    $stopping=$false
    try{
        $stopping=$true;Stop-GoogleSharingOwnedWriters $context
        $null=Invoke-GoogleSharingCompose -Context $context -Operation check
        Assert-GoogleSharingParent (Join-Path $run 'backups')
        $backup=Invoke-GoogleSharingCompose -Context $context -Operation backup
        if($backup -cnotmatch '^recovery-[0-9]{8}T[0-9]{12}Z$' -or -not [IO.File]::Exists((Join-Path $run ('backups/'+$backup+'/manifest.hmac')))){throw 'Signed backup evidence unavailable.'}
        $exchange=Join-Path $run 'exchange'
        if(@(Get-ChildItem -LiteralPath $exchange -Force).Count){throw 'Expected an empty private exchange.'}
        $null=Invoke-GoogleOperator -Command apply-sharing -Image $OperatorImage -PolicyFile $PolicyFile -ManagedFile $ManagedFile -ExchangeDirectory $exchange -Execute
        $null=Assert-GoogleFamilyStopped -Executable $docker -PolicyFile $PolicyFile
        Protect-GoogleSharingExports $exchange
        $newPolicy=Read-GoogleSharingFile (Join-Path $exchange 'candidate-policy.json');$newManaged=Read-GoogleSharingFile (Join-Path $exchange 'candidate-managed.json')
        $null=Publish-GoogleSharingPair -PolicyFile $PolicyFile -ManagedFile $fixedManaged -PolicyBytes $newPolicy -ManagedBytes $newManaged -ExpectedPolicyHash $policyHash -ExpectedManagedHash $managedHash
        $null=Assert-GoogleFamilyStopped -Executable $docker -PolicyFile $PolicyFile
        $null=Invoke-GoogleSharingCompose -Context $context -Operation init
        $null=Invoke-GoogleSharingCompose -Context $context -Operation recreate
        $null=Get-GoogleDockerMetadata -Executable $docker -Arguments @('start',$before['email-worker'].id)
        $after=Get-GoogleSharingHealthyRoles $context
        $null=Assert-GoogleFamilyBindings -Roles $after -Policy $PolicyFile
        if($after.app.image -cne $ids.app -or $after['ingress-proxy'].image -cne $ids.ingress -or $after['delivery-reconciler'].image -cne $ids.app){throw 'Actual service image mismatch.'}
        foreach($role in @('tailscale','email-egress-proxy','email-worker')){if($after[$role].id -cne $before[$role].id -or $after[$role].image -cne $before[$role].image){throw 'Unchanged role was replaced.'}}
        foreach($role in @('app','ingress-proxy','delivery-reconciler')){
            if($after[$role].id -ceq $before[$role].id){throw 'Single-file policy consumer was not recreated.'}
            $program='import hashlib;print(hashlib.sha256(open("/security/policy.json","rb").read()).hexdigest())'
            $hash=(Get-GoogleDockerMetadata -Executable $docker -Arguments @('exec',$after[$role].id,'python','-c',$program)).Trim()
            if($hash -cne (Get-GoogleSharingHash $newPolicy)){throw 'Mounted policy readback mismatch.'}
        }
        $source=@($after.app.mounts|Where-Object {$_.target -ceq '/source-read'})
        if($source.Count -ne 1 -or $source[0].rw -or $source[0].name -cne 'home-source-reads'){throw 'Source directory isolation mismatch.'}
        if((Get-GoogleSharingTaskBoard $docker $after.app.id) -cne $context.TaskBoard){throw 'Task board binding changed.'}
        $final=Get-GoogleSharingMarker -Context $context -Id $after.app.id -Phase after
        if($final.Hash -cne $marker.Hash){throw 'Signed database generation changed unexpectedly.'}
        'sharing_services_healthy_sign_in_again_Google_unverified'
    }catch{
        if($stopping){try{$now=Get-GoogleFamilyInventory -Executable $docker;foreach($role in @('ingress-proxy','app','delivery-reconciler','email-worker')){$null=Get-GoogleDockerMetadata -Executable $docker -Arguments @('stop','--time','20',$now[$role].id)}}catch{}}
        throw 'Sharing did not finish. No automatic rollback/retry. Preserve evidence and verify all writers stopped before manual recovery.'
    }
}

if($MyInvocation.InvocationName -ne '.') { Invoke-GoogleSharing @sharingInvocation }
