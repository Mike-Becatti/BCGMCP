#Requires -Version 7.0
[CmdletBinding()]
param(
    [string]$Command,
    [string]$Image,
    [string]$PrivateVolume = 'home-google-operator-private',
    [string]$KeyVolume = 'home-google-operator-key',
    [string]$SourceVolume = 'home-source-reads',
    [string]$PolicyFile,
    [string]$ClientFile,
    [string]$ManagedFile,
    [string]$ExchangeDirectory,
    [switch]$Execute,
    [switch]$Preview
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-GoogleOperatorPlan {
    [CmdletBinding()]
    param([string]$Command, [string]$Image,
          [string]$PrivateVolume = 'home-google-operator-private',
          [string]$KeyVolume = 'home-google-operator-key',
          [string]$SourceVolume = 'home-source-reads',
          [string]$PolicyFile, [string]$ClientFile, [string]$ManagedFile, [string]$ExchangeDirectory)
    if ($Command -cnotin @('initialize', 'connect', 'reconnect', 'refresh', 'prepare-sharing', 'apply-sharing')) { throw 'Unsupported operator command.' }
    if ($Image -cnotmatch '^[a-z0-9]+(?:[._/-][a-z0-9]+)*@sha256:[0-9a-f]{64}$') {
        throw 'Use the reviewed immutable local operator image digest.'
    }
    $volumes = @($PrivateVolume, $KeyVolume, $SourceVolume)
    if (@($volumes | Select-Object -Unique).Count -ne 3) { throw 'Use three distinct named volumes.' }
    if ($PrivateVolume -cne 'home-google-operator-private' -or $KeyVolume -cne 'home-google-operator-key' -or $SourceVolume -cne 'home-source-reads') {
        throw 'Use the three fixed operator volume names.'
    }
    $inputs = [System.Collections.Generic.List[object]]::new()
    if ($Command -cin @('initialize', 'prepare-sharing', 'apply-sharing')) {
        $inputs.Add([pscustomobject]@{ Source = (Get-GoogleOperatorInputPath $PolicyFile); Target = '/operator-input/security-config.json' })
        if ($Command -ceq 'initialize') {
            $inputs.Add([pscustomobject]@{ Source = (Get-GoogleOperatorInputPath $ClientFile); Target = '/operator-input/desktop-client.json' })
            if ($ManagedFile) { throw 'Initialize does not consume a managed manifest.' }
        } else {
            if ($ClientFile) { throw 'Prepare sharing uses the protected imported client.' }
            if ($ManagedFile) { $inputs.Add([pscustomobject]@{ Source = (Get-GoogleOperatorInputPath $ManagedFile); Target = '/operator-input/calendar-managed.json' }) }
        }
    } elseif ($PolicyFile -or $ClientFile -or $ManagedFile) { throw 'This command does not consume host input files.' }
    if ($Command -ceq 'apply-sharing') {
        $exchange = Get-GoogleOperatorExchangePath $ExchangeDirectory
    } elseif ($ExchangeDirectory) { throw 'This command does not consume an exchange directory.' }
    $keyMode = if ($Command -ceq 'initialize') { '' } else { ',readonly' }
    $sourceMode = if ($Command -ceq 'prepare-sharing') { ',readonly' } else { '' }
    $network = if ($Command -cin @('initialize', 'prepare-sharing', 'apply-sharing')) { 'none' } else { 'bridge' }
    $arguments = [System.Collections.Generic.List[string]]::new()
    foreach ($item in @('--host', 'npipe:////./pipe/dockerDesktopLinuxEngine', 'run', '--rm', '--pull', 'never',
                        '--log-driver', 'none',
                        '--read-only', '--user', '0:10001', '--cap-drop', 'ALL',
                        '--security-opt', 'no-new-privileges:true', '--network', $network,
                        '--pids-limit', '32', '--memory', '256m', '--no-healthcheck',
                        '--tmpfs', '/tmp:rw,size=16m,mode=0700,uid=0,gid=10001',
                        '--mount', "type=volume,source=$PrivateVolume,target=/operator-private",
                        '--mount', "type=volume,source=$KeyVolume,target=/operator-key$keyMode",
                        '--mount', "type=volume,source=$SourceVolume,target=/source-read$sourceMode")) { $arguments.Add($item) }
    foreach ($inputFile in $inputs) {
        $arguments.Add('--mount'); $arguments.Add("type=bind,source=$($inputFile.Source),target=$($inputFile.Target),readonly")
    }
    if ($Command -ceq 'apply-sharing') {
        $arguments.Add('--mount'); $arguments.Add("type=bind,source=$exchange,target=/operator-exchange")
    }
    if ($Command -cnotin @('refresh', 'apply-sharing')) {
        $arguments.Add('--interactive'); $arguments.Add('--tty')
    }
    if ($Command -cin @('connect', 'reconnect')) {
        $arguments.Add('--publish'); $arguments.Add('127.0.0.1:8765:8765')
    }
    $arguments.Add($Image); $arguments.Add($Command)
    [pscustomobject]@{
        Command = $Command; Volumes = $volumes; Arguments = $arguments.ToArray()
        Prerequisites = 'Not verified: protected files, provisioning, source permissions and activation.'
        Inputs = $inputs.ToArray()
        ExchangeDirectory = $(if ($Command -ceq 'apply-sharing') { $exchange } else { $null })
        Interactive = ($Command -cnotin @('refresh', 'apply-sharing'))
        OutputPolicy = 'Interactive commands: private human terminal. Refresh: bounded fixed status only. No Docker logging.'
    }
}

function Get-GoogleOperatorExchangePath {
    param([string]$Path)
    try {
        if (-not $IsWindows -or -not $Path -or $Path -cmatch '[,\r\n]' -or $Path -notmatch '^[A-Za-z]:\\' -or [IO.Path]::GetFullPath($Path) -cne $Path) { throw 'exchange' }
        $item = Get-Item -LiteralPath $Path -Force
        if (-not $item.PSIsContainer -or ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($Path))).DriveType -ne 'Fixed') { throw 'exchange' }
        for ($part=$item; $null -ne $part; $part=$part.Parent) {
            if ($part.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'exchange' }
        }
        $acl=Get-Acl -LiteralPath $Path; $user=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        if (-not $acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $user) { throw 'exchange' }
        $seen=@{}
        foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
            $sid=$rule.IdentityReference.Value
            if($rule.IsInherited -or $rule.AccessControlType -ne 'Allow' -or $sid -cnotin @($user,'S-1-5-18') -or $rule.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::FullControl){throw 'exchange'}
            $seen[$sid]=$true
        }
        if($seen.Count -ne 2){throw 'exchange'}
        $items=@(Get-ChildItem -LiteralPath $Path -Force)
        if($items.Count -gt 2 -or @($items|Where-Object {$_.PSIsContainer -or $_.Name -cnotin @('candidate-policy.json','candidate-managed.json') -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)}).Count){throw 'exchange'}
        return $Path
    } catch { }
    throw 'Use a private physical user/SYSTEM-only exchange directory containing only the two fixed exports.'
}

function Get-GoogleOperatorInputPath {
    param([string]$Path)
    # Metadata only: never open, parse or echo the selected credential/policy bytes.
    try {
        if (-not $IsWindows -or -not $Path -or $Path -cmatch '[,\r\n]' -or $Path -notmatch '^[A-Za-z]:\\') { throw 'input' }
        $full = [System.IO.Path]::GetFullPath($Path)
        if ($full -cne $Path -or ([System.IO.DriveInfo]::new([System.IO.Path]::GetPathRoot($full))).DriveType -ne 'Fixed') { throw 'input' }
        $leaf = Get-Item -LiteralPath $full -Force
        if ($leaf.PSIsContainer) { throw 'input' }
        $part = $leaf
        while ($null -ne $part) {
            if ($part.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { throw 'input' }
            $part = if ($part -is [System.IO.FileInfo]) { $part.Directory } else { $part.Parent }
        }
        $acl = Get-Acl -LiteralPath $full
        $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $trusted = @($user, 'S-1-5-18', 'S-1-5-32-544')
        if (-not $acl.AreAccessRulesProtected -or $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -cnotin $trusted) { throw 'input' }
        $rules = @($acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]))
        $readable = $false
        foreach ($rule in $rules) {
            if ($rule.IsInherited -or $rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Value -cnotin $trusted) { throw 'input' }
            if ($rule.IdentityReference.Value -ceq $user -and ($rule.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::ReadData)) { $readable = $true }
        }
        if (-not $rules.Count -or -not $readable) { throw 'input' }
        return $full
    } catch { }
    throw 'Selected input must be a physical absolute local file with a protected user/SYSTEM/trusted-administrator ACL and no reparse ancestry.'
}

function Read-GoogleOperatorBoundedStreams {
    param([System.Diagnostics.Process]$Process, [int]$MetadataTimeoutSeconds = 0)
    $streams = @($Process.StandardOutput, $Process.StandardError) | ForEach-Object {
        [pscustomobject]@{ Reader = $_; Buffer = [char[]]::new(512); Text = [System.Text.StringBuilder]::new(); Pending = $null; Open = $true }
    }
    $overflow = $false
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        foreach ($stream in $streams) { $stream.Pending = $stream.Reader.ReadAsync($stream.Buffer, 0, 512) }
        while (@($streams | Where-Object Open).Count) {
            if ($MetadataTimeoutSeconds -gt 0 -and $watch.Elapsed.TotalSeconds -ge $MetadataTimeoutSeconds) {
                $Process.Kill($true); $Process.WaitForExit()
                throw 'Docker metadata preflight timed out. No operator was started.'
            }
            foreach ($stream in $streams) {
                if (-not $stream.Open -or -not $stream.Pending.IsCompleted) { continue }
                $count = $stream.Pending.GetAwaiter().GetResult()
                if ($count -eq 0) { $stream.Open = $false; $stream.Pending = $null; continue }
                $keep = [Math]::Min($count, 4096 - $stream.Text.Length)
                if ($keep -gt 0) { $null = $stream.Text.Append($stream.Buffer, 0, $keep) }
                if ($keep -lt $count) { $overflow = $true }
                [Array]::Clear($stream.Buffer, 0, $stream.Buffer.Length)
                $stream.Pending = $stream.Reader.ReadAsync($stream.Buffer, 0, 512)
            }
            $pending = @($streams | Where-Object Open | ForEach-Object Pending)
            if ($pending.Count) { $null = [System.Threading.Tasks.Task]::WaitAny([System.Threading.Tasks.Task[]]$pending, 50) }
        }
        [pscustomobject]@{ Output = $streams[0].Text.ToString(); ErrorText = $streams[1].Text.ToString(); Overflow = $overflow }
    } finally {
        foreach ($stream in $streams) {
            [Array]::Clear($stream.Buffer, 0, $stream.Buffer.Length)
            $null = $stream.Text.Clear(); $stream.Pending = $null
        }
    }
}

function Get-GoogleComposePluginDirectory {
    param([string]$Executable)
    try {
        if ($Executable -notmatch '^[A-Za-z]:\\' -or [IO.Path]::GetFullPath($Executable) -cne $Executable) { throw 'plugin' }
        $docker = Get-Item -LiteralPath $Executable -Force
        if ($docker.PSIsContainer -or $docker.Name -cne 'docker.exe' -or $docker.FullName -cne $Executable -or $docker.Length -le 0 -or
            $docker.Directory.Name -cne 'bin' -or $docker.Directory.Parent.Name -cne 'resources') { throw 'plugin' }
        $expected = Join-Path $docker.Directory.Parent.FullName 'cli-plugins/docker-compose.exe'
        $plugin = Get-Item -LiteralPath $expected -Force
        if ($plugin.PSIsContainer -or $plugin.Name -cne 'docker-compose.exe' -or $plugin.FullName -cne $expected -or $plugin.Length -le 0) { throw 'plugin' }
        foreach ($leaf in @($docker,$plugin)) {
            for ($part=$leaf; $null -ne $part; $part=$(if($part -is [IO.FileInfo]){$part.Directory}else{$part.Parent})) {
                if ($part.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'plugin' }
            }
        }
        return $plugin.Directory.FullName
    } catch { }
    throw 'The resolved Docker installation needs its physical sibling Compose plugin. No command was started.'
}

function New-GoogleComposeConfiguration {
    param([string]$Executable,[string]$Directory)
    $plugin = Get-GoogleComposePluginDirectory -Executable $Executable
    $path = Join-Path $Directory 'config.json'
    $raw = [Text.UTF8Encoding]::new($false).GetBytes((@{cliPluginsExtraDirs=@($plugin)} | ConvertTo-Json -Compress))
    $file = [IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $file.Write($raw,0,$raw.Length); $file.Flush($true) } finally { $file.Dispose() }
    return $path
}

function Invoke-GoogleOperatorDocker {
    [CmdletBinding()]
    param([string]$Executable, [string[]]$Arguments, [switch]$Interactive, [switch]$Refresh,
          [ValidateSet('access_published_activation_not_verified','sharing_exported_NOT_restarted','source_stores_checked_NOT_ready','source_runtime_initialized_NOT_ready')]
          [string]$ExpectedStatus='access_published_activation_not_verified',[switch]$Backup,
          [string]$SourceAppImage,[string]$SourceIngressImage,[string]$TaskBoard,[string]$TaskImage)
    if ($Interactive -and ($Refresh -or $Backup)) { throw 'Invalid operator output mode.' }
    # Never inherit a remote Docker context, registry credentials, proxy or provider variables.
    $directory = Join-Path ([System.IO.Path]::GetTempPath()) ('home-google-docker-' + [guid]::NewGuid().ToString('N'))
    [System.IO.Directory]::CreateDirectory($directory) | Out-Null
    $composeConfiguration = $null
    try {
        if ($Arguments -ccontains 'compose') {
            $composeConfiguration = Join-Path $directory 'config.json'
            $null = New-GoogleComposeConfiguration -Executable $Executable -Directory $directory
        }
        $start = [System.Diagnostics.ProcessStartInfo]::new()
        $start.FileName = $Executable; $start.UseShellExecute = $false
        $start.RedirectStandardOutput = -not $Interactive; $start.RedirectStandardError = -not $Interactive
        $start.RedirectStandardInput = -not $Interactive
        $start.CreateNoWindow = -not $Interactive
        foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
        $start.Environment.Clear()
        foreach ($name in @('PATH', 'SystemRoot', 'WINDIR', 'COMSPEC', 'TEMP', 'TMP', 'ProgramFiles')) {
            $value = [System.Environment]::GetEnvironmentVariable($name)
            if ($null -ne $value) { $start.Environment[$name] = $value }
        }
        $start.Environment['DOCKER_CONFIG'] = $directory
        $start.Environment['DOCKER_CLI_HINTS'] = 'false'
        if($SourceAppImage -or $SourceIngressImage){
            foreach($reference in @($SourceAppImage,$SourceIngressImage)){if($reference -cnotmatch '^[a-z0-9]+(?:[._/-][a-z0-9]+)*@sha256:[0-9a-f]{64}$'){throw 'Invalid approved source image binding.'}}
            if($TaskBoard -cnotmatch '^[a-f0-9]{24}$' -or $TaskImage -cnotmatch '^sha256:[0-9a-f]{64}$'){throw 'Missing existing task bindings.'}
            $start.Environment['HOME_MCP_TRELLO_BOARD_ID']=$TaskBoard
            $start.Environment['HOME_PWA_TASKS_IMAGE']=$TaskImage
            # The running Tailscale sidecar is owned by a separate Compose file.
            $start.Environment['COMPOSE_IGNORE_ORPHANS']='1'
            $start.Environment['HOME_PWA_SOURCE_APP_IMAGE']=$SourceAppImage
            $start.Environment['HOME_PWA_SOURCE_INGRESS_IMAGE']=$SourceIngressImage
        }
        $process = [System.Diagnostics.Process]::new(); $process.StartInfo = $start
        $started = $false
        try {
            if (-not $process.Start()) { throw 'Docker could not start.' }
            $started = $true
            # Connect attaches privately. Other modes drain both streams with at
            # most4096 UTF16 characters retained per stream, discarding overflow.
            if (-not $Interactive) {
                $process.StandardInput.Close()
                $captured = Read-GoogleOperatorBoundedStreams -Process $process -MetadataTimeoutSeconds $(if ($Refresh -or $Backup) { 0 } else { 30 })
            }
            if ($Interactive) {
                # Foreground human session: Root owns its operation bounds. Do not
                # abandon a possibly-effectful container as a background process.
                $process.WaitForExit()
            } elseif ($Refresh -or $Backup) {
                $process.WaitForExit()
            } elseif (-not $process.WaitForExit(30000)) {
                # These are metadata-only preflights; no operator was launched.
                $process.Kill($true); $process.WaitForExit()
                throw 'Docker metadata preflight timed out. No operator was started.'
            }
            $safeOutput = ''
            $exitCode = $process.ExitCode
            if (-not $Interactive) {
                if($Backup){
                    if($exitCode -eq 0 -and -not $captured.Overflow -and $captured.ErrorText.Length -eq 0 -and $captured.Output -cmatch '\ACreated signed recovery set (recovery-[0-9]{8}T[0-9]{12}Z)\.\r?\n\z'){$safeOutput=$Matches[1]}else{$exitCode=1;$safeOutput='signed_backup_needs_attention'}
                } elseif ($Refresh) {
                    $successLine = $ExpectedStatus
                    $allowedStatuses=@($successLine)
                    if($successLine -ceq 'access_published_activation_not_verified'){
                        $allowedStatuses+=@('expired_effect_reconciled_new_attempt_required','expired_unpublished_reservation_burned_new_attempt_required')
                    }
                    $matched=@($allowedStatuses|Where-Object {$captured.Output -ceq ($_+"`n") -or $captured.Output -ceq ($_+"`r`n")})
                    if ($exitCode -eq 0 -and -not $captured.Overflow -and $captured.ErrorText.Length -eq 0 -and $matched.Count -eq 1) {
                        $safeOutput = $matched[0]
                    } elseif ($successLine -ceq 'access_published_activation_not_verified' -and
                              $exitCode -in (31..36) -and -not $captured.Overflow -and
                              $captured.ErrorText.Length -eq 0 -and $captured.Output.Length -eq 0) {
                        $safeOutput = 'renewal_status_' + $exitCode
                    } else {
                        $exitCode = 1; $safeOutput = 'operator_refresh_needs_attention'
                    }
                } else {
                    if ($captured.Overflow -or $captured.Output.Length -gt 4096) { throw 'Unexpected Docker metadata response.' }
                    $safeOutput = $captured.Output
                }
                $captured = $null
            }
            [pscustomobject]@{ ExitCode = $exitCode; Output = $safeOutput }
        } finally {
            # Keep the interactive child foreground through local cancellation;
            # disposing a live CLI is not evidence its container stopped.
            if (($Interactive -or $Refresh -or $Backup) -and $started -and -not $process.HasExited) { $process.WaitForExit() }
            $process.Dispose()
        }
    } finally {
        if ($composeConfiguration) { try { [IO.File]::Delete($composeConfiguration) } catch { } }
        # Empty-directory removal only; never recursively delete Docker-owned files.
        try { [System.IO.Directory]::Delete($directory, $false) } catch { }
    }
}

function Test-GoogleOperatorPrivateConsole {
    -not ([Console]::IsInputRedirected -or [Console]::IsOutputRedirected -or [Console]::IsErrorRedirected)
}

function Get-GoogleDockerMetadata {
    param([string]$Executable,[string[]]$Arguments)
    $reply=Invoke-GoogleOperatorDocker -Executable $Executable -Arguments (@('--host','npipe:////./pipe/dockerDesktopLinuxEngine')+$Arguments)
    if($reply.ExitCode -ne 0){throw 'Docker ownership metadata is unavailable.'}
    return $reply.Output
}

function Get-GoogleContainerMetadata {
    param([string]$Executable,[string]$Id)
    if($Id -cnotmatch '^[0-9a-f]{64}$'){throw 'Invalid container identity.'}
    # Deliberately selected safe metadata: NEVER Config.Env, commands or files.
    $format='{"id":{{json .Id}},"image":{{json .Image}},"state":{{json .State.Status}},"project":{{json (index .Config.Labels "com.docker.compose.project")}},"service":{{json (index .Config.Labels "com.docker.compose.service")}},"networks":[{{$comma := false}}{{range $key,$value := .NetworkSettings.Networks}}{{if $comma}},{{end}}{{json $key}}{{$comma = true}}{{end}}],"mounts":[{{range $i,$m := .Mounts}}{{if $i}},{{end}}{"type":{{json $m.Type}},"name":{{if eq $m.Type "volume"}}{{json $m.Name}}{{else}}null{{end}},"source":{{json $m.Source}},"target":{{json $m.Destination}},"rw":{{json $m.RW}}}{{end}}]}'
    try {
        $value=Get-GoogleDockerMetadata -Executable $Executable -Arguments @('inspect','--format',$format,$Id)|ConvertFrom-Json -AsHashtable
        if($value.id -cne $Id -or $value.image -cnotmatch '^sha256:[0-9a-f]{64}$' -or $value.state -cnotin @('running','exited','created','restarting','paused','dead','removing') -or $value.mounts.Count -gt 32){throw 'metadata'}
        foreach($mount in $value.mounts){if($mount.rw -isnot [bool] -or $mount.type -cnotin @('bind','volume','tmpfs')){throw 'metadata'}}
        return $value
    }catch{}
    throw 'Container ownership metadata is unavailable or ambiguous.'
}

function Get-GoogleFamilyInventory {
    param([string]$Executable)
    $text=Get-GoogleDockerMetadata -Executable $Executable -Arguments @('ps','--all','--no-trunc','--filter','label=com.docker.compose.project=home-family-pwa','--format','{{.ID}}')
    $ids=@($text -split '\r?\n'|Where-Object {$_})
    if($ids.Count -lt 6 -or $ids.Count -gt 32 -or @($ids|Select-Object -Unique).Count -ne $ids.Count){throw 'Family container inventory is ambiguous.'}
    $roles=@{}
    foreach($id in $ids){
        $row=Get-GoogleContainerMetadata -Executable $Executable -Id $id
        if($row.project -cne 'home-family-pwa'){throw 'Family ownership mismatch.'}
        if($row.service -cin @('app','ingress-proxy','delivery-reconciler','email-worker','tailscale','email-egress-proxy')){
            if($roles.ContainsKey($row.service)){throw 'Multiple containers claim a family role; do not alter rollback containers.'}
            $roles[$row.service]=$row
        } elseif($row.state -ceq 'running'){throw 'Unknown running family operation blocks sharing.'}
    }
    if($roles.Count -ne 6){throw 'Required family roles are missing.'}
    return $roles
}

function Convert-GoogleDockerHostPath {
    param([string]$Path)
    if($Path -cmatch '^/run/desktop/mnt/host/([a-z])/(.+)$'){$Path=$Matches[1].ToUpperInvariant()+':\'+($Matches[2] -replace '/','\')}
    if($Path -notmatch '^[A-Za-z]:[\\/]'){throw 'Unsupported Docker host path mapping.'}
    [IO.Path]::GetFullPath($Path)
}

function Assert-GoogleFamilyBindings {
    param($Roles,[string]$Policy)
    foreach($role in @('app','ingress-proxy','delivery-reconciler')){
        $mounts=@($roles[$role].mounts|Where-Object {$_.target -ceq '/security/policy.json'})
        if($mounts.Count -ne 1 -or $mounts[0].rw -or $mounts[0].type -cne 'bind' -or (Convert-GoogleDockerHostPath $mounts[0].source) -ine $policy){throw 'Current policy bind identity does not match the selected protected file.'}
    }
    $required=@{'/data'='home-family-pwa_family_pwa_data';'/security'='home-family-pwa_family_security_data';'/delivery'='home-family-pwa_family_delivery_data';'/activation'='home-family-pwa_family_restore_activation'}
    foreach($target in $required.Keys){
        $mount=@($roles.app.mounts|Where-Object {$_.target -ceq $target})
        if($mount.Count -ne 1 -or $mount[0].type -cne 'volume' -or $mount[0].name -cne $required[$target]){throw 'Unexpected family data mount ownership.'}
    }
    foreach($role in @('delivery-reconciler','email-worker')){
        $expected=if($role -ceq 'delivery-reconciler'){@{'/security'='home-family-pwa_family_security_data';'/delivery'='home-family-pwa_family_delivery_data';'/activation'='home-family-pwa_family_restore_activation'}}else{@{'/security'='home-family-pwa_family_delivery_data';'/activation'='home-family-pwa_family_restore_activation'}}
        foreach($target in $expected.Keys){$mount=@($roles[$role].mounts|Where-Object {$_.target -ceq $target});if($mount.Count -ne 1 -or $mount[0].type -cne 'volume' -or $mount[0].name -cne $expected[$target]){throw 'Writer mount ownership mismatch.'}}
    }
    return $required
}

function Assert-GoogleFamilyStopped {
    param([string]$Executable,[string]$PolicyFile)
    $policy=Get-GoogleOperatorInputPath $PolicyFile
    $roles=Get-GoogleFamilyInventory -Executable $Executable
    foreach($role in @('app','ingress-proxy','delivery-reconciler','email-worker')){
        if($roles[$role].state -cne 'exited'){throw 'All owned family writers and policy consumers must be stopped before apply.'}
    }
    foreach($role in @('tailscale','email-egress-proxy')){if($roles[$role].state -cne 'running'){throw 'Unchanged family support services are not running.'}}
    $required=Assert-GoogleFamilyBindings -Roles $roles -Policy $policy
    $names=@($required.Values)+@('home-source-reads')
    $roots=@($roles.app.mounts|Where-Object {$_.name -cin $names}|ForEach-Object source)
    $sourceRoot=(Get-GoogleDockerMetadata -Executable $Executable -Arguments @('volume','inspect','--format','{{.Mountpoint}}','home-source-reads')).Trim()
    if($sourceRoot -cnotmatch '^/[^\r\n]+$' -or $sourceRoot.Length -gt 1024 -or $sourceRoot.Contains('/../')){throw 'Source volume ownership metadata unavailable.'}
    $roots+=$sourceRoot
    $running=Get-GoogleDockerMetadata -Executable $Executable -Arguments @('ps','--no-trunc','--format','{{.ID}}')
    $ids=@($running -split '\r?\n'|Where-Object {$_})
    if($ids.Count -gt 32){throw 'Writer scan exceeds the bounded local profile.'}
    foreach($id in $ids){
        $row=Get-GoogleContainerMetadata -Executable $Executable -Id $id
        foreach($mount in $row.mounts){
            if(-not $mount.rw){continue}
            if($mount.name -cin $names){throw 'A running container still has a protected data/source write mount.'}
            if($mount.type -ceq 'tmpfs'){continue}
            if(-not $mount.source){throw 'Writable mount provenance is unavailable.'}
            foreach($root in $roots){
                if($mount.source -ceq $root -or $mount.source.StartsWith($root.TrimEnd('/')+'/',[StringComparison]::Ordinal) -or $root.StartsWith($mount.source.TrimEnd('/')+'/',[StringComparison]::Ordinal)){throw 'A running bind overlaps protected family data.'}
            }
        }
    }
    return $roles
}

function Invoke-GoogleOperator {
    [CmdletBinding()]
    param([string]$Command, [string]$Image,
          [string]$PrivateVolume = 'home-google-operator-private',
          [string]$KeyVolume = 'home-google-operator-key',
          [string]$SourceVolume = 'home-source-reads',
          [string]$PolicyFile, [string]$ClientFile, [string]$ManagedFile, [string]$ExchangeDirectory, [switch]$Preview, [switch]$Execute)
    $plan = Get-GoogleOperatorPlan -Command $Command -Image $Image -PrivateVolume $PrivateVolume -KeyVolume $KeyVolume -SourceVolume $SourceVolume -PolicyFile $PolicyFile -ClientFile $ClientFile -ManagedFile $ManagedFile -ExchangeDirectory $ExchangeDirectory
    # DEFAULT IS NONEXECUTING. Execute is local execution selection only, NOT
    # authority or stopped-state proof. Every actual OS/ACL/Root check below
    # remains mandatory. Source/test authorization does not permit live rollout.
    if ($Preview -or -not $Execute) { return $plan }
    if (-not $IsWindows) { throw 'This launcher requires Windows Docker Desktop Linux containers.' }
    if ($plan.Interactive -and -not (Test-GoogleOperatorPrivateConsole)) {
        throw 'Run in a private interactive local terminal, without transcript, redirection or model/tool capture. Preview remains available.'
    }
    $docker = (Get-Command docker.exe -CommandType Application -ErrorAction Stop).Source
    $prefix = @('--host', 'npipe:////./pipe/dockerDesktopLinuxEngine')
    $check = Invoke-GoogleOperatorDocker -Executable $docker -Arguments ($prefix + @('image', 'inspect', '--format', '{{.Id}}', $Image))
    if ($check.ExitCode -ne 0 -or $check.Output.Trim() -cnotmatch '^sha256:[0-9a-f]{64}$') { throw 'Reviewed operator image must already exist locally.' }
    $roles = @('private', 'key', 'sources')
    for ($i = 0; $i -lt $plan.Volumes.Count; $i++) {
        $volume = $plan.Volumes[$i]; $role = $roles[$i]
        $check = Invoke-GoogleOperatorDocker -Executable $docker -Arguments ($prefix + @('volume', 'ls', '--filter', "name=^$volume`$", '--format', '{{.Name}}'))
        if ($check.ExitCode -ne 0) { throw 'Volume inventory unavailable. No operator was started.' }
        if ($check.Output.Trim().Length -eq 0) {
            if ($Command -cne 'initialize') { throw 'Required labelled volume is missing. Run explicit initialization in the private terminal.' }
            $created = Invoke-GoogleOperatorDocker -Executable $docker -Arguments ($prefix + @('volume', 'create', '--driver', 'local', '--label', 'home.mcp.operator.namespace=home-google-operator-v1', '--label', "home.mcp.operator.role=$role", $volume))
            if ($created.ExitCode -ne 0 -or $created.Output.Trim() -cne $volume) { throw 'Volume initialization uncertain. No deletion or automatic retry was attempted.' }
        } elseif ($check.Output.Trim() -cne $volume) { throw 'Ambiguous volume inventory. No operator was started.' }
        $format = '{"name":{{json .Name}},"driver":{{json .Driver}},"options":{{json .Options}},"labels":{{json .Labels}}}'
        $check = Invoke-GoogleOperatorDocker -Executable $docker -Arguments ($prefix + @('volume', 'inspect', '--format', $format, $volume))
        try {
            if ($check.ExitCode -ne 0) { throw 'metadata' }
            $metadata = ConvertFrom-Json -AsHashtable -InputObject $check.Output
            if ($metadata.Count -ne 4 -or $metadata.name -cne $volume -or $metadata.driver -cne 'local' -or
                ($null -ne $metadata.options -and $metadata.options.Count -ne 0) -or $metadata.labels.Count -ne 2 -or
                $metadata.labels['home.mcp.operator.namespace'] -cne 'home-google-operator-v1' -or
                $metadata.labels['home.mcp.operator.role'] -cne $role) { throw 'metadata' }
        } catch { throw 'Existing volume ownership/profile is not established. No adoption, repair or deletion was attempted.' }
    }
    # Recheck physical path/ACL metadata immediately before Docker opens each bind.
    foreach ($inputFile in $plan.Inputs) { $null = Get-GoogleOperatorInputPath $inputFile.Source }
    if ($Command -ceq 'apply-sharing') {
        $null = Get-GoogleOperatorExchangePath $plan.ExchangeDirectory
        $null = Assert-GoogleFamilyStopped -Executable $docker -PolicyFile $PolicyFile
    }
    $status = if($Command -ceq 'apply-sharing'){'sharing_exported_NOT_restarted'}else{'access_published_activation_not_verified'}
    try {
        $result = Invoke-GoogleOperatorDocker -Executable $docker -Arguments $plan.Arguments -Interactive:$plan.Interactive -Refresh:($Command -cin @('refresh','apply-sharing')) -ExpectedStatus $status
    } catch {
        if ($Command -cin @('refresh','apply-sharing')) { throw 'operator_needs_attention; do not automatically retry an uncertain operation.' }
        throw
    }
    if ($Command -cin @('refresh','apply-sharing')) {
        if ($Command -ceq 'refresh' -and $result.ExitCode -in (31..36) -and $result.Output -ceq ('renewal_status_' + $result.ExitCode)) {
            throw ('renewal_status_' + $result.ExitCode)
        }
        if ($result.ExitCode -ne 0) { throw 'operator_refresh_needs_attention; do not automatically retry an uncertain operation.' }
        if($Command -ceq 'refresh' -and $result.Output -cne 'access_published_activation_not_verified'){
            Write-Host 'Expired access state was reconciled. No credentials were renewed. Choose a new refresh or reconnect deliberately.'
        }
        return $result.Output
    }
    if ($result.ExitCode -ne 0) {
        throw "Home Calendar step '$Command' stopped. Check the preceding setup code. Do not share the URL or rerun setup automatically."
    }
    'Operator process exited successfully. Connection and activation are not independently verified by this launcher.'
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-GoogleOperator -Command $Command -Image $Image -PrivateVolume $PrivateVolume -KeyVolume $KeyVolume -SourceVolume $SourceVolume -PolicyFile $PolicyFile -ClientFile $ClientFile -ManagedFile $ManagedFile -ExchangeDirectory $ExchangeDirectory -Preview:$Preview -Execute:$Execute
}
