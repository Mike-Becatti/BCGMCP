[CmdletBinding()]
param(
    [switch]$SyntheticDisposableEnvironment,
    [switch]$AllowImageBuildsAndPulls,
    [switch]$AllowExternalAgentMailConnectivityCheck
)

$ErrorActionPreference = 'Stop'

if (-not $SyntheticDisposableEnvironment) {
    throw 'Pass -SyntheticDisposableEnvironment; this drill must never target production.'
}
if (-not $AllowImageBuildsAndPulls) {
    throw 'Image builds or pulls require the explicit -AllowImageBuildsAndPulls gate.'
}
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw 'Docker CLI is unavailable.'
}

$compose = Join-Path $PSScriptRoot 'compose.network-drill.yaml'
$project = 'home-pwa-network-drill-' + [Guid]::NewGuid().ToString('N').Substring(0, 10)
$services = @(
    'synthetic-app',
    'synthetic-ingress-proxy',
    'synthetic-tailscale',
    'email-egress-proxy'
)

try {
    & docker compose -f $compose -p $project up --build -d @services
    if ($LASTEXITCODE -ne 0) { throw 'Unable to start the synthetic drill topology.' }

    $blocked = @(
        'synthetic-app:8080',
        'synthetic-ingress-proxy:8081',
        'synthetic-tailscale:443',
        'host.docker.internal:8080',
        '100.64.0.1:443'
    )
    foreach ($service in @('synthetic-app', 'synthetic-ingress-proxy', 'synthetic-tailscale')) {
        $container = (& docker compose -f $compose -p $project ps -q $service).Trim()
        if (-not $container) { throw "Synthetic service is unavailable: $service" }
        $addresses = (& docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' $container).Trim().Split(' ', [System.StringSplitOptions]::RemoveEmptyEntries)
        $port = if ($service -eq 'synthetic-app') { 8080 } elseif ($service -eq 'synthetic-ingress-proxy') { 8081 } else { 443 }
        & docker exec $container python -c "import socket; socket.create_connection(('127.0.0.1',$port),2).close()"
        if ($LASTEXITCODE -ne 0) { throw "Synthetic target is not listening: $service" }
        foreach ($address in $addresses) { $blocked += "${address}:$port" }
    }

    $arguments = @('run', '--build', '--rm')
    if ($AllowExternalAgentMailConnectivityCheck) { $arguments += @('-e', 'HOME_PWA_NETWORK_DRILL_ALLOW_EXTERNAL=1') }
    $arguments += @('network-probe', 'python', '-m', 'family_pwa.network_isolation_probe')
    foreach ($target in $blocked) { $arguments += @('--blocked', $target) }
    if ($AllowExternalAgentMailConnectivityCheck) { $arguments += @('--agentmail-proxy', 'email-egress-proxy:3128') }
    & docker compose -f $compose -p $project @arguments
    if ($LASTEXITCODE -ne 0) { throw 'Network isolation drill failed.' }

    Write-Output 'Synthetic network isolation drill passed.'
}
finally { Write-Output "Drill evidence retained in Compose project $project" }
