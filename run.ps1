param(
    [switch]$Gateway
)

$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot
$profileName = if ($env:HOME_MCP_PROFILE) { $env:HOME_MCP_PROFILE } else { "owner" }
if ($profileName -notin @("owner", "family")) { throw "HOME_MCP_PROFILE must be owner or family." }
[Environment]::SetEnvironmentVariable("HOME_MCP_PROFILE", $profileName, "Process")
if ($profileName -eq "family") {
    [Environment]::SetEnvironmentVariable("YNAB_PAT", $null, "Process")
}

# Load only allowlisted Home MCP integration settings from the ignored local .env file.
# Values are treated as literal text; the file is never executed as PowerShell.
$integrationEnvironmentNames = @(
    "YNAB_TIMEOUT_SECONDS",
    "HOME_MCP_TRELLO_API_KEY",
    "HOME_MCP_TRELLO_TOKEN",
    "HOME_MCP_TRELLO_BOARD_SHORT_LINK",
    "HOME_MCP_TRELLO_TIMEOUT_SECONDS",
    "HOME_MCP_TRELLO_ACCESS",
    "HOME_MCP_TODOIST_TOKEN",
    "HOME_MCP_TODOIST_PROJECT_ID",
    "HOME_MCP_TODOIST_PROJECT_NAME",
    "HOME_MCP_TODOIST_TIMEOUT_SECONDS",
    "HOME_MCP_TODOIST_ACCESS"
)
$localEnvironmentFile = Join-Path $PSScriptRoot ".env"
if ($env:HOME_MCP_SKIP_LOCAL_ENV_FILE -ne "1" -and (Test-Path -LiteralPath $localEnvironmentFile)) {
    foreach ($line in Get-Content -LiteralPath $localEnvironmentFile) {
        $trimmed = $line.Trim()
        if (-not $trimmed -or $trimmed.StartsWith("#")) {
            continue
        }
        $parts = $trimmed.Split("=", 2)
        if ($parts.Count -ne 2) {
            continue
        }
        $name = $parts[0].Trim()
        if ($integrationEnvironmentNames -notcontains $name -or (Test-Path "Env:$name")) {
            continue
        }
        $value = $parts[1].Trim()
        if ($value.Length -ge 2 -and (
            ($value.StartsWith('"') -and $value.EndsWith('"')) -or
            ($value.StartsWith("'") -and $value.EndsWith("'"))
        )) {
            $value = $value.Substring(1, $value.Length - 2)
        }
        [Environment]::SetEnvironmentVariable($name, $value, "Process")
    }
}

if ($Gateway) {
    [Console]::Error.WriteLine("-Gateway is deprecated: YNAB now runs inside Home MCP over stdio; no listener is started.")
}
$moduleName = "home_mcp_server"

$pythonCommand = Get-Command python.exe -ErrorAction SilentlyContinue
if ($pythonCommand) {
    & $pythonCommand.Source -B -m $moduleName
    exit $LASTEXITCODE
}

$previousErrorActionPreference = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$null = & py.exe -3 -c "import sys" 2>$null
$pyExitCode = $LASTEXITCODE
$ErrorActionPreference = $previousErrorActionPreference
if ($pyExitCode -eq 0) {
    & py.exe -3 -B -m $moduleName
    exit $LASTEXITCODE
}

$azureCliPython = "C:\Program Files\Microsoft SDKs\Azure\CLI2\python.exe"
if (Test-Path -LiteralPath $azureCliPython) {
    & $azureCliPython -B -m $moduleName
    exit $LASTEXITCODE
}

Write-Error "Python 3.10 or newer was not found. Install Python, then run this script again."
exit 1
