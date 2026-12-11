param()

$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$projectDirectory = $PSScriptRoot
$environmentPath = Join-Path $projectDirectory ".env"
$projectName = "BCG Daily Routines"

function Read-EnvironmentValues {
    param([string]$Path)

    $values = @{}
    if (-not (Test-Path -LiteralPath $Path)) {
        return $values
    }

    foreach ($line in Get-Content -LiteralPath $Path) {
        $trimmed = $line.Trim()
        if (-not $trimmed -or $trimmed.StartsWith("#")) {
            continue
        }
        $parts = $trimmed.Split("=", 2)
        if ($parts.Count -eq 2) {
            $values[$parts[0].Trim()] = $parts[1].Trim()
        }
    }
    return $values
}

function Set-EnvironmentValues {
    param(
        [string]$Path,
        [hashtable]$Values
    )

    $outputLines = [System.Collections.Generic.List[string]]::new()
    $writtenNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)

    if (Test-Path -LiteralPath $Path) {
        foreach ($line in Get-Content -LiteralPath $Path) {
            $parts = $line.Split("=", 2)
            $name = if ($parts.Count -eq 2) { $parts[0].Trim() } else { "" }
            if ($Values.ContainsKey($name)) {
                $outputLines.Add("$name=$($Values[$name])")
                $null = $writtenNames.Add($name)
            }
            else {
                $outputLines.Add($line)
            }
        }
    }

    foreach ($name in $Values.Keys) {
        if (-not $writtenNames.Contains($name)) {
            $outputLines.Add("$name=$($Values[$name])")
        }
    }

    $content = ($outputLines -join [Environment]::NewLine) + [Environment]::NewLine
    [System.IO.File]::WriteAllText($Path, $content, [System.Text.UTF8Encoding]::new($false))
}

function Find-TodoistProject {
    param(
        [string]$Token,
        [string]$Name
    )

    $headers = @{
        Authorization = "Bearer $Token"
        Accept = "application/json"
    }
    $encodedName = [System.Uri]::EscapeDataString($Name)
    $response = Invoke-RestMethod `
        -Method Get `
        -Uri "https://api.todoist.com/api/v1/projects/search?query=$encodedName&limit=50" `
        -Headers $headers `
        -TimeoutSec 15

    $matches = @($response.results | Where-Object { $_.name -ceq $Name })
    if ($matches.Count -eq 0) {
        throw "The Todoist account cannot see a project named '$Name'."
    }
    if ($matches.Count -gt 1) {
        throw "More than one Todoist project is named '$Name'. Rename the duplicate before connecting."
    }
    if (-not $matches[0].id -or "$($matches[0].id)" -like "tmp-*") {
        throw "Todoist returned an invalid project ID. Wait for Todoist to finish syncing and try again."
    }
    return $matches[0]
}

$existingValues = Read-EnvironmentValues -Path $environmentPath

$form = [System.Windows.Forms.Form]::new()
$form.Text = "BCG MCP - Todoist credentials"
$form.StartPosition = "CenterScreen"
$form.ClientSize = [System.Drawing.Size]::new(620, 340)
$form.FormBorderStyle = "FixedDialog"
$form.MaximizeBox = $false
$form.MinimizeBox = $false
$form.Font = [System.Drawing.Font]::new("Segoe UI", 10)

$heading = [System.Windows.Forms.Label]::new()
$heading.Text = "Connect BCG MCP to BCG Daily Routines"
$heading.Font = [System.Drawing.Font]::new("Segoe UI Semibold", 14)
$heading.AutoSize = $true
$heading.Location = [System.Drawing.Point]::new(24, 20)
$form.Controls.Add($heading)

$instructions = [System.Windows.Forms.Label]::new()
$instructions.Text = "Paste the BCG MCP account's Todoist API token. The form verifies access to the project, then saves the token and exact project ID only to the local, git-ignored .env file."
$instructions.AutoSize = $false
$instructions.Size = [System.Drawing.Size]::new(570, 70)
$instructions.Location = [System.Drawing.Point]::new(26, 58)
$form.Controls.Add($instructions)

$tokenLabel = [System.Windows.Forms.Label]::new()
$tokenLabel.Text = "Todoist API token"
$tokenLabel.AutoSize = $true
$tokenLabel.Location = [System.Drawing.Point]::new(26, 135)
$form.Controls.Add($tokenLabel)

$tokenBox = [System.Windows.Forms.TextBox]::new()
$tokenBox.Location = [System.Drawing.Point]::new(28, 160)
$tokenBox.Size = [System.Drawing.Size]::new(560, 28)
$tokenBox.UseSystemPasswordChar = $true
if ($existingValues.ContainsKey("HOME_MCP_TODOIST_TOKEN")) {
    $tokenBox.Text = $existingValues["HOME_MCP_TODOIST_TOKEN"]
}
$form.Controls.Add($tokenBox)

$showSecret = [System.Windows.Forms.CheckBox]::new()
$showSecret.Text = "Show value"
$showSecret.AutoSize = $true
$showSecret.Location = [System.Drawing.Point]::new(28, 200)
$showSecret.Add_CheckedChanged({
    $tokenBox.UseSystemPasswordChar = -not $showSecret.Checked
})
$form.Controls.Add($showSecret)

$destination = [System.Windows.Forms.Label]::new()
$destination.Text = "Destination: $environmentPath"
$destination.AutoEllipsis = $true
$destination.Size = [System.Drawing.Size]::new(560, 24)
$destination.Location = [System.Drawing.Point]::new(28, 232)
$destination.ForeColor = [System.Drawing.Color]::DimGray
$form.Controls.Add($destination)

$cancelButton = [System.Windows.Forms.Button]::new()
$cancelButton.Text = "Cancel"
$cancelButton.Size = [System.Drawing.Size]::new(100, 34)
$cancelButton.Location = [System.Drawing.Point]::new(378, 282)
$cancelButton.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
$form.Controls.Add($cancelButton)
$form.CancelButton = $cancelButton

$saveButton = [System.Windows.Forms.Button]::new()
$saveButton.Text = "Verify and save"
$saveButton.Size = [System.Drawing.Size]::new(130, 34)
$saveButton.Location = [System.Drawing.Point]::new(488, 282)
$saveButton.Add_Click({
    $token = $tokenBox.Text.Trim()
    if (-not $token) {
        [System.Windows.Forms.MessageBox]::Show(
            $form,
            "The Todoist API token is required.",
            "Missing credential",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Warning
        ) | Out-Null
        return
    }
    if ($token -match "[\r\n]" -or $token -notmatch "^[A-Za-z0-9_-]{20,256}$") {
        [System.Windows.Forms.MessageBox]::Show(
            $form,
            "The token has an invalid format.",
            "Invalid credential",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Warning
        ) | Out-Null
        return
    }

    $saveButton.Enabled = $false
    $saveButton.Text = "Verifying..."
    try {
        $project = Find-TodoistProject -Token $token -Name $projectName
        $settings = [ordered]@{
            HOME_MCP_TODOIST_TOKEN = $token
            HOME_MCP_TODOIST_PROJECT_ID = "$($project.id)"
            HOME_MCP_TODOIST_PROJECT_NAME = $projectName
            HOME_MCP_TODOIST_TIMEOUT_SECONDS = "10"
            HOME_MCP_TODOIST_ACCESS = "read-write"
        }
        Set-EnvironmentValues -Path $environmentPath -Values $settings
        [System.Windows.Forms.MessageBox]::Show(
            $form,
            "Todoist access verified and saved. You can return to Codex and say done.",
            "BCG MCP connected",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Information
        ) | Out-Null
        $form.DialogResult = [System.Windows.Forms.DialogResult]::OK
        $form.Close()
    }
    catch {
        [System.Windows.Forms.MessageBox]::Show(
            $form,
            "Could not verify or save Todoist: $($_.Exception.Message)",
            "Todoist connection failed",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Error
        ) | Out-Null
    }
    finally {
        $saveButton.Enabled = $true
        $saveButton.Text = "Verify and save"
    }
})
$form.Controls.Add($saveButton)
$form.AcceptButton = $saveButton

$form.Add_Shown({ $tokenBox.Focus() })
[void]$form.ShowDialog()
