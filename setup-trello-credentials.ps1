param()

$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$projectDirectory = $PSScriptRoot
$environmentPath = Join-Path $projectDirectory ".env"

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

$existingValues = Read-EnvironmentValues -Path $environmentPath

$form = [System.Windows.Forms.Form]::new()
$form.Text = "BCG MCP - Trello credentials"
$form.StartPosition = "CenterScreen"
$form.ClientSize = [System.Drawing.Size]::new(620, 385)
$form.FormBorderStyle = "FixedDialog"
$form.MaximizeBox = $false
$form.MinimizeBox = $false
$form.Font = [System.Drawing.Font]::new("Segoe UI", 10)

$heading = [System.Windows.Forms.Label]::new()
$heading.Text = "Connect BCG MCP to the Home Trello board"
$heading.Font = [System.Drawing.Font]::new("Segoe UI Semibold", 14)
$heading.AutoSize = $true
$heading.Location = [System.Drawing.Point]::new(24, 20)
$form.Controls.Add($heading)

$instructions = [System.Windows.Forms.Label]::new()
$instructions.Text = "Paste the API key and read/write token below. They are saved only to the local, git-ignored .env file and are never sent to this chat."
$instructions.AutoSize = $false
$instructions.Size = [System.Drawing.Size]::new(570, 52)
$instructions.Location = [System.Drawing.Point]::new(26, 58)
$form.Controls.Add($instructions)

$apiKeyLabel = [System.Windows.Forms.Label]::new()
$apiKeyLabel.Text = "Trello API key"
$apiKeyLabel.AutoSize = $true
$apiKeyLabel.Location = [System.Drawing.Point]::new(26, 120)
$form.Controls.Add($apiKeyLabel)

$apiKeyBox = [System.Windows.Forms.TextBox]::new()
$apiKeyBox.Location = [System.Drawing.Point]::new(28, 145)
$apiKeyBox.Size = [System.Drawing.Size]::new(560, 28)
$apiKeyBox.UseSystemPasswordChar = $true
if ($existingValues.ContainsKey("HOME_MCP_TRELLO_API_KEY")) {
    $apiKeyBox.Text = $existingValues["HOME_MCP_TRELLO_API_KEY"]
}
$form.Controls.Add($apiKeyBox)

$tokenLabel = [System.Windows.Forms.Label]::new()
$tokenLabel.Text = "Trello read/write token"
$tokenLabel.AutoSize = $true
$tokenLabel.Location = [System.Drawing.Point]::new(26, 185)
$form.Controls.Add($tokenLabel)

$tokenBox = [System.Windows.Forms.TextBox]::new()
$tokenBox.Location = [System.Drawing.Point]::new(28, 210)
$tokenBox.Size = [System.Drawing.Size]::new(560, 28)
$tokenBox.UseSystemPasswordChar = $true
if ($existingValues.ContainsKey("HOME_MCP_TRELLO_TOKEN")) {
    $tokenBox.Text = $existingValues["HOME_MCP_TRELLO_TOKEN"]
}
$form.Controls.Add($tokenBox)

$showSecrets = [System.Windows.Forms.CheckBox]::new()
$showSecrets.Text = "Show values"
$showSecrets.AutoSize = $true
$showSecrets.Location = [System.Drawing.Point]::new(28, 250)
$showSecrets.Add_CheckedChanged({
    $masked = -not $showSecrets.Checked
    $apiKeyBox.UseSystemPasswordChar = $masked
    $tokenBox.UseSystemPasswordChar = $masked
})
$form.Controls.Add($showSecrets)

$destination = [System.Windows.Forms.Label]::new()
$destination.Text = "Destination: $environmentPath"
$destination.AutoEllipsis = $true
$destination.Size = [System.Drawing.Size]::new(560, 24)
$destination.Location = [System.Drawing.Point]::new(28, 282)
$destination.ForeColor = [System.Drawing.Color]::DimGray
$form.Controls.Add($destination)

$cancelButton = [System.Windows.Forms.Button]::new()
$cancelButton.Text = "Cancel"
$cancelButton.Size = [System.Drawing.Size]::new(100, 34)
$cancelButton.Location = [System.Drawing.Point]::new(378, 325)
$cancelButton.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
$form.Controls.Add($cancelButton)
$form.CancelButton = $cancelButton

$saveButton = [System.Windows.Forms.Button]::new()
$saveButton.Text = "Save credentials"
$saveButton.Size = [System.Drawing.Size]::new(130, 34)
$saveButton.Location = [System.Drawing.Point]::new(488, 325)
$saveButton.Add_Click({
    $apiKey = $apiKeyBox.Text.Trim()
    $token = $tokenBox.Text.Trim()

    if (-not $apiKey -or -not $token) {
        [System.Windows.Forms.MessageBox]::Show(
            $form,
            "Both the API key and token are required.",
            "Missing credentials",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Warning
        ) | Out-Null
        return
    }

    if ($apiKey -match "[\r\n]" -or $token -match "[\r\n]") {
        [System.Windows.Forms.MessageBox]::Show(
            $form,
            "The API key and token must each be a single line.",
            "Invalid credentials",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Warning
        ) | Out-Null
        return
    }

    $settings = [ordered]@{
        HOME_MCP_TRELLO_API_KEY = $apiKey
        HOME_MCP_TRELLO_TOKEN = $token
        HOME_MCP_TRELLO_BOARD_SHORT_LINK = "lw7IDvXF"
        HOME_MCP_TRELLO_TIMEOUT_SECONDS = "10"
        HOME_MCP_TRELLO_ACCESS = "read-write"
    }

    try {
        Set-EnvironmentValues -Path $environmentPath -Values $settings
        [System.Windows.Forms.MessageBox]::Show(
            $form,
            "Credentials saved. You can return to Codex and say done.",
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
            "Could not save the credentials: $($_.Exception.Message)",
            "Save failed",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Error
        ) | Out-Null
    }
})
$form.Controls.Add($saveButton)
$form.AcceptButton = $saveButton

$form.Add_Shown({ $apiKeyBox.Focus() })
[void]$form.ShowDialog()
