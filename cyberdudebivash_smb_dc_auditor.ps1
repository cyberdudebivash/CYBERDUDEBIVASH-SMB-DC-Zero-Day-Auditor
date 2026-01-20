# cyberdudebivash_smb_dc_auditor.ps1 v1.1 (Jan 2026 Production)
# © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) - All Rights Reserved
# Enterprise SMB/DC Zero-Day Auditor for CVE-2026-20919 & related risks
# Features: Local + Remote scanning, Scheduled Task creation, Premium unlock, secure creds

[CmdletBinding()]
param (
    [Parameter(Mandatory = $false)]
    [string[]]$DomainControllers = @($env:COMPUTERNAME),  # Array for remote DCs

    [Parameter(Mandatory = $false)]
    [PSCredential]$Credential = $null,  # For remote auth (use Get-Credential in prod)

    [string]$OutputHTML = "SMB_DC_Audit_Report_$(Get-Date -Format yyyyMMdd_HHmm).html",
    [string]$OutputCSV  = "SMB_DC_Audit_Report_$(Get-Date -Format yyyyMMdd_HHmm).csv",

    [switch]$CreateScheduledTask,
    [string]$TaskName = "CYBERDUDEBIVASH_SMB_DC_Audit_Daily",
    [string]$TaskDescription = "Automated SMB/DC Zero-Day Audit by CYBERDUDEBIVASH",
    [string]$PremiumKey,

    [switch]$Verbose
)

$logFile = "SMB_DC_Auditor_Log_$(Get-Date -Format yyyyMMdd).txt"
if ($Verbose) { $VerbosePreference = "Continue" }

function Log-Message {
    param([string]$Message, [string]$Level = "INFO")
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    "$timestamp [$Level] $Message" | Out-File -FilePath $logFile -Append -Encoding utf8
    if ($Verbose -or $Level -eq "ERROR") { Write-Host $Message -ForegroundColor $(if($Level -eq "ERROR"){"Red"}else{"Yellow"}) }
}

# Premium validation (simple length check; prod: call CYBERDUDEBIVASH API)
$premiumEnabled = ($PremiumKey -and $PremiumKey.Length -eq 32)
if (-not $premiumEnabled -and ($DomainControllers.Count -gt 1 -or $CreateScheduledTask)) {
    Log-Message "Premium features (remote multi-DC / scheduling) require valid key. Limiting to local DC only." "WARNING"
    $DomainControllers = @($env:COMPUTERNAME)
    $CreateScheduledTask = $false
}

$allIssues = @()

foreach ($dc in $DomainControllers) {
    Log-Message "Auditing Domain Controller: $dc"

    try {
        $session = $null
        if ($dc -ne $env:COMPUTERNAME -and $Credential) {
            $session = New-PSSession -ComputerName $dc -Credential $Credential -ErrorAction Stop
            Log-Message "Established remote session to $dc" "INFO"
        }

        $scriptBlock = {
            Import-Module SmbShare, NetAdapter -ErrorAction SilentlyContinue

            $issues = @()

            # SMB Server Config
            $smb = Get-SmbServerConfiguration
            if (-not $smb.RequireSecuritySignature) {
                $issues += [PSCustomObject]@{DC = $using:dc; Issue = "SMB Signing Not Required"; Risk = "Critical"; Details = "Vulnerable to relay (CVE-2026-20919)"; Remediation = "Enable via GPO: Microsoft network server: Digitally sign communications (always)"}
            }
            if ($smb.EnableSMB1Protocol) {
                $issues += [PSCustomObject]@{DC = $using:dc; Issue = "SMBv1 Enabled"; Risk = "High"; Details = "Legacy protocol risk"; Remediation = "Disable via PowerShell or Features"}
            }

            # IPv6 Exposure
            $ipv6 = Get-NetAdapterBinding -ComponentID ms_tcpip6 | Where-Object {$_.Enabled}
            if ($ipv6) {
                $issues += [PSCustomObject]@{DC = $using:dc; Issue = "IPv6 Enabled"; Risk = "Medium"; Details = "CVE-2024-38063 exposure"; Remediation = "Disable if unused; apply latest TCP/IP patches"}
            }

            # Kerberos RC4 (basic registry check)
            $rc4 = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters" -Name "DefaultEncryptionType" -ErrorAction SilentlyContinue
            if ($rc4 -and $rc4.DefaultEncryptionType -band 0x4) {  # RC4 enabled bit
                $issues += [PSCustomObject]@{DC = $using:dc; Issue = "Legacy RC4 Allowed"; Risk = "High"; Details = "CVE-2026-20833 related"; Remediation = "Enforce AES only via GPO"}
            }

            $issues
        }

        if ($session) {
            $dcIssues = Invoke-Command -Session $session -ScriptBlock $scriptBlock
            Remove-PSSession $session
        } else {
            $dcIssues = & $scriptBlock
        }

        $allIssues += $dcIssues

    } catch {
        Log-Message "Failed auditing $dc: $($_.Exception.Message)" "ERROR"
        $allIssues += [PSCustomObject]@{DC = $dc; Issue = "Audit Failure"; Risk = "Error"; Details = $_.Exception.Message; Remediation = "Check WinRM, credentials, firewall"}
    }
}

# Scheduled Task Creation (Premium only)
if ($CreateScheduledTask -and $premiumEnabled) {
    try {
        $action = New-ScheduledTaskAction -Execute "PowerShell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -DomainControllers '$($DomainControllers -join ",")' -OutputHTML '$OutputHTML' -OutputCSV '$OutputCSV'"
        $trigger = New-ScheduledTaskTrigger -Daily -At "03:00AM"
        $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 4)

        Register-ScheduledTask -TaskName $TaskName -Description $TaskDescription -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force -ErrorAction Stop
        Log-Message "Scheduled Task '$TaskName' created successfully for daily audit" "SUCCESS"
    } catch {
        Log-Message "Failed creating scheduled task: $($_.Exception.Message)" "ERROR"
    }
}

# Generate Reports
if ($allIssues.Count -gt 0) {
    # HTML Report
    $htmlBody = $allIssues | ForEach-Object {
        "<tr><td>$($_.DC)</td><td>$($_.Issue)</td><td>$($_.Risk)</td><td>$($_.Details)</td><td>$($_.Remediation)</td></tr>"
    }
    $html = @"
<!DOCTYPE html>
<html><head><title>CYBERDUDEBIVASH SMB DC Auditor Report</title>
<style>body{font-family:Arial,sans-serif;background:#f8f9fa;} h1{color:#b22222;} table{width:100%;border-collapse:collapse;margin-top:20px;} th,td{border:1px solid #ccc;padding:10px;text-align:left;} th{background:#b22222;color:white;} .premium-note{color:#555;font-style:italic;}</style>
</head><body>
<h1>CYBERDUDEBIVASH SMB DC Zero-Day Auditor v1.1 Report</h1>
<p>Scanned DCs: $($DomainControllers -join ', ') | Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') | © 2026 CYBERDUDEBIVASH</p>
<p>Total Issues: $($allIssues.Count)</p>
<table><tr><th>DC</th><th>Issue</th><th>Risk</th><th>Details</th><th>Remediation</th></tr>
$htmlBody
</table>
<p class="premium-note">Premium features (remote multi-DC, scheduling, advanced Ghost SPN integration) available. Contact: iambivash@cyberdudebivash.com</p>
</body></html>
"@
    $html | Out-File -FilePath $OutputHTML -Encoding utf8

    # CSV
    $allIssues | Export-Csv -Path $OutputCSV -NoTypeInformation -Encoding UTF8

    Write-Host "Reports generated:" -ForegroundColor Green
    Write-Host "  HTML: $OutputHTML" -ForegroundColor Cyan
    Write-Host "  CSV:  $OutputCSV" -ForegroundColor Cyan
} else {
    Write-Host "No issues detected across scanned DCs." -ForegroundColor Green
}

Log-Message "Audit completed successfully. Issues: $($allIssues.Count)"