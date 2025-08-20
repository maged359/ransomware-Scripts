<#
.SYNOPSIS
   Intune Detection Script - Detect ransomware activity using Defender ATP Hunting API (per-device scope)
#>

# ====== Config ======
$TenantId     = ""
$ClientId     = ""
$ClientSecret = ""

# ====== Device Info ======
$LocalDeviceName = $env:COMPUTERNAME

# Get SenseId only from registry (this maps to MDE DeviceId)
$LocalSenseId = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection" -ErrorAction SilentlyContinue).SenseId
$SenseIdOut   = if ($LocalSenseId) { $LocalSenseId } else { "<none>" }

Write-Output ("[INFO] Device: {0}; SenseId: {1}" -f $LocalDeviceName, $SenseIdOut)

if ($SenseIdOut -eq "<none>") {
    Write-Output "[ERROR] Could not retrieve SenseId from registry."
    exit 1
}

# ====== Auth: Get Defender ATP Token ======
$Body = @{
    grant_type    = "client_credentials"
    scope         = "https://api.securitycenter.microsoft.com/.default"
    client_id     = $ClientId
    client_secret = $ClientSecret
}
$TokenResponse = Invoke-RestMethod -Method Post -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" -Body $Body
$Token = $TokenResponse.access_token

if (-not $Token) {
    Write-Output "[ERROR] Failed to get Defender API token."
    exit 1
}

# ====== Run Hunting Query (filtered by SenseId/DeviceId) ======
$KqlQuery = @"
DeviceProcessEvents
| where DeviceId == "$LocalSenseId"
| where FileName in~ ("taskkill.exe", "net.exe", "cipher.exe", "wevtutil.exe", "sc.exe", "vssadmin.exe", "fsutil.exe", "wbadmin.exe", "bcdedit.exe", "wmic.exe", "rundll32.exe")
| where ProcessCommandLine has_any (
    "stop",
    "/w",
    "cl",
    "config",
    "disabled",
    "list shadows",
    "delete shadows",
    "usn",
    "deletejournal",
    "recoveryenabled no",
    "bootstatuspolicy ignoreallfailures",
    "delete backup",
    "shadowcopy delete"
)
| where InitiatingProcessAccountName !in~ ("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE")
| project Timestamp, DeviceId, DeviceName, FileName, ProcessCommandLine, InitiatingProcessAccountName, FolderPath
| summarize Count = count() by DeviceId, DeviceName, bin(Timestamp, 1h), FileName, ProcessCommandLine, InitiatingProcessAccountName, FolderPath
| where Count >= 1
"@

$QueryBody = @{ Query = $KqlQuery } | ConvertTo-Json -Depth 3

$QueryResult = Invoke-RestMethod -Method Post `
    -Uri "https://api.securitycenter.microsoft.com/api/advancedqueries/run" `
    -Headers @{ Authorization = "Bearer $Token" } `
    -Body $QueryBody -ContentType "application/json"

# ====== Detection Logic ======
if ($QueryResult.Results.Count -gt 0) {
    Write-Output "[DETECTION] Suspicious activity detected on $LocalDeviceName ($SenseIdOut):"
    $QueryResult.Results | ForEach-Object {
        Write-Output ("File: {0}, Cmd: {1}, User: {2}" -f $_.FileName, $_.ProcessCommandLine, $_.InitiatingProcessAccountName)
    }
    exit 1  # Detection found (Intune will mark as non-compliant)
} else {
    Write-Output "[CLEAN] No ransomware-like activity detected on $LocalDeviceName ($SenseIdOut)."
    exit 0
}
