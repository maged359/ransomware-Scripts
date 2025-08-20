<#
.SYNOPSIS
   Intune Remediation Script - Selective Isolation of device in Microsoft Defender for Endpoint
#>

# ====== Config ======
$TenantId     = ""
$ClientId     = ""
$ClientSecret = ""

# ====== Device Info (SenseId) ======
$LocalSenseId = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection" -ErrorAction SilentlyContinue).SenseId

if (-not $LocalSenseId) {
    Write-Output "[ERROR] Could not find SenseId, device may not be onboarded to MDE."
    exit 1
}

# ====== Auth: Get Defender ATP API Token ======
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

# ====== Selective Isolation ======
$IsolationBody = @{
    Comment       = "Automated selective isolation triggered by Intune remediation script (ransomware detection)."
    IsolationType = "Selective"   # Selective = allow limited network, block risky connections
} | ConvertTo-Json -Depth 3

try {
    $Response = Invoke-RestMethod -Method Post `
        -Uri "https://api.securitycenter.microsoft.com/api/machines/$LocalSenseId/isolate" `
        -Headers @{ Authorization = "Bearer $Token"; "Content-Type" = "application/json" } `
        -Body $IsolationBody

    Write-Output "[ACTION] Device $LocalSenseId selective isolation requested successfully."
    exit 0
}
catch {
    Write-Output "[ERROR] Failed to isolate device: $($_.Exception.Message)"
    exit 1
}
