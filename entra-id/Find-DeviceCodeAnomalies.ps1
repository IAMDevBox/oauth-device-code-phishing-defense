#Requires -Modules Microsoft.Graph.Reports

<#
.SYNOPSIS
    Finds Entra ID sign-ins that used the device code flow, flags accounts
    that are not obvious CLI/TV/kiosk service accounts, and outputs a
    structured report for triage.

.DESCRIPTION
    Complements Conditional Access blocking with retroactive detection: if
    device code flow was enabled before you locked it down, this pulls the
    last N days of device-code sign-ins from the Graph sign-in logs and
    flags users whose device-code usage looks anomalous (regular interactive
    accounts, multiple source IPs for the same user, or non-service naming).

.PARAMETER DaysBack
    How many days of sign-in logs to scan. Refresh tokens issued via device
    code default to a 90-day lifetime, so 90 is the meaningful ceiling.

.PARAMETER ServiceAccountPattern
    Regex used to recognize expected device-code accounts (svc-, -tv-, -kiosk-, ci-)
    so they're excluded from the anomaly list by default.

.PARAMETER OutputPath
    Optional path to write the full report as JSON.

.EXAMPLE
    ./Find-DeviceCodeAnomalies.ps1 -DaysBack 90 -OutputPath ./report.json

.NOTES
    Requires delegated or app-only Graph scope: AuditLog.Read.All, Directory.Read.All
    Full guide: https://iamdevbox.com/posts/oauth-device-code-flow-security-prevent-device-code-phishing/
#>

[CmdletBinding()]
param(
    [ValidateRange(1, 90)]
    [int]$DaysBack = 90,

    [string]$ServiceAccountPattern = '(?i)(^svc-|-tv-|-kiosk-|^ci-|-service$)',

    [string]$OutputPath
)

$ErrorActionPreference = "Stop"

$context = Get-MgContext
if (-not $context) {
    throw "Not connected to Microsoft Graph. Run: Connect-MgGraph -Scopes 'AuditLog.Read.All','Directory.Read.All'"
}

$sinceIso = (Get-Date).AddDays(-$DaysBack).ToString("yyyy-MM-ddTHH:mm:ssZ")

$filter = "createdDateTime ge $sinceIso and authenticationProtocol eq 'deviceCode' and status/errorCode eq 0"

Write-Host "Querying sign-in logs since $sinceIso (authenticationProtocol=deviceCode, success only)..." -ForegroundColor Cyan

$signIns = Get-MgAuditLogSignIn -Filter $filter -All

if (-not $signIns) {
    Write-Host "No successful device code sign-ins found in the last $DaysBack days." -ForegroundColor Green
    return
}

$grouped = $signIns | Group-Object -Property UserPrincipalName

$report = foreach ($group in $grouped) {
    $upn = $group.Name
    $events = $group.Group
    $ipList = $events | Select-Object -ExpandProperty IPAddress -Unique
    $appList = $events | Select-Object -ExpandProperty AppDisplayName -Unique
    $isExpectedServiceAccount = $upn -match $ServiceAccountPattern

    [PSCustomObject]@{
        UserPrincipalName = $upn
        SignInCount       = $events.Count
        DistinctIPCount   = $ipList.Count
        IPAddresses       = $ipList
        Applications      = $appList
        LooksExpected     = $isExpectedServiceAccount
        Anomalous         = (-not $isExpectedServiceAccount) -or ($ipList.Count -gt 1)
        FirstSeen         = ($events.CreatedDateTime | Sort-Object | Select-Object -First 1)
        LastSeen          = ($events.CreatedDateTime | Sort-Object | Select-Object -Last 1)
    }
}

$anomalous = $report | Where-Object Anomalous

Write-Host "`n$($report.Count) distinct users used device code flow in the last $DaysBack days." -ForegroundColor Cyan
Write-Host "$($anomalous.Count) flagged as anomalous (not a recognized service-account pattern, or multiple source IPs)." -ForegroundColor Yellow

$anomalous | Sort-Object -Property DistinctIPCount -Descending | Format-Table UserPrincipalName, SignInCount, DistinctIPCount, LastSeen -AutoSize

if ($OutputPath) {
    $report | ConvertTo-Json -Depth 6 | Out-File -FilePath $OutputPath -Encoding utf8
    Write-Host "`nFull report written to $OutputPath" -ForegroundColor Green
}

Write-Host "`nFor any anomalous UPN, run incident-response/Invoke-DeviceCodeIncidentResponse.ps1 to revoke sessions and audit consents." -ForegroundColor Yellow
