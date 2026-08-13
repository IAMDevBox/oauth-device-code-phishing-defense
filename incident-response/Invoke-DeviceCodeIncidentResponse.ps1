#Requires -Modules Microsoft.Graph.Users, Microsoft.Graph.Users.Actions, Microsoft.Graph.Identity.SignIns

<#
.SYNOPSIS
    Runs the standard containment playbook for a Microsoft 365 account
    compromised via OAuth device code phishing.

.DESCRIPTION
    Executes, in order:
      1. Revoke all refresh/session tokens for the user (kills the attacker's
         stolen refresh token immediately)
      2. Force a password reset on next sign-in
      3. List delegated OAuth2 permission grants so you can review/revoke
         anything suspicious (does NOT auto-delete — see -RevokeAllConsent)
      4. List inbox rules (attackers commonly add forwarding rules)
      5. List registered authentication (MFA) methods (attackers may have
         registered their own MFA method during the compromised session)

    Each step is logged with timestamps for the incident record. Steps 3-5
    are read-only by default; pass -RevokeAllConsent to also delete every
    delegated grant (use with care — this can break legitimate app access
    too, so review the listed grants first).

.PARAMETER UserId
    User's object ID or userPrincipalName.

.PARAMETER RevokeAllConsent
    If set, deletes every delegated OAuth2 permission grant found for the
    user, not just lists them. Review the listed grants before using this.

.EXAMPLE
    ./Invoke-DeviceCodeIncidentResponse.ps1 -UserId user@corp.example.com

.NOTES
    Requires scopes: User.RevokeSessions.All, User.ReadWrite.All,
    DelegatedPermissionGrant.ReadWrite.All, UserAuthenticationMethod.Read.All,
    MailboxSettings.Read (for inbox rules, via Exchange Online cmdlets — see
    the Get-InboxRule note below)

    Full guide: https://iamdevbox.com/posts/oauth-device-code-flow-security-prevent-device-code-phishing/
#>

[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [string]$UserId,

    [switch]$RevokeAllConsent
)

$ErrorActionPreference = "Stop"
$logPrefix = { "[$(Get-Date -Format 'yyyy-MM-ddTHH:mm:ssZ')]" }

function Write-Step {
    param([string]$Message)
    Write-Host "$(& $logPrefix) $Message" -ForegroundColor Cyan
}

$context = Get-MgContext
if (-not $context) {
    throw "Not connected to Microsoft Graph. Run: Connect-MgGraph -Scopes 'User.RevokeSessions.All','User.ReadWrite.All','DelegatedPermissionGrant.ReadWrite.All','UserAuthenticationMethod.Read.All'"
}

Write-Step "Starting device code phishing incident response for $UserId"

# 1. Revoke all sign-in sessions (invalidates the attacker's refresh token immediately)
if ($PSCmdlet.ShouldProcess($UserId, "Revoke all sign-in sessions")) {
    Write-Step "Step 1/5: Revoking all refresh tokens and sessions..."
    Revoke-MgUserSignInSession -UserId $UserId | Out-Null
    Write-Step "  Done. Any refresh token the attacker holds is now invalid."
}

# 2. Force password reset on next sign-in
if ($PSCmdlet.ShouldProcess($UserId, "Force password reset")) {
    Write-Step "Step 2/5: Forcing password reset on next sign-in..."
    $tempPassword = -join ((65..90) + (97..122) + (48..57) | Get-Random -Count 20 | ForEach-Object { [char]$_ })
    Update-MgUser -UserId $UserId -PasswordProfile @{
        ForceChangePasswordNextSignIn = $true
        Password                      = "Tmp!$tempPassword"
    }
    Write-Step "  Done. Deliver the temporary password to the user out-of-band (not via email — the mailbox may be compromised)."
}

# 3. List delegated OAuth2 permission grants
Write-Step "Step 3/5: Listing delegated OAuth2 permission grants for review..."
$grants = Get-MgUserOauth2PermissionGrant -UserId $UserId -All
if ($grants) {
    $grants | Select-Object Id, ClientId, ConsentType, Scope | Format-Table -AutoSize
    if ($RevokeAllConsent) {
        foreach ($grant in $grants) {
            if ($PSCmdlet.ShouldProcess($grant.Id, "Revoke OAuth2 permission grant")) {
                Remove-MgOauth2PermissionGrant -OAuth2PermissionGrantId $grant.Id
                Write-Step "  Revoked grant $($grant.Id) for client $($grant.ClientId)"
            }
        }
    } else {
        Write-Step "  $($grants.Count) grant(s) found. Re-run with -RevokeAllConsent to revoke all of them, or revoke individually via Remove-MgOauth2PermissionGrant."
    }
} else {
    Write-Step "  No delegated OAuth2 permission grants found."
}

# 4. Inbox rules (attackers commonly add forwarding rules to exfiltrate mail)
Write-Step "Step 4/5: Checking inbox rules (requires Exchange Online PowerShell session)..."
if (Get-Command Get-InboxRule -ErrorAction SilentlyContinue) {
    $rules = Get-InboxRule -Mailbox $UserId
    if ($rules) {
        $rules | Select-Object Name, Enabled, ForwardTo, RedirectTo, DeleteMessage | Format-Table -AutoSize
        Write-Step "  Review any rule with ForwardTo/RedirectTo set, or DeleteMessage=True on unread mail — classic exfiltration/cover-up patterns."
    } else {
        Write-Step "  No inbox rules found."
    }
} else {
    Write-Step "  Get-InboxRule not available in this session. Connect with Connect-ExchangeOnline and re-run this check manually:"
    Write-Step "    Connect-ExchangeOnline; Get-InboxRule -Mailbox $UserId"
}

# 5. Registered MFA methods
Write-Step "Step 5/5: Listing registered authentication methods..."
$methods = Get-MgUserAuthenticationMethod -UserId $UserId
$methods | Select-Object Id, @{N = 'Type'; E = { $_.AdditionalProperties['@odata.type'] } } | Format-Table -AutoSize
Write-Step "  Review for any method (esp. phone or authenticator app) registered around the incident window that the user doesn't recognize — remove it via Remove-MgUserAuthenticationMethod."

Write-Step "Incident response steps complete for $UserId. Document findings and, if inbox rules or unfamiliar MFA methods were found, escalate to full IR per your org's playbook."
