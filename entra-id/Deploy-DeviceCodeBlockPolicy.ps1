#Requires -Modules Microsoft.Graph.Identity.SignIns, Microsoft.Graph.Groups

<#
.SYNOPSIS
    Deploys a Conditional Access policy that blocks the OAuth 2.0 Device
    Authorization Grant (RFC 8628) tenant-wide, with an exemption group for
    legitimate device-code consumers (TV apps, CLI service accounts).

.DESCRIPTION
    Device code phishing (SquarePhish, Graphish, and similar toolkits) abuses
    RFC 8628 to steal fully-authorized refresh tokens without a password and
    while the user completes MFA. Blocking device code flow for everyone
    except an explicit exemption group is the most effective mitigation.

    This script is idempotent: re-running it updates the existing policy and
    exemption group instead of creating duplicates.

.PARAMETER ExemptGroupName
    Name of the Entra ID security group whose members are excluded from the
    block policy (e.g. TV/kiosk service accounts, CI device-code clients).

.PARAMETER PolicyName
    Display name for the Conditional Access policy.

.PARAMETER WhatIf
    Preview the policy JSON without creating/modifying anything in the tenant.

.EXAMPLE
    ./Deploy-DeviceCodeBlockPolicy.ps1 -ExemptGroupName "Device Code Exempt Accounts"

.EXAMPLE
    ./Deploy-DeviceCodeBlockPolicy.ps1 -WhatIf

.NOTES
    Requires delegated or app-only Graph scope: Policy.ReadWrite.ConditionalAccess
    Full guide: https://iamdevbox.com/posts/oauth-device-code-flow-security-prevent-device-code-phishing/
#>

[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$ExemptGroupName = "Device Code Exempt Accounts",
    [string]$PolicyName = "Block Device Code Flow",
    [switch]$ReportOnly
)

$ErrorActionPreference = "Stop"

function Assert-GraphConnection {
    $context = Get-MgContext
    if (-not $context) {
        throw "Not connected to Microsoft Graph. Run: Connect-MgGraph -Scopes 'Policy.ReadWrite.ConditionalAccess','Group.ReadWrite.All'"
    }
    $required = "Policy.ReadWrite.ConditionalAccess"
    if ($context.Scopes -notcontains $required) {
        throw "Missing required scope '$required'. Current scopes: $($context.Scopes -join ', ')"
    }
}

function Get-OrCreateExemptGroup {
    param([string]$Name)

    $existing = Get-MgGroup -Filter "displayName eq '$Name'" -ErrorAction SilentlyContinue
    if ($existing) {
        Write-Host "Using existing exemption group: $($existing.Id)" -ForegroundColor Cyan
        return $existing
    }

    if ($PSCmdlet.ShouldProcess($Name, "Create exemption group")) {
        $group = New-MgGroup -DisplayName $Name `
            -MailEnabled:$false `
            -MailNickname ($Name -replace '\s', '') `
            -SecurityEnabled:$true `
            -Description "Accounts exempt from the device code flow Conditional Access block. Only TV/kiosk/CI service accounts belong here."
        Write-Host "Created exemption group: $($group.Id)" -ForegroundColor Green
        return $group
    }
}

function Get-DeviceCodeBlockPolicyBody {
    param([string]$ExcludeGroupId)

    $body = @{
        displayName = $PolicyName
        state       = if ($ReportOnly) { "enabledForReportingButNotEnforced" } else { "enabled" }
        conditions  = @{
            users                = @{
                includeUsers  = @("All")
                excludeGroups = @($ExcludeGroupId)
            }
            applications         = @{
                includeApplications = @("All")
            }
            authenticationFlows  = @{
                transferMethods = "deviceCodeFlow"
            }
        }
        grantControls = @{
            operator        = "OR"
            builtInControls = @("block")
        }
    }
    return $body
}

Assert-GraphConnection

$exemptGroup = Get-OrCreateExemptGroup -Name $ExemptGroupName
if (-not $exemptGroup) {
    Write-Host "WhatIf: would create/reuse exemption group '$ExemptGroupName'" -ForegroundColor Yellow
    $exemptGroup = [PSCustomObject]@{ Id = "<pending-whatif>" }
}

$policyBody = Get-DeviceCodeBlockPolicyBody -ExcludeGroupId $exemptGroup.Id

$existingPolicy = Get-MgIdentityConditionalAccessPolicy -Filter "displayName eq '$PolicyName'" -ErrorAction SilentlyContinue

if ($existingPolicy) {
    if ($PSCmdlet.ShouldProcess($PolicyName, "Update existing Conditional Access policy")) {
        Update-MgIdentityConditionalAccessPolicy -ConditionalAccessPolicyId $existingPolicy.Id -BodyParameter $policyBody
        Write-Host "Updated policy '$PolicyName' ($($existingPolicy.Id))" -ForegroundColor Green
    }
} else {
    if ($PSCmdlet.ShouldProcess($PolicyName, "Create Conditional Access policy")) {
        $created = New-MgIdentityConditionalAccessPolicy -BodyParameter $policyBody
        Write-Host "Created policy '$PolicyName' ($($created.Id))" -ForegroundColor Green
    } else {
        Write-Host "WhatIf policy body:" -ForegroundColor Yellow
        $policyBody | ConvertTo-Json -Depth 6
    }
}

Write-Host "`nRemember: add legitimate device-code consumers (TV apps, headless CLI service accounts) to '$ExemptGroupName' BEFORE enforcing, or they will be blocked." -ForegroundColor Yellow
