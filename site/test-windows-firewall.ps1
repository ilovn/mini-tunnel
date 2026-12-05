param(
  [Parameter(Mandatory = $true)]
  [string]$InstallerPath
)
$ErrorActionPreference = 'Stop'

$tokens = $null
$parseErrors = $null
$installerAst = [System.Management.Automation.Language.Parser]::ParseFile($InstallerPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -gt 0) { throw 'Generated installer did not parse before firewall behavior tests.' }

$functionNames = @('Get-OwnedDirectUdpFirewallRules', 'Add-DirectUdpFirewallRule', 'Remove-DirectUdpFirewallRule')
$functionAsts = $installerAst.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $functionNames -contains $node.Name
  }, $true)
if ($functionAsts.Count -ne $functionNames.Count) { throw 'Generated installer is missing a direct UDP firewall function.' }
foreach ($functionAst in $functionAsts) { . ([scriptblock]::Create($functionAst.Extent.Text)) }

$script:FirewallRuleName = 'mini-tunnel-ci-udp'
$script:FirewallRuleGroup = 'mini-tunnel'
$script:BinaryPath = 'C:\Program Files\mini-tunnel\ci\mini-tunnel.exe'
$script:Setup = [pscustomobject]@{ instance = 'ci'; enableDirectUdpFirewallRule = $true }
$script:DisableDirectUdpFirewallRule = $false
$script:RuleStore = [System.Collections.Generic.List[object]]::new()
$script:NewRuleArguments = $null

function Get-NetFirewallRule {
  [CmdletBinding()]
  param([string]$PolicyStore, [string]$Name)
  if ($Name) { return @($script:RuleStore | Where-Object { $_.Name -eq $Name }) }
  return @($script:RuleStore)
}

function Get-NetFirewallApplicationFilter {
  [CmdletBinding()]
  param([Parameter(ValueFromPipeline = $true)][object]$InputObject)
  process { [pscustomobject]@{ Program = $InputObject.Program } }
}

function Get-NetFirewallPortFilter {
  [CmdletBinding()]
  param([Parameter(ValueFromPipeline = $true)][object]$InputObject)
  process {
    [pscustomobject]@{
      Protocol = $InputObject.Protocol
      LocalPort = $InputObject.LocalPort
      RemotePort = $InputObject.RemotePort
    }
  }
}

function New-NetFirewallRule {
  [CmdletBinding()]
  param(
    [string]$PolicyStore, [string]$Name, [string]$DisplayName, [string]$Group,
    [string]$Description, [string]$Program, [string]$Direction, [string]$Protocol,
    [string]$Action, [string]$Profile, [string]$Enabled
  )
  $script:NewRuleArguments = $PSBoundParameters
  $rule = [pscustomobject]@{
    Name = $Name; Group = $Group; Direction = $Direction; Action = $Action
    Enabled = $Enabled; Profile = $Profile; Program = $Program
    Protocol = $Protocol; LocalPort = 'Any'; RemotePort = 'Any'
  }
  [void]$script:RuleStore.Add($rule)
  return $rule
}

function Remove-NetFirewallRule {
  [CmdletBinding()]
  param([object]$InputObject)
  [void]$script:RuleStore.Remove($InputObject)
}

function Assert-Check([bool]$Condition, [string]$Message) {
  if (-not $Condition) { throw $Message }
}

$created = Add-DirectUdpFirewallRule
Assert-Check ($created -eq $true) 'Default Windows setup did not create its UDP rule.'
Assert-Check ($script:RuleStore.Count -eq 1) 'Default setup should create exactly one firewall rule.'
Assert-Check ($script:NewRuleArguments.Program -eq $script:BinaryPath) 'Firewall rule is not restricted to the installed executable.'
Assert-Check ($script:NewRuleArguments.Direction -eq 'Inbound') 'Firewall rule direction is not inbound.'
Assert-Check ($script:NewRuleArguments.Protocol -eq 'UDP') 'Firewall rule is broader than UDP.'
Assert-Check ($script:NewRuleArguments.Action -eq 'Allow') 'Firewall rule does not allow the authenticated peer application.'
Assert-Check ($script:NewRuleArguments.Profile -eq 'Any') 'Firewall rule does not cover the active network profile.'
Assert-Check ($script:NewRuleArguments.PolicyStore -eq 'PersistentStore') 'Firewall rule is not scoped to local persistent policy.'
$removed = Remove-DirectUdpFirewallRule
Assert-Check ($removed -eq 1 -and $script:RuleStore.Count -eq 0) 'Uninstall cleanup did not remove the matching rule.'

$script:Setup.enableDirectUdpFirewallRule = $false
Assert-Check ((Add-DirectUdpFirewallRule) -eq $false) 'The setup-site opt-out did not disable rule creation.'
Assert-Check ($script:RuleStore.Count -eq 0) 'The setup-site opt-out still changed firewall policy.'
$script:Setup.enableDirectUdpFirewallRule = $true
$script:DisableDirectUdpFirewallRule = $true
Assert-Check ((Add-DirectUdpFirewallRule) -eq $false) 'The runtime disable switch did not disable rule creation.'
Assert-Check ($script:RuleStore.Count -eq 0) 'The runtime disable switch still changed firewall policy.'
$script:DisableDirectUdpFirewallRule = $false

$collision = [pscustomobject]@{
  Name = $script:FirewallRuleName; Group = 'unrelated'; Direction = 'Inbound'
  Action = 'Allow'; Enabled = 'True'; Profile = 'Any'; Program = $script:BinaryPath
  Protocol = 'UDP'; LocalPort = 'Any'; RemotePort = 'Any'
}
[void]$script:RuleStore.Add($collision)
$collisionRejected = $false
try { Add-DirectUdpFirewallRule | Out-Null }
catch { $collisionRejected = $_.Exception.Message -like '*already uses this instance name*' }
Assert-Check $collisionRejected 'Install must refuse an existing rule-name collision.'
Assert-Check ($script:RuleStore.Count -eq 1) 'Install changed the existing colliding firewall rule.'
$script:RuleStore.Clear()

$modified = [pscustomobject]@{
  Name = $script:FirewallRuleName; Group = $script:FirewallRuleGroup; Direction = 'Inbound'
  Action = 'Allow'; Enabled = 'True'; Profile = 'Any'; Program = 'C:\other\program.exe'
  Protocol = 'UDP'; LocalPort = 'Any'; RemotePort = 'Any'
}
[void]$script:RuleStore.Add($modified)
$modifiedRejected = $false
try { Remove-DirectUdpFirewallRule | Out-Null }
catch { $modifiedRejected = $_.Exception.Message -like '*no longer matches mini-tunnel*' }
Assert-Check $modifiedRejected 'Uninstall must refuse to remove a rule whose program filter changed.'
Assert-Check ($script:RuleStore.Count -eq 1) 'Uninstall removed a modified firewall rule.'

Write-Output 'generated Windows firewall rule tests passed'
