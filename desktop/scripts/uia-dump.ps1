# Dump the UI Automation tree of the top-level window whose title is
# $Title (what NVDA and Narrator read), one line per element:
# depth, control type, name. Used by desktop-weight.yml to check that the popover's ask
# rows and buttons are announced.
param([string]$Title = "tunlion", [int]$MaxDepth = 12)
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$root = [System.Windows.Automation.AutomationElement]::RootElement
$cond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, $Title)
$win = $null
for ($i = 0; $i -lt 50 -and -not $win; $i++) {
    $win = $root.FindFirst([System.Windows.Automation.TreeScope]::Children, $cond)
    if (-not $win) { Start-Sleep -Milliseconds 200 }
}
if (-not $win) { Write-Output "no window titled $Title"; exit 1 }
$walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
function Walk($el, $d) {
    if ($d -gt $MaxDepth) { return }
    $c = $el.Current
    $val = ""
    try {
        $vp = $el.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
        if ($vp) { $val = " value=" + $vp.Current.Value }
    } catch {}
    Write-Output (("  " * $d) + $c.ControlType.ProgrammaticName.Replace("ControlType.", "") + " '" + $c.Name + "'" + $val)
    $ch = $walker.GetFirstChild($el)
    while ($ch) { Walk $ch ($d + 1); $ch = $walker.GetNextSibling($ch) }
}
Walk $win 0
