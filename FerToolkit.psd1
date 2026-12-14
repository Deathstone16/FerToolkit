@{
    RootModule           = 'FerToolkit.psm1'
    ModuleVersion        = '1.2.0'
    GUID                 = 'b7d1f0a2-5a3e-4c58-9b0e-6f2d4c1e7a11'
    Author               = 'Fer Toolkit'
    CompanyName          = 'Fer Toolkit'
    Copyright            = '(c) Fer Toolkit.'
    Description          = 'Auditoria de solo lectura y ejecucion remota (WinRM/SSH) para soporte tecnico de Windows: menu numerado, informes por equipo con historial y comparacion, reparaciones con punto de restauracion, inventario y CIS, Microsoft 365, modo RMM y servidor MCP.'
    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    FunctionsToExport    = @('Start-FerToolkit', 'Invoke-FerAudit', 'Invoke-FerAuditBatch', 'Invoke-FerExec', 'Compare-FerAudit', 'Get-FerHistory',
        'Get-FerRecipe', 'Get-FerADComputer', 'Test-FerTarget', 'Update-FerTools', 'Get-FerTweak', 'Get-FerBundle',
        'Get-FerScriptLibrary', 'Invoke-FerStackAnalysis', 'Invoke-FerNetScan', 'Invoke-FerTrafficCapture', 'Invoke-FerTrafficAnalysis', 'Get-FerNetTools',
        'Install-FerNetTools', 'Invoke-FerQuickCheck', 'Get-FerVulnIntel', 'Set-FerBrand', 'Get-FerBrand', 'Invoke-FerM365Audit',
        'Connect-FerM365', 'Install-FerM365Tools', 'Invoke-FerRmmAudit', 'Get-FerMcpConfig', 'Invoke-FerNetMap', 'Get-FerNetConfig',
        'Invoke-FerNetDiag')
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @('fer')
    PrivateData          = @{
        PSData = @{
            Tags       = @('Windows', 'Audit', 'WinRM', 'Helpdesk', 'Sysadmin', 'Security', 'Nmap', 'Wireshark', 'Network', 'CIS', 'MITRE', 'Inventory', 'Microsoft365', 'EntraID', 'RMM', 'MCP')
            ProjectUri = 'https://github.com/Deathstone16/FerToolkit'
        }
    }
}
