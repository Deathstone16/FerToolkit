# Fer Toolkit - auditoría y ejecución remota para soporte técnico (Windows PowerShell 5.1+; SSH requiere PowerShell 7+).
# Modo AUDITORÍA: solo lectura. Modo EJECUTAR: cambia el equipo (siempre con punto de restauración antes).
#
# Estructura (por capas; cada archivo tiene una única responsabilidad):
#   lib\core.ps1        conexión, ejecución remota, carpeta temporal, contexto de trabajo y recolectores
#   lib\storage.ps1     dónde se guarda cada cosa: informes por equipo, historial, configuración, herramientas
#   lib\reports.ps1     informes HTML / CSV / JSON / resumen / resumen anonimizado para IA
#   lib\virustotal.ps1  consultas de hashes a VirusTotal
#   lib\tools.ps1       herramientas externas verificadas (Autoruns, Hayabusa)
#   lib\forensic.ps1    recolección forense nativa
#   lib\compare.ps1     comparar dos auditorías
#   lib\audit.ps1       comando de auditoría
#   lib\systemtask.ps1  ejecutar como SYSTEM con una tarea temporal
#   lib\actions.ps1     recetas, winget, Windows Update, PSADT, puntos de restauración
#   lib\exec.ps1        comando de ejecución (patrón Estrategia sobre las acciones)
#   lib\batch.ps1       auditar varios equipos en paralelo
#   lib\netmap.ps1      mapa de la red de un equipo: IP, dispositivos, topología; ping, traza, puertos y DNS desde ese equipo
#   lib\netscan.ps1     análisis de red de cualquier dispositivo con IP (Nmap) y de tráfico (Wireshark/tshark, pktmon)
#   lib\menu.ps1        menú interactivo numerado
#   collectors\*.ps1    código que corre EN el equipo auditado (solo lectura)

Set-StrictMode -Off
$script:Root = $PSScriptRoot
$script:LogFile = $null
$script:TestSessionFactory = $null   # solo para pruebas automáticas: crea la sesión "remota" (ver tests\)

# Registro de recolectores (orden = orden de ejecución). Para añadir uno: crear collectors\<id>.ps1 y registrarlo aquí.
$script:Collectors = [ordered]@{
    system       = @{ File = 'system.ps1';       Title = 'Sistema y estado general' }
    inventory    = @{ File = 'inventory.ps1';    Title = 'Inventario y licencias' }
    processes    = @{ File = 'processes.ps1';    Title = 'Procesos en ejecución' }
    persistence  = @{ File = 'persistence.ps1';  Title = 'Persistencia (arranque, tareas, servicios, WMI)' }
    network      = @{ File = 'network.ps1';      Title = 'Red actual' }
    connectivity = @{ File = 'connectivity.ps1'; Title = 'Conectividad a lo largo del tiempo' }
    downloads    = @{ File = 'downloads.ps1';    Title = 'Descargas' }
    drivers      = @{ File = 'drivers.ps1';      Title = 'Drivers' }
    vpn          = @{ File = 'vpn.ps1';          Title = 'VPN y configuración' }
    security     = @{ File = 'security.ps1';     Title = 'Eventos de seguridad' }
    health       = @{ File = 'health.ps1';       Title = 'Salud del hardware' }
    hardening    = @{ File = 'hardening.ps1';    Title = 'Configuraciones peligrosas' }
    compliance   = @{ File = 'compliance.ps1';   Title = 'Cumplimiento (línea base CIS)' }
    ad           = @{ File = 'ad.ps1';           Title = 'Active Directory' }
}
$script:CollectorOrder = @($script:Collectors.Keys)

foreach ($f in 'core', 'storage', 'catalog', 'scoring', 'reports', 'brand', 'quickcheck', 'virustotal', 'vulnintel', 'tools', 'forensic', 'compare', 'audit', 'systemtask', 'actions', 'tweaks', 'library', 'exec', 'stacking', 'batch', 'netscan', 'netmap', 'm365', 'rmm', 'mcp', 'menu') {
    . (Join-Path $PSScriptRoot "lib\$f.ps1")
}

Set-Alias -Name fer -Value Start-FerToolkit
Export-ModuleMember -Alias fer -Function @(
    'Start-FerToolkit', 'Invoke-FerAudit', 'Invoke-FerAuditBatch', 'Invoke-FerExec', 'Compare-FerAudit', 'Get-FerHistory',
    'Get-FerRecipe', 'Get-FerADComputer', 'Test-FerTarget', 'Update-FerTools', 'Get-FerTweak', 'Get-FerBundle',
    'Get-FerScriptLibrary', 'Invoke-FerStackAnalysis', 'Invoke-FerNetScan', 'Invoke-FerTrafficCapture', 'Invoke-FerTrafficAnalysis', 'Get-FerNetTools',
    'Install-FerNetTools', 'Invoke-FerQuickCheck', 'Get-FerVulnIntel', 'Set-FerBrand', 'Get-FerBrand', 'Invoke-FerM365Audit',
    'Connect-FerM365', 'Install-FerM365Tools', 'Invoke-FerRmmAudit', 'Get-FerMcpConfig', 'Invoke-FerNetMap', 'Get-FerNetConfig',
    'Invoke-FerNetDiag'
)
