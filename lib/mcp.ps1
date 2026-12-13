# mcp.ps1 - configuración del servidor MCP local (mcp\FerToolkit.Mcp.ps1) para asistentes de IA.

function Get-FerMcpServerPath { Join-Path (Split-Path $PSScriptRoot -Parent) 'mcp\FerToolkit.Mcp.ps1' }

function Get-FerMcpConfig {
    <#
    .SYNOPSIS
        Muestra cómo conectar un asistente de IA (Claude Desktop, Claude Code, VS Code...) con Fer Toolkit por MCP.
    .DESCRIPTION
        El servidor MCP corre en ESTE equipo con tu sesión de Windows: la IA solo ve los resultados (anonimizados por
    defecto), nunca credenciales. Ofrece todas las funciones de Fer Toolkit: auditorías, red, Microsoft 365, lotes e
    informes, y también reparaciones, instalaciones, Windows Update, scripts, ajustes y restauración. Las que cambian
    el equipo van marcadas como destructivas (el cliente pide confirmación) y crean un punto de restauración antes.
    Con -ReadOnly el servidor solo ofrece las de lectura.
    Con -Client elige el formato: ClaudeDesktop (JSON para claude_desktop_config.json), ClaudeCode (comando claude mcp add)
    o VSCode (JSON para .vscode/mcp.json).
    .EXAMPLE
        Get-FerMcpConfig -Client ClaudeCode
    .EXAMPLE
        Get-FerMcpConfig -Client ClaudeDesktop -ReadOnly
    #>
    [CmdletBinding()]
    param([ValidateSet('ClaudeDesktop', 'ClaudeCode', 'VSCode')][string]$Client = 'ClaudeDesktop', [switch]$ReadOnly, [switch]$NoAnonymize)
    $server = Get-FerMcpServerPath
    $exe = if (Get-Command pwsh -ErrorAction SilentlyContinue) { 'pwsh' } else { 'powershell' }
    $argsList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $server)
    $envs = [ordered]@{}
    if ($ReadOnly) { $envs.FER_MCP_SOLO_LECTURA = '1' }
    if ($NoAnonymize) { $envs.FER_MCP_SIN_ANONIMIZAR = '1' }
    switch ($Client) {
        'ClaudeCode' {
            $e = ($envs.Keys | ForEach-Object { "-e $_=$($envs[$_]) " }) -join ''
            $quoted = foreach ($x in $argsList) { if ($x -match '\s') { '"' + $x + '"' } else { $x } }
            "claude mcp add fer-toolkit $e-- $exe $($quoted -join ' ')"
        }
        'VSCode' {
            $s = [ordered]@{ type = 'stdio'; command = $exe; args = $argsList }; if ($envs.Count) { $s.env = $envs }
            [ordered]@{ servers = [ordered]@{ 'fer-toolkit' = $s } } | ConvertTo-Json -Depth 5
        }
        default {
            $s = [ordered]@{ command = $exe; args = $argsList }; if ($envs.Count) { $s.env = $envs }
            [ordered]@{ mcpServers = [ordered]@{ 'fer-toolkit' = $s } } | ConvertTo-Json -Depth 5
        }
    }
}
