# Fer Toolkit en un RMM (modo desatendido)

`FerToolkit-RMM.ps1` audita el equipo **sin preguntar nada**, en **solo lectura**, imprime un JSON y termina con un
código que el RMM usa para alertar:

| Código | Significado |
|---|---|
| 0 | Sin hallazgos de la gravedad indicada en `-FailOn` |
| 1 | Hay hallazgos de esa gravedad o superior → **alerta / ticket** |
| 2 | Algún módulo falló o no se pudo copiar el informe |
| 3 | No se pudo auditar (descarga, hash, módulo) |

Perfiles (`-Preset`): `rapida` (≈20 s: sistema, configuraciones, inventario), `seguridad` (por defecto: + CIS,
persistencia, eventos, procesos) y `completa` (todo salvo Active Directory).

## Seguridad del script

- Descarga una **versión fija** (`-Version`) de las Releases de GitHub y **verifica su SHA256** (`-Sha256`, el valor del
  archivo `.sha256` de la release) antes de ejecutar nada. Si no coincide, sale con código 3.
- No guarda credenciales. Como SYSTEM, los informes quedan en `C:\ProgramData\FerToolkit\Informes`.
- `-CopyTo \\servidor\recurso` copia la carpeta del informe a un recurso central (la cuenta del equipo, `EQUIPO$`,
  necesita permiso de escritura en ese recurso).
- Si Fer Toolkit ya está instalado en el equipo, usa `-UseInstalled` en vez de `-Version`/`-Sha256`.

## NinjaOne

1. Administración → Biblioteca → Automatización → **Agregar script** → lenguaje PowerShell, ejecutar como **System**.
2. Pega el contenido de `FerToolkit-RMM.ps1`.
3. Parámetros del script: `-Version 1.2.0 -Sha256 <hash> -Preset seguridad -FailOn Alta -Client "{{org.name}}"`.
4. Programa la ejecución en una política (por ejemplo, semanal) y crea una condición **Resultado del script = código distinto de 0** → alerta.

## Tactical RMM

1. Settings → Script Manager → **New script**, tipo PowerShell, pega el script.
2. Script arguments: `-Version 1.2.0 -Sha256 <hash> -Preset seguridad -FailOn Alta`.
3. Automation Manager → política → **Add Task** con el script, o úsalo como **Script Check**: Tactical marca el check
   en error cuando el código de salida no es 0 (en *Informational return codes* puedes poner `2`).

## Datto RMM

1. Componentes → **Crear componente** → categoría *Monitor* o *Script*, PowerShell, pega el script.
2. Variables de componente: `Version`, `Sha256`, `Preset`, `FailOn` y en el script cambia el final por
   `Invoke-FerRmmAudit -Preset $env:Preset -FailOn $env:FailOn` si prefieres variables de entorno.
3. Datto toma el código de salida distinto de 0 como fallo del job; la salida JSON queda en el *StdOut* del job.

## Microsoft Intune

- **Remediations** (Proactive remediations): usa el script como *script de detección*. Código 1 = «con problemas».
  Ejecutar como sistema: Sí; ejecutar en PowerShell de 64 bits: Sí. La salida (JSON) aparece en la columna de salida
  de detección (Intune recorta a 2048 caracteres: usa `-Preset rapida`).
- **Platform scripts**: sirve para una ejecución única; no muestra el código de salida de forma cómoda.

## Tarea programada (sin RMM)

```powershell
$a = New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\FerToolkit\FerToolkit-RMM.ps1 -UseInstalled -Preset seguridad -CopyTo \\nas\fer'
$t = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Monday -At 7am
Register-ScheduledTask -TaskName 'Fer Toolkit - auditoría semanal' -Action $a -Trigger $t -User SYSTEM -RunLevel Highest
```

## Probarlo a mano

```powershell
Invoke-FerRmmAudit -Preset rapida -NoExit | ConvertTo-Json -Depth 4
```
