#Requires -Version 5.1
<#
  bt-etw.ps1 — трассировка Bluetooth-стека Windows через ETW.

  Что даёт: события драйверов и стека (подключения, HCI-команды, ошибки,
  энергосостояния). НЕ даёт: содержимое A2DP-аудио и AVRCP-команд — их
  Windows в ETW не публикует, для них нужен HCI-сниффер (nRF52/Ubertooth).

  Команды:
    .\bt-etw.ps1 list
    .\bt-etw.ps1 start            # нужен запуск от администратора
    .\bt-etw.ps1 stop
    .\bt-etw.ps1 export

  Файлы рядом со скриптом: bt-etw.etl, bt-etw.csv
#>
[CmdletBinding()]
param(
    [ValidateSet('list', 'start', 'stop', 'export')]
    [string]$Action = 'list',
    [string]$Out = '',
    [int]$MaxProviders = 25
)

$ErrorActionPreference = 'Stop'
$Session = 'BTStack'

if (-not $Out) {
    $base = Split-Path -Parent $MyInvocation.MyCommand.Path
    if (-not $base) { $base = (Get-Location).Path }
    $Out = Join-Path $base 'bt-etw.etl'
}

function Get-BtProviders {
    $raw = & logman query providers 2>$null
    $result = @()
    foreach ($line in $raw) {
        if ($line -notmatch 'Bluetooth|BTH|Bth') { continue }
        if ($line -match '^\s*Provider') { continue }
        $m = [regex]::Match($line, '\{[0-9A-Fa-f\-]{36}\}')
        if (-not $m.Success) { continue }
        $guid = $m.Value
        $name = $line.Substring(0, $m.Index).Trim()
        $result += [pscustomobject]@{ Name = $name; Guid = $guid }
    }
    return $result
}

switch ($Action) {
    'list' {
        $providers = Get-BtProviders
        if (-not $providers.Count) {
            Write-Host 'Bluetooth-провайдеры ETW не найдены.' -ForegroundColor Yellow
            break
        }
        Write-Host ('Найдено провайдеров: ' + $providers.Count) -ForegroundColor Cyan
        $providers | Format-Table -AutoSize
    }

    'start' {
        $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if (-not $isAdmin) {
            Write-Host 'Нужны права администратора: ETW-сессию может создать только админ.' -ForegroundColor Red
            break
        }
        $providers = Get-BtProviders
        if (-not $providers.Count) {
            Write-Host 'Bluetooth-провайдеры не найдены.' -ForegroundColor Yellow
            break
        }
        & logman stop $Session -ets 2>$null | Out-Null
        $args = @('start', $Session, '-o', $Out, '-ets')
        foreach ($p in ($providers | Select-Object -First $MaxProviders)) {
            $args += '-p'
            $args += $p.Guid
        }
        & logman @args
        Write-Host ('Трассировка запущена -> ' + $Out) -ForegroundColor Green
        Write-Host 'Подключай/отключай устройства, затем выполни: .\bt-etw.ps1 stop' -ForegroundColor DarkGray
    }

    'stop' {
        & logman stop $Session -ets
        Write-Host ('Трассировка остановлена. Файл: ' + $Out) -ForegroundColor Green
    }

    'export' {
        if (-not (Test-Path -LiteralPath $Out)) {
            Write-Host ('Нет файла ' + $Out) -ForegroundColor Red
            break
        }
        $csv = [System.IO.Path]::ChangeExtension($Out, '.csv')
        & tracerpt $Out -o $csv -of CSV -y
        Write-Host ('Экспортировано: ' + $csv) -ForegroundColor Green
    }
}

