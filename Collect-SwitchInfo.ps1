<#
================================================================================
 ETAPA 2 - COLETA DE INFORMACOES DOS SWITCHES CISCO (100% SOMENTE LEITURA)
================================================================================
 Objetivo: conectar via SSH em cada switch vivo (descoberto na Etapa 1) e
 coletar informacoes somente-leitura via comandos 'show', salvando tudo em
 um relatorio .txt estruturado com indice executivo + mapa .html interativo.

 PRE-REQUISITOS:
  - Ter rodado a Etapa 1 (Scan-Switches.ps1) - este script le o CSV gerado.
  - ssh.exe nativo (System32\OpenSSH) - assinatura Microsoft verificada.
  - SshHelper.ps1 e SshPassHelper.cmd na mesma pasta deste script.

 RESULTADO:
  - Inventory_<PLANTA>.txt         -> inventario completo com indice executivo
  - Inventory_Summary_<PLANTA>.txt -> relatorio executivo consolidado
  - NetworkMap_<PLANTA>.html       -> mapa 2D interativo offline (PT-BR / EN)
================================================================================
#>

# ============================ CONFIGURACAO ====================================

# Nome da filial/planta - DEVE ser igual ao usado na Etapa 1
$Planta = "MATRIZ"          # <<< PREENCHER (igual ao Scan-Switches.ps1)

# Login SSH (deixe vazio ou "seu_usuario" para digitar interativamente)
$SshUser  = ""              # <<< OPCIONAL: pre-definir usuario SSH
$SshPort  = 22

# Quais switches coletar: "TODOS" usa todos com SshOk do CSV, ou informe array:
#   $IpsAlvo = @("192.168.10.2", "192.168.10.5")
$IpsAlvo = "TODOS"

# Comandos coletados de cada switch (SOMENTE LEITURA - apenas 'show ...').
$Comandos = @(
    # --- Identidade e versao ---
    "show version"
    "show inventory"
    "show boot"
    "show license all"
    "show redundancy"

    # --- VLANs e IPs ---
    "show vlan brief"
    "show vlan"
    "show interfaces status"
    "show ip interface brief"
    "show ip route"
    "show ip arp"
    "show spanning-tree root"

    # --- Portas, trunks e etherchannels ---
    "show interfaces description"
    "show interfaces trunk"
    "show interfaces switchport"
    "show etherchannel summary"
    "show lacp neighbor"
    "show port-channel summary"

    # --- Spanning Tree ---
    "show spanning-tree summary"
    "show spanning-tree detail"
    "show spanning-tree inconsistentports"
    "show spanning-tree mst configuration"

    # --- Vizinhos e topologia (CDP/LLDP) ---
    "show cdp neighbors detail"
    "show cdp traffic"
    "show lldp neighbors detail"
    "show lldp traffic"

    # --- Saude, logs e alarmes ---
    "show logging"
    "show logging last 200"
    "show environment"
    "show environment temperature"
    "show memory statistics"
    "show processes cpu sorted"
    "show processes memory sorted"
    "show interfaces counters errors"
    "show interfaces counters protocol"
    "show platform"
    "show diagnostic result"

    # --- Seguranca (somente leitura) ---
    "show ip access-lists"
    "show port-security"
    "show dot1x summary"
    "show aaa sessions"
    "show ip ssh"
    "show crypto pki certificates"

    # --- QoS ---
    "show mls qos interface"
    "show policy-map interface"
    "show class-map"
    "show policy-map"
)

# Tempo limite por comando SSH e abertura de conexao (segundos)
$TimeoutComando = 30
$TimeoutConexao = 10

# Intervalo entre dispositivos (segundos)
$DelayEntreSwitches = 1

# ============================ FIM DA CONFIGURACAO ==============================

$ErrorActionPreference = "Stop"
$PastaSaida = $PSScriptRoot

. (Join-Path $PastaSaida 'SshHelper.ps1')
$PlantaFile = ConvertTo-SafeFileName $Planta
$ArquivoTxt = Join-Path $PastaSaida "Inventory_$PlantaFile.txt"
$CsvEntrada = Join-Path $PastaSaida "Switches_Alive_$PlantaFile.csv"
$KnownHosts = Join-Path $PastaSaida "known_hosts"

if (-not (Test-Path -LiteralPath $CsvEntrada -PathType Leaf)) {
    Write-Host "ERRO: $CsvEntrada nao encontrado." -ForegroundColor Red
    Write-Host "Rode primeiro o Scan-Switches.ps1 (Etapa 1)." -ForegroundColor Yellow
    exit 1
}

if ([string]::IsNullOrWhiteSpace($SshUser) -or $SshUser.Trim() -ieq 'seu_usuario') {
    $SshUser = (Read-Host "Usuario SSH").Trim()
}
if (-not (Test-ValidSshUser $SshUser)) {
    Write-Host "ERRO: '$SshUser' nao e um usuario SSH valido." -ForegroundColor Red
    exit 1
}

# Pre-valida comandos somente-leitura
$comandosInvalidos = @($Comandos | Where-Object { -not (Test-ReadOnlyCommand $_) })
if ($comandosInvalidos.Count -gt 0) {
    Write-Host "AVISO: comandos bloqueados pela politica read-only:" -ForegroundColor Yellow
    $comandosInvalidos | ForEach-Object { Write-Host "  - $_" -ForegroundColor Yellow }
    $Comandos = @($Comandos | Where-Object { Test-ReadOnlyCommand $_ })
}
if ($Comandos.Count -eq 0) {
    Write-Host "ERRO: nenhum comando read-only valido na lista." -ForegroundColor Red
    exit 1
}

$csvTodos = @(Import-Csv -LiteralPath $CsvEntrada)
$csvFiltrado = $csvTodos
if (-not ($IpsAlvo -is [string] -and $IpsAlvo.Trim() -ieq "TODOS")) {
    $listaIps = @($IpsAlvo)
    $csvFiltrado = @($csvTodos | Where-Object { $listaIps -contains $_.Ip })
}
$alvos = @($csvFiltrado | Where-Object { $_.SshOk -eq $true -or $_.SshOk -eq "True" })

if ($alvos.Count -eq 0) {
    Write-Host "Nenhum switch com SSH OK correspondente em $CsvEntrada. Rode a Etapa 1 novamente." -ForegroundColor Red
    exit 1
}

$SshExe      = Get-SshExePath
$AskPassPath = Get-SshAskPassPath -WorkDir $PastaSaida

$secPass = Read-Host "Senha SSH de '$SshUser'" -AsSecureString
$SshPass = $null
$BSTR = [IntPtr]::Zero

try {
    $BSTR = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secPass)
    $SshPass = [Runtime.InteropServices.Marshal]::PtrToStringAuto($BSTR)
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($BSTR)
    $BSTR = [IntPtr]::Zero

    Write-Host ""
    Write-Host "=== ETAPA 2: COLETA DE INVENTARIO (READ-ONLY) - $Planta ===" -ForegroundColor Cyan
    Write-Host "Dispositivos: $($alvos.Count) | Comandos por dispositivo: $($Comandos.Count)"
    Write-Host "Arquivo de saida: $ArquivoTxt"
    Write-Host "Modo: 100% SOMENTE LEITURA (apenas comandos 'show')"
    Write-Host ""

    $inicioColeta = Get-Date
    $coletas = New-Object System.Collections.Generic.List[object]
    $secLine = '=' * 70
    $indice  = 0

    foreach ($dev in $alvos) {
        $indice++
        $ip = $dev.Ip
        Write-Host "[$indice/$($alvos.Count)] Coletando $ip ..." -ForegroundColor Yellow -NoNewline

        $swTimer = [System.Diagnostics.Stopwatch]::StartNew()
        $sbDev = New-Object System.Text.StringBuilder (1024 * 32)
        $comandosOk = 0
        $comandosFalha = 0

        foreach ($cmd in $Comandos) {
            try {
                $r = Invoke-SshCommand -Ip $ip -User $SshUser -Pass $SshPass -Port $SshPort `
                     -Command $cmd -TimeoutSec $TimeoutComando -ConnectTimeoutSec $TimeoutConexao `
                     -AskPassPath $AskPassPath -SshExe $SshExe -KnownHostsPath $KnownHosts -MaxRetries 1
                [void]$sbDev.AppendLine("")
                [void]$sbDev.AppendLine("### $cmd")
                if ($r.Output) { [void]$sbDev.AppendLine($r.Output) }
                if ($r.TimedOut) {
                    [void]$sbDev.AppendLine("[ERRO: timeout de ${TimeoutComando}s]")
                    $comandosFalha++
                } elseif ($r.ExitCode -ne 0) {
                    [void]$sbDev.AppendLine("[ERRO: falha na sessao SSH (codigo $($r.ExitCode))]")
                    $comandosFalha++
                } else {
                    $comandosOk++
                }
                [void]$sbDev.AppendLine("")
                [void]$sbDev.AppendLine($secLine)
            } catch {
                [void]$sbDev.AppendLine("")
                [void]$sbDev.AppendLine("### $cmd")
                [void]$sbDev.AppendLine("[ERRO ao executar: $($_.Exception.Message)]")
                [void]$sbDev.AppendLine("")
                [void]$sbDev.AppendLine($secLine)
                $comandosFalha++
            }
        }
        $swTimer.Stop()
        $durSeg = [int][Math]::Round($swTimer.Elapsed.TotalSeconds)

        if ($comandosFalha -gt 0) {
            Write-Host " OK ($comandosOk comandos, $comandosFalha falhas em ${durSeg}s)" -ForegroundColor Yellow
        } else {
            Write-Host " OK ($comandosOk comandos em ${durSeg}s)" -ForegroundColor Green
        }

        $coletas.Add([pscustomobject]@{
            Ip         = $ip
            Ping       = $dev.Ping
            SshOk      = $true
            Ok         = $true
            Bloco      = $sbDev.ToString()
            Erro       = ""
            ComandosOk = $comandosOk
            FalhasCmd  = $comandosFalha
            ColetadoEm = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
            DuracaoSeg = $durSeg
        })

        if ($indice -lt $alvos.Count -and $DelayEntreSwitches -gt 0) {
            Start-Sleep -Seconds $DelayEntreSwitches
        }
    }

    Write-InventoryTxtReport -FilePath $ArquivoTxt -Planta $Planta -Coletas $coletas.ToArray() `
        -ScanResults $csvTodos -RangeInfo "CSV ($CsvEntrada)" -SshPort $SshPort `
        -ComandosPorSwitch $Comandos.Count -InicioColeta $inicioColeta -FimColeta (Get-Date)

    Write-Host ""
    Write-Host "=== CONCLUIDO ===" -ForegroundColor Green
    Write-Host "Relatorio TXT: $ArquivoTxt"

    # ------------------------- GERAR HTML + RESUMO TXT (in-process) -----------
    $htmlScript = Join-Path $PastaSaida "Generate-NetworkMap.ps1"
    if (Test-Path -LiteralPath $htmlScript -PathType Leaf) {
        Write-Host ""
        Write-Host "Gerando mapa HTML e resumo executivo..." -ForegroundColor Cyan
        & $htmlScript -Planta $Planta -TxtPath $ArquivoTxt -OutputDir $PastaSaida
    }
} finally {
    if ($BSTR -ne [IntPtr]::Zero) {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($BSTR)
    }
    $SshPass = $null
    $secPass = $null
}
