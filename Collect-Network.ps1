<#
================================================================================
 COLLECT-NETWORK.PS1 - ORQUESTRADOR SOMENTE-LEITURA (TODAS AS FILIAIS, 1 LOGIN)
================================================================================
 Fluxo:
  1. Le cada subpasta de .\sites\ contendo config.ps1 (em escopo isolado)
  2. Ignora templates desabilitados ($Habilitado = $false / EXAMPLE_A)
  3. Pede usuario (ou usa $SshUserPadrao) e senha SSH UMA unica vez
  4. Para cada filial ativa:
       a) ETAPA 1 - ping + teste de login SSH em paralelo (known_hosts sem race)
       b) ETAPA 2 - coleta comandos 'show' (4 switches simultaneos)
       c) Gera Inventory_<PLANTA>.txt, Inventory_Summary_<PLANTA>.txt e
          NetworkMap_<PLANTA>.html na pasta da filial

 Garantias de seguranca e compatibilidade Windows Defender:
  - 100% Read-Only nos switches: somente 'exit' e 'show ...' validados por allowlist
  - ZERO compilacao de .exe (nao usa csc.exe nem Add-Type C#); usa somente
    ssh.exe e cmd.exe nativos com assinatura Authenticode Microsoft verificada
  - Nao altera registro, servicos, variaveis globais nem %USERPROFILE%\.ssh
  - Senha mantida apenas em memoria durante a execucao e limpa no bloco finally
================================================================================
#>

$ErrorActionPreference = "Stop"
$PastaRaiz       = $PSScriptRoot
$PastaSites      = Join-Path $PastaRaiz "sites"
$SshUserPadrao   = ""    # OPCIONAL: pre-defina o usuario aqui para digitar so a senha
$Paralelismo     = 4     # switches simultaneos na coleta e no scan SSH (1..16)
$TimeoutCmd      = 30    # segundos por comando 'show'
$TimeoutConexao  = 10    # segundos para abrir cada sessao SSH
$MaxMinPorSwitch = 20    # timeout maximo por dispositivo na coleta (min)
$MaxIpsPorFilial = 1024  # trava de seguranca contra ranges acidentalmente grandes

# -------------------- COMANDOS COLETADOS (SOMENTE SHOW) -----------------------
$ComandosPadrao = @(
    "show version", "show inventory", "show boot", "show license all", "show redundancy",
    "show vlan brief", "show vlan", "show interfaces status",
    "show ip interface brief", "show ip route", "show ip arp", "show spanning-tree root",
    "show interfaces description", "show interfaces trunk", "show interfaces switchport",
    "show etherchannel summary", "show lacp neighbor", "show port-channel summary",
    "show spanning-tree summary", "show spanning-tree detail",
    "show spanning-tree inconsistentports", "show spanning-tree mst configuration",
    "show cdp neighbors detail", "show cdp traffic",
    "show lldp neighbors detail", "show lldp traffic",
    "show logging", "show logging last 200",
    "show environment", "show environment temperature",
    "show memory statistics", "show processes cpu sorted", "show processes memory sorted",
    "show interfaces counters errors", "show interfaces counters protocol",
    "show platform", "show diagnostic result",
    "show ip access-lists", "show port-security", "show dot1x summary",
    "show aaa sessions", "show ip ssh", "show crypto pki certificates",
    "show mls qos interface", "show policy-map interface",
    "show class-map", "show policy-map"
)

# ------------------------------ FUNCOES --------------------------------------

# Carrega config.ps1 em escopo filho isolado para impedir poluicao de variaveis entre filiais
function Read-SiteConfigIsolated {
    param([Parameter(Mandatory)][string]$ConfigPath)
    return (& {
        param($__cfgPath)
        $Habilitado = $null
        $Planta     = $null
        $IpInicio   = $null
        $IpFim      = ""
        $SshPort    = 22
        $Comandos   = $null
        $IpsColetar = $null
        . $__cfgPath
        return [pscustomobject]@{
            Habilitado = $Habilitado
            Planta     = $Planta
            IpInicio   = $IpInicio
            IpFim      = $IpFim
            SshPort    = [int]$SshPort
            Comandos   = $Comandos
            IpsColetar = $IpsColetar
        }
    } $ConfigPath)
}

# Executa scriptblock em paralelo (runspace pool), preservando a ordem.
function Invoke-EmParalelo {
    param(
        [array]$Itens,
        [int]$PoolSize,
        [scriptblock]$ScriptBlock,
        [array]$ArgsExtras = @(),
        [int]$MaxSegundosPorItem = 1200
    )
    if (-not $Itens -or $Itens.Count -eq 0) { return @() }
    if ($PoolSize -lt 1) { $PoolSize = 1 }
    if ($PoolSize -gt 16) { $PoolSize = 16 }

    $pool = [runspacefactory]::CreateRunspacePool(1, $PoolSize)
    $pool.Open()
    $running = @()

    try {
        foreach ($item in $Itens) {
            $ps = [powershell]::Create()
            $ps.RunspacePool = $pool
            [void]$ps.AddScript($ScriptBlock)
            [void]$ps.AddArgument($item)
            foreach ($a in $ArgsExtras) { [void]$ps.AddArgument($a) }
            $running += [pscustomobject]@{ Pipe = $ps; Handle = $ps.BeginInvoke(); Item = $item }
        }

        $deadlines = @{}
        foreach ($r in $running) { $deadlines[$r.Pipe] = (Get-Date).AddSeconds($MaxSegundosPorItem) }
        do {
            $pendentes = $false
            foreach ($r in $running) {
                if ($r.Pipe.InvocationStateInfo.State -eq 'Running' -and (Get-Date) -gt $deadlines[$r.Pipe]) {
                    Write-Warning "Timeout de ${MaxSegundosPorItem}s em '$($r.Item)' - interrompendo."
                    try { $r.Pipe.Stop() } catch {}
                }
                if ($r.Pipe.InvocationStateInfo.State -eq 'Running') { $pendentes = $true }
            }
            if ($pendentes) { Start-Sleep -Milliseconds 350 }
        } while ($pendentes)

        $resultados = foreach ($r in $running) {
            try {
                $saida = $r.Pipe.EndInvoke($r.Handle)
                foreach ($s in @($saida)) { if ($null -ne $s) { $s } }
            } catch {
                Write-Warning "Runspace falhou para '$($r.Item)': $($_.Exception.Message)"
                [pscustomobject]@{
                    Ip=$r.Item; Ping="ERRO"; SshOk=$false; SshDetalhe="runspace error: $($_.Exception.Message)"
                    TempKh=""; Timestamp=(Get-Date -Format "yyyy-MM-dd HH:mm:ss")
                    Ok=$false; Bloco=""; Erro=$_.Exception.Message; ComandosOk=0; FalhasCmd=1
                    ColetadoEm=(Get-Date -Format "yyyy-MM-dd HH:mm:ss"); DuracaoSeg=0
                }
            } finally {
                $r.Pipe.Dispose()
            }
        }
        return $resultados
    } finally {
        $pool.Close()
        $pool.Dispose()
    }
}

# Scriptblock por runspace: ping + teste de login SSH (comando 'exit', sem race em known_hosts)
$ScriptScan = {
    param($Ip, $User, $Pass, $Port, $SshTimeout, $Lib, $AskPassPath, $SshExe, $SiteDir, $BaseKnownHosts)
    . (Join-Path $Lib 'SshHelper.ps1')
    $tsNow = Get-Date -Format "yyyy-MM-dd HH:mm:ss"

    if (-not (Test-ValidIpv4 $Ip)) {
        return [pscustomobject]@{ Ip=$Ip; Ping="ERRO"; SshOk=$false; SshDetalhe="IPv4 invalido"; TempKh=""; Timestamp=$tsNow }
    }

    $ping = $false
    try { $ping = [bool](Test-Connection -ComputerName $Ip -Count 1 -Quiet -ErrorAction Stop) }
    catch { $ping = [bool](& "$env:WINDIR\System32\PING.EXE" -n 1 -w 500 $Ip | Select-String -Pattern "TTL=") }
    if (-not $ping) {
        return [pscustomobject]@{ Ip=$Ip; Ping="FAIL"; SshOk=$false; SshDetalhe="sem resposta ICMP"; TempKh=""; Timestamp=$tsNow }
    }

    # Usa known_hosts temporario por IP no scan paralelo para evitar disputa de escrita concorrente
    $tempKh = Join-Path $SiteDir ("known_hosts." + ($Ip -replace '[^0-9]', '_') + ".tmp")
    if (Test-Path -LiteralPath $BaseKnownHosts -PathType Leaf) {
        Copy-Item -LiteralPath $BaseKnownHosts -Destination $tempKh -Force -ErrorAction SilentlyContinue
    }
    try {
        $r = Invoke-SshCommand -Ip $Ip -User $User -Pass $Pass -Port $Port `
             -Command 'exit' -TimeoutSec $SshTimeout -ConnectTimeoutSec $SshTimeout `
             -AskPassPath $AskPassPath -SshExe $SshExe -KnownHostsPath $tempKh -MaxRetries 0
        if ($r.ExitCode -eq 0) {
            return [pscustomobject]@{ Ip=$Ip; Ping="OK"; SshOk=$true; SshDetalhe="login OK"; TempKh=$tempKh; Timestamp=$tsNow }
        }
        Remove-Item -LiteralPath $tempKh -Force -ErrorAction SilentlyContinue
        $det = if ($r.TimedOut) { "timeout SSH (${SshTimeout}s)" } else { "ssh exit $($r.ExitCode): $($r.Output.Trim())" }
        return [pscustomobject]@{ Ip=$Ip; Ping="OK"; SshOk=$false; SshDetalhe=$det; TempKh=""; Timestamp=$tsNow }
    } catch {
        Remove-Item -LiteralPath $tempKh -Force -ErrorAction SilentlyContinue
        return [pscustomobject]@{ Ip=$Ip; Ping="OK"; SshOk=$false; SshDetalhe=$_.Exception.Message; TempKh=""; Timestamp=$tsNow }
    }
}

# Scriptblock por runspace: coleta todos os 'show' de 1 switch
$ScriptColeta = {
    param($Ip, $User, $Pass, $Port, $Comandos, $TimeoutCmd, $ConnTimeout, $Lib, $AskPassPath, $SshExe, $KnownHostsPath)
    . (Join-Path $Lib 'SshHelper.ps1')

    $swTimer = [System.Diagnostics.Stopwatch]::StartNew()
    $sbDev = New-Object System.Text.StringBuilder (1024 * 32)
    $secLine = '=' * 70
    $comandosOk = 0
    $falhasCmd  = 0

    foreach ($cmd in $Comandos) {
        if (-not (Test-ReadOnlyCommand $cmd)) {
            [void]$sbDev.AppendLine("")
            [void]$sbDev.AppendLine("### $cmd")
            [void]$sbDev.AppendLine("[BLOQUEADO pela politica read-only]")
            [void]$sbDev.AppendLine("")
            [void]$sbDev.AppendLine($secLine)
            $falhasCmd++
            continue
        }
        try {
            $r = Invoke-SshCommand -Ip $Ip -User $User -Pass $Pass -Port $Port `
                 -Command $cmd -TimeoutSec $TimeoutCmd -ConnectTimeoutSec $ConnTimeout `
                 -AskPassPath $AskPassPath -SshExe $SshExe -KnownHostsPath $KnownHostsPath -MaxRetries 1
            [void]$sbDev.AppendLine("")
            [void]$sbDev.AppendLine("### $cmd")
            if ($r.Output) { [void]$sbDev.AppendLine($r.Output) }
            if ($r.TimedOut) {
                [void]$sbDev.AppendLine("[ERRO: timeout de ${TimeoutCmd}s]")
                $falhasCmd++
            } elseif ($r.ExitCode -ne 0) {
                [void]$sbDev.AppendLine("[ERRO: falha na sessao SSH (codigo $($r.ExitCode))]")
                $falhasCmd++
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
            $falhasCmd++
        }
    }
    $swTimer.Stop()
    return [pscustomobject]@{
        Ip         = $Ip
        Ping       = "OK"
        SshOk      = $true
        Ok         = $true
        Bloco      = $sbDev.ToString()
        Erro       = ""
        ComandosOk = $comandosOk
        FalhasCmd  = $falhasCmd
        ColetadoEm = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
        DuracaoSeg = [int][Math]::Round($swTimer.Elapsed.TotalSeconds)
    }
}

# ------------------------------ PRE-REQUISITOS --------------------------------

$SshHelper     = Join-Path $PastaRaiz 'SshHelper.ps1'
$AskPassHelper = Join-Path $PastaRaiz 'SshPassHelper.cmd'
if (-not (Test-Path -LiteralPath $SshHelper -PathType Leaf) -or -not (Test-Path -LiteralPath $AskPassHelper -PathType Leaf)) {
    Write-Host "ERRO: SshHelper.ps1 e SshPassHelper.cmd sao obrigatorios na raiz do projeto." -ForegroundColor Red
    exit 1
}
. $SshHelper
$SshExe      = Get-SshExePath
$AskPassPath = Get-SshAskPassPath -WorkDir $PastaRaiz
Write-Host "ssh.exe : $SshExe (assinatura Microsoft verificada)" -ForegroundColor DarkGray
Write-Host "askpass : $AskPassPath (integridade verificada, sem .exe compilado)" -ForegroundColor DarkGray

if (-not (Test-Path -LiteralPath $PastaSites -PathType Container)) {
    Write-Host "ERRO: pasta '$PastaSites' nao encontrada." -ForegroundColor Red
    Write-Host "Crie-a e coloque uma subpasta por filial, cada uma com um config.ps1" -ForegroundColor Yellow
    exit 1
}

$todasPastas = @(Get-ChildItem -LiteralPath $PastaSites -Directory |
    Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName "config.ps1") -PathType Leaf })

$filiaisAtivas = New-Object System.Collections.Generic.List[object]
foreach ($fp in $todasPastas) {
    try {
        $cfg = Read-SiteConfigIsolated -ConfigPath (Join-Path $fp.FullName "config.ps1")
        $isTemplateDisabled = ($cfg.Habilitado -eq $false) -or ($cfg.Planta -eq 'EXAMPLE_A' -and $cfg.Habilitado -ne $true)
        if ($isTemplateDisabled) {
            Write-Host "Info: ignorando pasta modelo '$($fp.Name)' (`$Habilitado = `$false)." -ForegroundColor DarkGray
            continue
        }
        $filiaisAtivas.Add([pscustomobject]@{ Folder = $fp; Config = $cfg })
    } catch {
        Write-Host "AVISO: erro ao ler config.ps1 de '$($fp.Name)': $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

if ($filiaisAtivas.Count -eq 0) {
    Write-Host ""
    Write-Host "Nenhuma filial ativa encontrada em '$PastaSites'." -ForegroundColor Yellow
    Write-Host "Como configurar:" -ForegroundColor Cyan
    Write-Host "  1. Copie 'sites\EXAMPLE_A' para 'sites\SUA_FILIAL'"
    Write-Host "  2. Edite 'sites\SUA_FILIAL\config.ps1' com `$Habilitado = `$true, `$Planta, `$IpInicio e `$IpFim"
    exit 1
}

# ------------------------------ LOGIN (1x) ------------------------------------

Write-Host ""
Write-Host "=== COLETOR DE REDE SOMENTE-LEITURA - $($filiaisAtivas.Count) filial(is) ===" -ForegroundColor Cyan
Write-Host "Filiais    : $(($filiaisAtivas | ForEach-Object { $_.Folder.Name }) -join ', ')"
Write-Host "Paralelismo: $Paralelismo switches simultaneos"
Write-Host "Modo       : 100% SOMENTE LEITURA (apenas comandos 'show')"
Write-Host ""

$SshUser = if ($SshUserPadrao) { $SshUserPadrao.Trim() } else { (Read-Host "Usuario SSH").Trim() }
if (-not (Test-ValidSshUser $SshUser)) {
    Write-Host "ERRO: usuario SSH invalido." -ForegroundColor Red
    exit 1
}

$secPass = Read-Host "Senha SSH de '$SshUser'" -AsSecureString
$SshPass = $null
$BSTR = [IntPtr]::Zero

try {
    $BSTR = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secPass)
    $SshPass = [Runtime.InteropServices.Marshal]::PtrToStringAuto($BSTR)
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($BSTR)
    $BSTR = [IntPtr]::Zero

    # ------------------------------ LOOP DAS FILIAIS --------------------------
    foreach ($entry in $filiaisAtivas) {
        $filial = $entry.Folder
        $cfg    = $entry.Config

        try {
            $Planta     = $cfg.Planta
            $IpInicio   = $cfg.IpInicio
            $IpFim      = $cfg.IpFim
            $SshPort    = if ($cfg.SshPort -gt 0) { $cfg.SshPort } else { 22 }
            $Comandos   = if ($cfg.Comandos) { @($cfg.Comandos) } else { $ComandosPadrao }
            $IpsColetar = $cfg.IpsColetar

            if (-not $Planta -or -not $IpInicio) {
                Write-Host "AVISO: $($filial.Name) - config.ps1 incompleto (`$Planta/`$IpInicio obrigatorios), pulando." -ForegroundColor Yellow
                continue
            }
            $PlantaFile = ConvertTo-SafeFileName $Planta

            # Valida lista de comandos antes de conectar em qualquer switch
            $comandosInvalidos = @($Comandos | Where-Object { -not (Test-ReadOnlyCommand $_) })
            if ($comandosInvalidos.Count -gt 0) {
                Write-Host "AVISO: comandos bloqueados pela politica read-only em $($filial.Name):" -ForegroundColor Yellow
                $comandosInvalidos | ForEach-Object { Write-Host "  - $_" -ForegroundColor Yellow }
                $Comandos = @($Comandos | Where-Object { Test-ReadOnlyCommand $_ })
            }
            if ($Comandos.Count -eq 0) {
                Write-Host "AVISO: $($filial.Name) - nenhum comando read-only valido, pulando." -ForegroundColor Yellow
                continue
            }

            Write-Host ""
            Write-Host "############################################################" -ForegroundColor Magenta
            Write-Host "# FILIAL: $($filial.Name)  (Planta: $Planta)" -ForegroundColor Magenta
            Write-Host "############################################################" -ForegroundColor Magenta

            $inicioFilial = Get-Date
            $ips = ConvertFrom-IpRange -Inicio $IpInicio -Fim $IpFim -MaxIps $MaxIpsPorFilial
            $knownHosts = Join-Path $filial.FullName "known_hosts"
            $rangeLabel = if ($IpFim) { "$IpInicio -> $IpFim ($($ips.Count) IPs)" } else { "$IpInicio ($($ips.Count) IPs)" }
            Write-Host "Range: $rangeLabel | Porta SSH: $SshPort"
            Write-Host "known_hosts local: $knownHosts"

            # ---------------- ETAPA 1: SCAN (paralelo) ----------------
            Write-Host "`n[ETAPA 1] Testando ping + login SSH ($Paralelismo por vez)..." -ForegroundColor Cyan
            $scanArgs = @($SshUser, $SshPass, $SshPort, $TimeoutConexao, $PastaRaiz, $AskPassPath, $SshExe, $filial.FullName, $knownHosts)
            $scanRaw = @(Invoke-EmParalelo -Itens $ips -PoolSize $Paralelismo `
                -ScriptBlock $ScriptScan -ArgsExtras $scanArgs -MaxSegundosPorItem ([Math]::Max(30, $TimeoutConexao * 3)))

            # Consolida chaves SSH novas sem disputa de escrita entre processos paralelos
            $tempKhs = @($scanRaw | ForEach-Object { $_.TempKh } | Where-Object { $_ })
            Merge-KnownHostsTempFiles -TargetPath $knownHosts -TempFiles $tempKhs

            $scan = @($scanRaw | Select-Object Ip, Ping, SshOk, SshDetalhe, Timestamp)
            $csvPath = Join-Path $filial.FullName "Switches_Alive_$PlantaFile.csv"
            $scan | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8

            $vivos = @($scan | Where-Object { $_.Ping -eq "OK" })
            $sshOk = @($scan | Where-Object { $_.SshOk -eq $true })
            Write-Host "  IPs testados: $($ips.Count) | ping OK: $($vivos.Count) | SSH OK: $($sshOk.Count)"

            if ($sshOk.Count -eq 0) {
                Write-Host "  Nenhum switch com SSH OK nesta filial. Pulando coleta." -ForegroundColor Red
                continue
            }

            # ---------------- ETAPA 2: COLETA (4 por vez) ----------------
            $alvos = @($sshOk | ForEach-Object { $_.Ip })
            if ($IpsColetar) { $alvos = @($alvos | Where-Object { @($IpsColetar) -contains $_ }) }
            if ($alvos.Count -eq 0) {
                Write-Host "  Nenhum IP de `$IpsColetar respondeu SSH OK. Pulando coleta." -ForegroundColor Yellow
                continue
            }

            Write-Host "`n[ETAPA 2] Coletando $($alvos.Count) dispositivo(s), $Paralelismo por vez..." -ForegroundColor Cyan

            $coletaArgs = @($SshUser, $SshPass, $SshPort, $Comandos, $TimeoutCmd, $TimeoutConexao, $PastaRaiz, $AskPassPath, $SshExe, $knownHosts)
            $coletas = @(Invoke-EmParalelo -Itens $alvos -PoolSize $Paralelismo `
                -ScriptBlock $ScriptColeta -ArgsExtras $coletaArgs -MaxSegundosPorItem ($MaxMinPorSwitch * 60))

            $idx = 0
            foreach ($c in $coletas) {
                $idx++
                if ($c.Ok) {
                    if ($c.FalhasCmd -gt 0) {
                        Write-Host "  [$idx/$($coletas.Count)] $($c.Ip) OK ($($c.ComandosOk) cmds OK, $($c.FalhasCmd) com falha/timeout em $($c.DuracaoSeg)s)" -ForegroundColor Yellow
                    } else {
                        Write-Host "  [$idx/$($coletas.Count)] $($c.Ip) OK ($($c.ComandosOk) cmds em $($c.DuracaoSeg)s)" -ForegroundColor Green
                    }
                } else {
                    Write-Host "  [$idx/$($coletas.Count)] $($c.Ip) FALHOU: $($c.Erro)" -ForegroundColor Red
                }
            }

            $txtPath = Join-Path $filial.FullName "Inventory_$PlantaFile.txt"
            Write-InventoryTxtReport -FilePath $txtPath -Planta $Planta -Coletas $coletas `
                -ScanResults $scan -RangeInfo $rangeLabel -SshPort $SshPort `
                -ComandosPorSwitch $Comandos.Count -InicioColeta $inicioFilial -FimColeta (Get-Date)
            Write-Host "  Relatorio TXT: $txtPath" -ForegroundColor Green

            # ---------------- ETAPA 3: HTML + RESUMO TXT (in-process) ----------------
            $htmlScript = Join-Path $PastaRaiz "Generate-NetworkMap.ps1"
            if (Test-Path -LiteralPath $htmlScript -PathType Leaf) {
                & $htmlScript -Planta $Planta -TxtPath $txtPath -OutputDir $filial.FullName
            }
        } catch {
            Write-Host "ERRO ao processar filial '$($filial.Name)': $($_.Exception.Message)" -ForegroundColor Red
        }
    }

    Write-Host ""
    Write-Host "=== TODAS AS FILIAIS PROCESSADAS ===" -ForegroundColor Green
} finally {
    if ($BSTR -ne [IntPtr]::Zero) {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($BSTR)
    }
    $SshPass = $null
    $secPass = $null
    Write-Host "Credencial em memoria descartada." -ForegroundColor Cyan
}
