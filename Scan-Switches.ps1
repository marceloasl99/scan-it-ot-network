<#
================================================================================
 ETAPA 1 - SCAN DE SWITCHES CISCO (PING + LOGIN SSH - SOMENTE LEITURA)
================================================================================
 Objetivo: varrer um range de IPs IPv4 (ou CIDR), descobrir quais estao vivos e
 testar se o login SSH funciona com usuario + senha (comando 'exit', read-only).

 PRE-REQUISITOS:
  - Windows Server 2025 (ou Windows 10/11) com PowerShell 5.1+
  - ssh.exe nativo (System32\OpenSSH) - assinatura Microsoft verificada
  - SshHelper.ps1 e SshPassHelper.cmd na mesma pasta deste script

 RESULTADO:
  - Switches_Alive_<PLANTA>.csv -> usado pela Etapa 2 (Collect-SwitchInfo.ps1)
  - known_hosts local na pasta do projeto (NAO altera ~/.ssh/known_hosts)
================================================================================
#>

# ============================ CONFIGURACAO ====================================

# Nome da filial/planta - usado no nome dos arquivos gerados
$Planta    = "MATRIZ"          # <<< PREENCHER

# Range IPv4 dos switches Cisco a varrer (ou CIDR em $IpInicio com $IpFim = "")
$IpInicio  = "192.168.10.1"    # <<< PREENCHER (primeiro IP ou ex: "192.168.10.0/24")
$IpFim     = "192.168.10.50"   # <<< PREENCHER (ultimo IP)

# Login SSH (deixe vazio ou "seu_usuario" para digitar interativamente na execucao)
$SshUser   = ""                # <<< OPCIONAL: pre-definir usuario SSH
$SshPort   = 22

# Parametros do scan
$TimeoutPingMs  = 500          # timeout de cada ping em ms (fallback ping.exe)
$TimeoutSshSeg  = 10           # timeout de conexao SSH em segundos
$MaxIpsPorScan  = 1024         # trava de seguranca contra ranges muito grandes

# ============================ FIM DA CONFIGURACAO ==============================

$ErrorActionPreference = "Stop"
$PastaSaida = $PSScriptRoot

. (Join-Path $PastaSaida 'SshHelper.ps1')
$PlantaFile  = ConvertTo-SafeFileName $Planta
$ArquivoCsv  = Join-Path $PastaSaida "Switches_Alive_$PlantaFile.csv"
$KnownHosts  = Join-Path $PastaSaida "known_hosts"

if ([string]::IsNullOrWhiteSpace($SshUser) -or $SshUser.Trim() -ieq 'seu_usuario') {
    $SshUser = (Read-Host "Usuario SSH").Trim()
}
if (-not (Test-ValidSshUser $SshUser)) {
    Write-Host "ERRO: '$SshUser' nao e um usuario SSH valido." -ForegroundColor Red
    exit 1
}

$SshExe      = Get-SshExePath
$AskPassPath = Get-SshAskPassPath -WorkDir $PastaSaida
$ips         = ConvertFrom-IpRange -Inicio $IpInicio -Fim $IpFim -MaxIps $MaxIpsPorScan

function Test-PingHost([string]$Ip) {
    try {
        return [bool](Test-Connection -ComputerName $Ip -Count 1 -Quiet -ErrorAction Stop)
    } catch {
        $r = & "$env:WINDIR\System32\PING.EXE" -n 1 -w $TimeoutPingMs $Ip | Select-String -Pattern "TTL="
        return [bool]$r
    }
}

function Test-SshHandshake([string]$Ip, [string]$Pass) {
    try {
        $r = Invoke-SshCommand -Ip $Ip -User $SshUser -Pass $Pass -Port $SshPort `
             -Command 'exit' -TimeoutSec $TimeoutSshSeg -ConnectTimeoutSec $TimeoutSshSeg `
             -AskPassPath $AskPassPath -SshExe $SshExe -KnownHostsPath $KnownHosts -MaxRetries 0
        if ($r.ExitCode -eq 0) { return @{ SshOk = $true; Detalhe = "login OK" } }
        $det = if ($r.TimedOut) { "timeout SSH (${TimeoutSshSeg}s)" } else { "ssh exit $($r.ExitCode): $($r.Output.Trim())" }
        return @{ SshOk = $false; Detalhe = $det }
    } catch {
        return @{ SshOk = $false; Detalhe = $_.Exception.Message }
    }
}

$secPass = Read-Host "Senha SSH de '$SshUser'" -AsSecureString
$SshPass = $null
$BSTR = [IntPtr]::Zero

try {
    $BSTR = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secPass)
    $SshPass = [Runtime.InteropServices.Marshal]::PtrToStringAuto($BSTR)
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($BSTR)
    $BSTR = [IntPtr]::Zero

    $rangeDesc = if ($IpFim) { "$IpInicio -> $IpFim" } else { $IpInicio }
    Write-Host ""
    Write-Host "=== ETAPA 1: SCAN DE SWITCHES (READ-ONLY) - $Planta ===" -ForegroundColor Cyan
    Write-Host "Range : $rangeDesc ($($ips.Count) IPs)"
    Write-Host "SSH   : $SshUser (porta $SshPort)"
    Write-Host "known_hosts local: $KnownHosts"
    Write-Host ""

    Write-Host "Testando $($ips.Count) IP(s)..." -ForegroundColor Yellow

    $resultados = @(foreach ($ip in $ips) {
        if (Test-PingHost $ip) {
            $ssh = Test-SshHandshake -Ip $ip -Pass $SshPass
            [PSCustomObject]@{
                Ip         = $ip
                Ping       = "OK"
                SshOk      = $ssh.SshOk
                SshDetalhe = $ssh.Detalhe
                Timestamp  = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            }
        } else {
            [PSCustomObject]@{
                Ip         = $ip
                Ping       = "FAIL"
                SshOk      = $false
                SshDetalhe = "sem resposta ICMP"
                Timestamp  = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            }
        }
    })

    $resultados | Export-Csv -LiteralPath $ArquivoCsv -NoTypeInformation -Encoding UTF8

    $vivos = @($resultados | Where-Object { $_.Ping -eq "OK" })
    $sshOk = @($resultados | Where-Object { $_.SshOk -eq $true })

    Write-Host ""
    Write-Host "=== RESUMO ===" -ForegroundColor Green
    Write-Host "IPs testados : $($ips.Count)"
    Write-Host "Com ping OK  : $($vivos.Count)"
    Write-Host "SSH OK       : $($sshOk.Count)"
    Write-Host "Arquivo      : $ArquivoCsv"
    Write-Host ""

    if ($sshOk.Count -gt 0) {
        Write-Host "Switches aptos para a Etapa 2:" -ForegroundColor Cyan
        $sshOk | ForEach-Object { Write-Host "  - $($_.Ip)" }
        Write-Host ""
        Write-Host "Proximo passo: rode Collect-SwitchInfo.ps1" -ForegroundColor Yellow
    } else {
        Write-Host "Nenhum switch respondeu SSH. Verifique:" -ForegroundColor Red
        Write-Host "  - usuario e senha validos"
        Write-Host "  - usuario com privilegio de leitura"
        Write-Host "  - 'ip ssh' habilitado no switch e ACL/firewall liberando porta $SshPort"
        Write-Host "  - 'show ip ssh' no switch para ver sessoes rejeitadas"
    }
} finally {
    if ($BSTR -ne [IntPtr]::Zero) {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($BSTR)
    }
    $SshPass = $null
    $secPass = $null
}
