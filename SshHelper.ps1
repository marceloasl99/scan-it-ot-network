<#
================================================================================
 SSHHELPER.PS1 - Motor SSH somente-leitura + guardrails Windows Defender-safe
================================================================================
 - 100% Read-Only nos equipamentos: allowlist estrita aceita somente 'exit' ou
   um unico comando 'show ...' sem metacaracteres nem redirecionamentos/URIs.
 - 100% Nativo e Assinado pela Microsoft: usa exclusivamente ssh.exe
   (System32\OpenSSH\ssh.exe) e cmd.exe (System32\cmd.exe), ambos com assinatura
   Authenticode Microsoft verificada antes do uso.
 - ZERO compilacao em tempo de execucao: nao executa csc.exe, nao usa Add-Type
   com codigo C# e nao gera nenhum arquivo .exe nao assinado (evita alertas
   Windows Defender / AMSI / SmartScreen / ASR / AppLocker / WDAC).
 - SshPassHelper.cmd: helper estatico de 3 linhas auditaveis cujo conteudo exato
   e validado em modo somente-leitura antes de cada execucao.
 - Isolamento no Windows: nao altera registro, politicas, servicos, variaveis de
   ambiente globais/usuario nem %USERPROFILE%\.ssh\known_hosts; nunca le chaves
   privadas do usuario (-o PubkeyAuthentication=no).
================================================================================
#>

function Test-MicrosoftSigned {
    param([Parameter(Mandatory)][string]$FilePath)
    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) { return $false }
    try {
        if (-not (Get-Command Get-AuthenticodeSignature -CommandType Cmdlet -ErrorAction SilentlyContinue)) {
            Add-Type -AssemblyName Microsoft.PowerShell.Security -ErrorAction Stop
            Import-Module ([Microsoft.PowerShell.Commands.GetAuthenticodeSignatureCommand].Assembly.Location) -ErrorAction Stop
        }
        $sig = Get-AuthenticodeSignature -LiteralPath $FilePath -ErrorAction Stop
        return ($sig.Status -eq 'Valid' -and $null -ne $sig.SignerCertificate -and
                $sig.SignerCertificate.Subject -match 'O=Microsoft Corporation')
    } catch {
        return $false
    }
}

function Get-SshExePath {
    $p = Join-Path $env:WINDIR 'System32\OpenSSH\ssh.exe'
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {
        throw "ssh.exe nativo nao encontrado em '$p'. Habilite o recurso 'OpenSSH Client' do Windows."
    }
    if (-not (Test-MicrosoftSigned -FilePath $p)) {
        throw "ssh.exe em '$p' nao possui assinatura Microsoft valida. Execucao abortada por seguranca."
    }
    return $p
}

function Get-SshAskPassPath {
    param([Parameter(Mandatory)][string]$WorkDir)

    $cmdExe = Join-Path $env:WINDIR 'System32\cmd.exe'
    if (-not (Test-MicrosoftSigned -FilePath $cmdExe)) {
        throw "cmd.exe em '$cmdExe' nao possui assinatura Microsoft valida. Execucao abortada."
    }

    $helper = Join-Path $WorkDir 'SshPassHelper.cmd'
    if (-not (Test-Path -LiteralPath $helper -PathType Leaf)) {
        throw "SshPassHelper.cmd nao encontrado em '$WorkDir'."
    }

    # Validacao estrita de integridade somente-leitura (bloqueia adulteracao do helper)
    $rawLines = @(Get-Content -LiteralPath $helper -Encoding ASCII -ErrorAction Stop |
        ForEach-Object { $_.Trim() } |
        Where-Object { $_ -ne '' -and $_ -notmatch '^(?i)REM(\s|$)' -and -not $_.StartsWith('::') })

    if ($rawLines.Count -ne 3 -or
        $rawLines[0] -notmatch '^(?i)@echo\s+off$' -or
        $rawLines[1] -notmatch '^(?i)setlocal\s+EnableDelayedExpansion$' -or
        $rawLines[2] -cne 'echo(!SN_SSH_PASS!') {
        throw "Integridade de '$helper' invalida. O arquivo deve conter apenas o helper padrao somente-leitura de 3 linhas."
    }
    return (Resolve-Path -LiteralPath $helper).Path
}

# Mantido como alias compativel (sem csc.exe e sem gerar .exe)
function Initialize-AskPass {
    param(
        [Parameter(Mandatory)][string]$WorkDir,
        [switch]$AutoConfirm
    )
    return (Get-SshAskPassPath -WorkDir $WorkDir)
}

function Test-ValidIpv4 {
    param([string]$Ip)
    if ([string]::IsNullOrWhiteSpace($Ip)) { return $false }
    $trimmed = $Ip.Trim()
    if ($trimmed -notmatch '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$') { return $false }
    $parsed = $null
    if (-not [System.Net.IPAddress]::TryParse($trimmed, [ref]$parsed)) { return $false }
    if ($parsed.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { return $false }
    if ($parsed.ToString() -ne $trimmed) { return $false }
    $bytes = $parsed.GetAddressBytes()
    # Bloqueia 0.0.0.0/8, multicast 224.0.0.0/4 e broadcast limitado 255.255.255.255
    if ($bytes[0] -eq 0 -or ($bytes[0] -ge 224 -and $bytes[0] -le 239)) { return $false }
    if ($trimmed -eq '255.255.255.255') { return $false }
    return $true
}

function Test-ValidSshUser {
    param([string]$User)
    if ([string]::IsNullOrWhiteSpace($User)) { return $false }
    $u = $User.Trim()
    if ($u.StartsWith('-')) { return $false }
    if ($u -ieq 'seu_usuario') { return $false }
    return ($u -match '^[A-Za-z0-9._\\@\-]{1,128}$')
}

function Test-ReadOnlyCommand {
    param([string]$Command)
    if ([string]::IsNullOrWhiteSpace($Command)) { return $false }
    $cmd = $Command.Trim()
    # Bloqueia qualquer metacaractere de shell/CLI ou quebra de linha
    if ($cmd -match '[;|&`$><\r\n"''(){}\\]') { return $false }
    if ($cmd -ceq 'exit') { return $true }
    # Bloqueia esquemas de transferencia/redirecionamento mesmo sem pipe
    if ($cmd -match '(?i)\b(redirect|tee|append)\b' -or $cmd -match '(?i)\b(tftp|ftp|scp|sftp|rcp|http|https|flash|bootflash|nvram|disk0|usbflash\d*):') {
        return $false
    }
    # Allowlist estrita case-sensitive: somente um unico comando 'show ...'
    return ($cmd -cmatch '^show\s+[A-Za-z0-9][A-Za-z0-9 _.,:/\-]*$')
}

function ConvertTo-SafeFileName {
    param([Parameter(Mandatory)][string]$Name)
    $clean = ($Name.Trim() -replace '[^A-Za-z0-9._\-]', '_') -replace '\.{2,}', '_'
    $clean = $clean.Trim('.', '_')
    if ([string]::IsNullOrWhiteSpace($clean)) { return 'PLANTA' }
    if ($clean -match '^(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$') { $clean = "SITE_$clean" }
    return $clean
}

function ConvertFrom-IpRange {
    param(
        [Parameter(Mandatory)][string]$Inicio,
        [string]$Fim = '',
        [int]$MaxIps = 1024
    )
    $iniTrim = if ($Inicio) { $Inicio.Trim() } else { '' }
    $fimTrim = if ($Fim) { $Fim.Trim() } else { '' }

    # Suporte opcional a CIDR (ex: "192.168.10.0/24" em $Inicio quando $Fim vazio ou igual)
    if ($iniTrim -match '^(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})$' -and ([string]::IsNullOrEmpty($fimTrim) -or $fimTrim -eq $iniTrim)) {
        $baseIp = $Matches[1]
        $prefix = [int]$Matches[2]
        if ($prefix -lt 16 -or $prefix -gt 32) {
            throw "Prefixo CIDR fora do intervalo seguro (/16 a /32): '$iniTrim'"
        }
        if (-not (Test-ValidIpv4 $baseIp)) { throw "IP base do CIDR invalido: '$iniTrim'" }
        $b = ([System.Net.IPAddress]::Parse($baseIp)).GetAddressBytes()
        [array]::Reverse($b)
        [uint64]$ipNum = [uint64]([BitConverter]::ToUInt32($b, 0))
        [uint64]$hostCount = if ($prefix -eq 32) { [uint64]1 } else { [uint64]([int64]1 -shl (32 - $prefix)) }
        [uint64]$mask = [uint64]4294967296 - $hostCount
        [uint64]$netNum = $ipNum -band $mask
        [uint64]$bcastNum = $netNum + $hostCount - 1
        [uint64]$iniNum = if ($prefix -le 30) { $netNum + 1 } else { $netNum }
        [uint64]$fimNum = if ($prefix -le 30) { $bcastNum - 1 } else { $bcastNum }
    } else {
        if (-not (Test-ValidIpv4 $iniTrim)) { throw "IpInicio invalido (esperado IPv4 valido): '$Inicio'" }
        if (-not (Test-ValidIpv4 $fimTrim)) { throw "IpFim invalido (esperado IPv4 valido): '$Fim'" }

        $iniBytes = ([System.Net.IPAddress]::Parse($iniTrim)).GetAddressBytes()
        $fimBytes = ([System.Net.IPAddress]::Parse($fimTrim)).GetAddressBytes()
        [array]::Reverse($iniBytes)
        [array]::Reverse($fimBytes)

        [uint64]$iniNum = [BitConverter]::ToUInt32($iniBytes, 0)
        [uint64]$fimNum = [BitConverter]::ToUInt32($fimBytes, 0)
    }

    if ($fimNum -lt $iniNum) {
        throw "IpFim ($Fim) e menor que IpInicio ($Inicio)."
    }
    [uint64]$total = ($fimNum - $iniNum) + 1
    if ($total -gt [uint64]$MaxIps) {
        throw "Range muito grande ($total IPs). Limite de seguranca: $MaxIps IPs."
    }

    $ips = New-Object System.Collections.Generic.List[string]
    for ([uint64]$i = $iniNum; $i -le $fimNum; $i++) {
        $b = [BitConverter]::GetBytes([uint32]$i)
        [array]::Reverse($b)
        $cand = [System.Net.IPAddress]::new($b).ToString()
        if (Test-ValidIpv4 $cand) { $ips.Add($cand) }
    }
    return ,$ips.ToArray()
}

function Format-CleanCliOutput {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    # Remove sequencias ANSI CSI, caracteres nulos e backspaces de prompt/pager
    $clean = $Text -replace "`e\[[0-9;?]*[A-Za-z]", ''
    $clean = $clean -replace "\x00", ''
    while ($clean.Contains("`b")) {
        $prev = $clean
        $clean = $clean -replace "[^\r\n`b]`b", ''
        if ($clean -eq $prev) { $clean = $clean -replace "`b", ''; break }
    }
    # Normaliza quebras de linha (\r\r\n de terminais Cisco -> \r\n)
    $clean = $clean -replace "\r+\n", "`r`n"
    $clean = $clean -replace "(?<!\r)\n", "`r`n"
    return $clean.TrimEnd("`r", "`n", " ", "`t")
}

function Get-QuickDeviceIdentity {
    param([string]$DeviceBlockText, [string]$FallbackIp = '')
    $hostname = ''
    $modelo   = ''
    $serial   = ''
    $versao   = ''
    $uptime   = ''

    if (-not [string]::IsNullOrWhiteSpace($DeviceBlockText)) {
        $verSection = ''
        if ($DeviceBlockText -match '(?ms)^###\s+(?:show version|get system status|show system status)\r?\n(.*?)(?=^###\s+|^={10,}|\z)') {
            $verSection = $Matches[1]
        } else {
            $verSection = $DeviceBlockText
        }

        if ($verSection -match '(?m)^\s*([A-Za-z0-9._\-]+)\s+uptime is\s+([^\r\n]+)') {
            $hostname = $Matches[1].Trim()
            $uptime   = $Matches[2].Trim()
        }
        if (-not $hostname -and $DeviceBlockText -match '(?im)^###\s+(?:show version|get system status|show system status)\r?\n(?:(?!^###\s+).)*?^\s*Hostname\s*:\s*([A-Za-z0-9._\-]+)') {
            $hostname = $Matches[1].Trim()
        }
        if (-not $uptime -and $verSection -match '(?i)uptime is\s+([^\r\n]+)') {
            $uptime = $Matches[1].Trim()
        }

        if ($hostname -and $hostname -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -and $hostname -notmatch '^[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}$') {
            $hostname = ($hostname -replace '\.[A-Za-z][A-Za-z0-9.\-]*$', '')
        }

        if ($verSection -match '(?i)(Cisco IOS XE[^\r\n]*)') { $versao = $Matches[1].Trim() }
        elseif ($verSection -match '(?i)(Cisco IOS[^\r\n]*)') { $versao = $Matches[1].Trim() }
        elseif ($verSection -match '(?i)(Cisco Nexus[^\r\n]*)') { $versao = $Matches[1].Trim() }
        elseif ($verSection -match '(?im)^[^\r\n]*(FortiGate|FortiOS)[^\r\n]*') { $versao = $Matches[0].Trim() }
        elseif ($verSection -match '(?im)^\s*Version\s*:\s*([0-9][^\r\n]*)') { $versao = 'FortiOS Version ' + $Matches[1].Trim() }

        if ($verSection -match '(?im)^\s*Model [Nn]umber\s*:\s*([^\r\n]+)') { $modelo = $Matches[1].Trim() }
        elseif ($verSection -match '(?im)^\s*Model\s*:\s*([^\r\n]+)') { $modelo = $Matches[1].Trim() }
        elseif ($verSection -match '(?im)^\s*cisco\s+([A-Za-z0-9\-/]+)\s+(?:\([^\)]+\)\s+)?processor\b') { $modelo = $Matches[1].Trim() }

        if ($verSection -match '(?im)^\s*System serial number\s*:\s*([^\r\n]+)') { $serial = $Matches[1].Trim() }
        elseif ($verSection -match '(?im)^\s*Serial[\s\-][Nn]umber\s*:\s*([^\r\n]+)') { $serial = $Matches[1].Trim() }
        elseif ($verSection -match '(?im)^\s*Processor board ID\s+([^\r\n]+)') { $serial = $Matches[1].Trim() }
    }

    return [pscustomobject]@{
        Hostname = if ($hostname) { $hostname } else { $FallbackIp }
        Modelo   = $modelo
        Serial   = $serial
        Versao   = $versao
        Uptime   = $uptime
    }
}

function Merge-KnownHostsTempFiles {
    param(
        [Parameter(Mandatory)][string]$TargetPath,
        [string[]]$TempFiles = @()
    )
    $existingLines = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $orderedLines  = New-Object 'System.Collections.Generic.List[string]'

    if (Test-Path -LiteralPath $TargetPath -PathType Leaf) {
        foreach ($ln in @(Get-Content -LiteralPath $TargetPath -Encoding UTF8 -ErrorAction SilentlyContinue)) {
            $t = $ln.Trim()
            if ($t -and $existingLines.Add($t)) { $orderedLines.Add($t) }
        }
    }

    $added = 0
    foreach ($tf in $TempFiles) {
        if (-not $tf -or -not (Test-Path -LiteralPath $tf -PathType Leaf)) { continue }
        try {
            foreach ($ln in @(Get-Content -LiteralPath $tf -Encoding UTF8 -ErrorAction SilentlyContinue)) {
                $t = $ln.Trim()
                if ($t -and $existingLines.Add($t)) {
                    $orderedLines.Add($t)
                    $added++
                }
            }
        } finally {
            Remove-Item -LiteralPath $tf -Force -ErrorAction SilentlyContinue
        }
    }

    if ($added -gt 0) {
        [System.IO.File]::WriteAllLines($TargetPath, $orderedLines.ToArray(), (New-Object System.Text.UTF8Encoding($false)))
    }
}

# Executa UM comando somente-leitura via ssh.exe nativo e retorna saida limpa + exit code.
function Invoke-SshCommand {
    param(
        [Parameter(Mandatory)][string]$Ip,
        [Parameter(Mandatory)][string]$User,
        [Parameter(Mandatory)][string]$Pass,
        [int]$Port = 22,
        [Parameter(Mandatory)][string]$Command,
        [int]$TimeoutSec = 30,
        [int]$ConnectTimeoutSec = 10,
        [Parameter(Mandatory)][Alias('AskPassExe')][string]$AskPassPath,
        [Parameter(Mandatory)][string]$SshExe,
        [string]$KnownHostsPath = '',
        [int]$MaxRetries = 1
    )

    if (-not (Test-ValidIpv4 $Ip)) {
        throw "IP invalido ou fora de faixa unicast IPv4: '$Ip'"
    }
    if (-not (Test-ValidSshUser $User)) {
        throw "Usuario SSH invalido (caracteres nao permitidos, placeholder ou inicia com '-'): '$User'"
    }
    if ($Port -lt 1 -or $Port -gt 65535) {
        throw "Porta SSH invalida: $Port"
    }
    if (-not (Test-ReadOnlyCommand $Command)) {
        throw "Comando bloqueado pela politica estrita read-only: '$Command'"
    }
    if ($TimeoutSec -lt 1 -or $TimeoutSec -gt 300) {
        throw "TimeoutSec fora do intervalo seguro (1-300): $TimeoutSec"
    }
    $effConnTimeout = [Math]::Max(1, [Math]::Min($ConnectTimeoutSec, $TimeoutSec))

    if (-not $KnownHostsPath) {
        $KnownHostsPath = Join-Path (Split-Path -Parent $AskPassPath) 'known_hosts'
    }
    if ($KnownHostsPath -match '["\r\n]') {
        throw "Caminho de known_hosts invalido."
    }

    $maxAttempts = if ($Command -ceq 'exit' -or $MaxRetries -lt 1) { 1 } else { 1 + [Math]::Min(2, $MaxRetries) }
    $attempt = 0
    $lastResult = $null

    while ($attempt -lt $maxAttempts) {
        $attempt++
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $SshExe
        $psi.Arguments = "-n -T -p $Port " +
                         "-o StrictHostKeyChecking=accept-new " +
                         "-o UserKnownHostsFile=`"$KnownHostsPath`" " +
                         "-o GlobalKnownHostsFile=NUL " +
                         "-o PubkeyAuthentication=no " +
                         "-o KbdInteractiveAuthentication=yes " +
                         "-o PasswordAuthentication=yes " +
                         "-o ConnectTimeout=$effConnTimeout " +
                         "-o ServerAliveInterval=15 -o ServerAliveCountMax=2 " +
                         "-o NumberOfPasswordPrompts=1 -o LogLevel=ERROR " +
                         "-- `"${User}@${Ip}`" `"$Command`""
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
        $psi.StandardErrorEncoding  = [System.Text.Encoding]::UTF8
        $psi.CreateNoWindow = $true

        # Variaveis de ambiente isoladas apenas neste processo filho (nunca globais)
        $psi.EnvironmentVariables['SN_SSH_PASS']         = $Pass
        $psi.EnvironmentVariables['SSH_ASKPASS']         = $AskPassPath
        $psi.EnvironmentVariables['SSH_ASKPASS_REQUIRE'] = 'force'
        $psi.EnvironmentVariables['DISPLAY']             = 'localhost:0'

        $p = New-Object System.Diagnostics.Process
        $p.StartInfo = $psi
        $timedOut = $false
        $out = ''
        $err = ''
        $exitCode = -1

        try {
            [void]$p.Start()
            $outTask = $p.StandardOutput.ReadToEndAsync()
            $errTask = $p.StandardError.ReadToEndAsync()

            $timedOut = -not $p.WaitForExit($TimeoutSec * 1000)
            if ($timedOut) {
                try { $p.Kill() } catch {}
                try { [void]$p.WaitForExit(2000) } catch {}
            } else {
                try { [void]$outTask.Wait(3000); [void]$errTask.Wait(3000) } catch {}
                $exitCode = $p.ExitCode
            }

            try { if ($outTask.IsCompleted) { $out = $outTask.Result } } catch {}
            try { if ($errTask.IsCompleted) { $err = $errTask.Result } } catch {}
        } finally {
            $p.Dispose()
        }

        $combined = Format-CleanCliOutput ($out + $(if ($out -and $err) { "`r`n" } else { '' }) + $err)
        $lastResult = [pscustomobject]@{
            Output   = $combined
            ExitCode = if ($timedOut) { -1 } else { $exitCode }
            TimedOut = $timedOut
        }

        # Se conectou/executou OK, ou deu timeout, ou erro de autenticacao/chave, nao repete (evita lockout AAA)
        if ($lastResult.ExitCode -eq 0 -or $timedOut) { break }
        if ($combined -match '(?i)(permission denied|authentication failed|access denied|host key verification failed|remote host identification has changed)') {
            break
        }
        # Erro transiente de transporte/VTY ocupado (exit 255): aguarda liberacao de VTY no switch Cisco
        if ($attempt -lt $maxAttempts -and $lastResult.ExitCode -eq 255) {
            Start-Sleep -Milliseconds 750
        } else {
            break
        }
    }

    return $lastResult
}

# Formata e grava o relatorio Inventory_<PLANTA>.txt padronizado, legivel para humanos
# e 100% compativel com o parser de Generate-NetworkMap.ps1 e com o Copilot.
function Write-InventoryTxtReport {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][string]$Planta,
        [Parameter(Mandatory)][array]$Coletas,
        [array]$ScanResults = @(),
        [string]$RangeInfo = '',
        [int]$SshPort = 22,
        [int]$ComandosPorSwitch = 0,
        [datetime]$InicioColeta = (Get-Date),
        [datetime]$FimColeta = (Get-Date)
    )

    $durTotalSeg = [Math]::Max(0, [int][Math]::Round(($FimColeta - $InicioColeta).TotalSeconds))
    $sb = New-Object System.Text.StringBuilder (1024 * 64)
    $sepEq  = '=' * 88
    $sepDsh = '-' * 88

    $totalDevs   = @($Coletas).Count
    $devsOk      = @($Coletas | Where-Object { $_.Ok }).Count
    $totalCmdOk  = 0
    $totalCmdErr = 0

    $enriched = foreach ($c in $Coletas) {
        $cOk = if ($null -ne $c.ComandosOk) { [int]$c.ComandosOk } else { 0 }
        $cEr = if ($null -ne $c.FalhasCmd)  { [int]$c.FalhasCmd }  else { 0 }
        $totalCmdOk  += $cOk
        $totalCmdErr += $cEr
        $ident = Get-QuickDeviceIdentity -DeviceBlockText $c.Bloco -FallbackIp $c.Ip
        [pscustomobject]@{
            Raw   = $c
            Ident = $ident
            CmdOk = $cOk
            CmdEr = $cEr
        }
    }

    [void]$sb.AppendLine($sepEq)
    [void]$sb.AppendLine(" INVENTARIO E DIAGNOSTICO DE REDE (IT/OT) - $Planta")
    [void]$sb.AppendLine($sepEq)
    [void]$sb.AppendLine(" Gerado em          : $($FimColeta.ToString('yyyy-MM-dd HH:mm:ss'))")
    [void]$sb.AppendLine(" Inicio da coleta   : $($InicioColeta.ToString('yyyy-MM-dd HH:mm:ss'))  (Duracao total: ${durTotalSeg}s)")
    [void]$sb.AppendLine(" Modo de operacao   : 100% SOMENTE LEITURA (allowlist estrita de comandos 'show')")
    if ($RangeInfo) {
        [void]$sb.AppendLine(" Escopo / Range IP  : $RangeInfo  (Porta SSH: $SshPort)")
    }
    if ($ScanResults -and $ScanResults.Count -gt 0) {
        $pingOkCnt = @($ScanResults | Where-Object { $_.Ping -eq 'OK' }).Count
        $sshOkCnt  = @($ScanResults | Where-Object { $_.SshOk -eq $true -or $_.SshOk -eq 'True' }).Count
        [void]$sb.AppendLine(" Resumo Varredura   : $($ScanResults.Count) IP(s) testados | $pingOkCnt Ping OK | $sshOkCnt SSH OK")
    }
    [void]$sb.AppendLine(" Dispositivos       : $devsOk/$totalDevs coletado(s) | Comandos OK: $totalCmdOk | Alertas/Falhas Cmd: $totalCmdErr")
    [void]$sb.AppendLine($sepEq)
    [void]$sb.AppendLine("")

    # 1. Tabela-indice executiva de todos os equipamentos coletados
    [void]$sb.AppendLine(" INDICE EXECUTIVO DE EQUIPAMENTOS COLETADOS ($totalDevs)")
    [void]$sb.AppendLine(" " + ('-' * 86))
    [void]$sb.AppendLine((" {0,-3} {1,-15} {2,-22} {3,-18} {4,-14} {5,-10}" -f '#', 'IP', 'HOSTNAME', 'MODELO', 'SERIAL', 'CMDS(OK/ER)'))
    [void]$sb.AppendLine(" " + ('-' * 86))
    $idx = 0
    foreach ($e in $enriched) {
        $idx++
        $hStr = if ($e.Ident.Hostname) { $e.Ident.Hostname } else { $e.Raw.Ip }
        $mStr = if ($e.Ident.Modelo)   { $e.Ident.Modelo }   else { '-' }
        $sStr = if ($e.Ident.Serial)   { $e.Ident.Serial }   else { '-' }
        if ($hStr.Length -gt 22) { $hStr = $hStr.Substring(0, 21) + '~' }
        if ($mStr.Length -gt 18) { $mStr = $mStr.Substring(0, 17) + '~' }
        if ($sStr.Length -gt 14) { $sStr = $sStr.Substring(0, 13) + '~' }
        $stStr = if ($e.Raw.Ok) { "$($e.CmdOk)/$($e.CmdEr)" } else { 'FALHA' }
        [void]$sb.AppendLine((" {0,-3} {1,-15} {2,-22} {3,-18} {4,-14} {5,-10}" -f $idx, $e.Raw.Ip, $hStr, $mStr, $sStr, $stStr))
    }
    [void]$sb.AppendLine(" " + ('-' * 86))

    # 2. IPs com Ping OK mas sem acesso SSH (visibilidade para auditoria de ativos nao gerenciados/bloqueados)
    if ($ScanResults -and $ScanResults.Count -gt 0) {
        $pingOnly = @($ScanResults | Where-Object { $_.Ping -eq 'OK' -and -not ($_.SshOk -eq $true -or $_.SshOk -eq 'True') })
        if ($pingOnly.Count -gt 0) {
            [void]$sb.AppendLine("")
            [void]$sb.AppendLine(" ATIVOS COM RESPOSTA ICMP (PING OK) MAS SEM LOGIN SSH ($($pingOnly.Count)):")
            foreach ($po in $pingOnly) {
                [void]$sb.AppendLine("   - $($po.Ip) : $($po.SshDetalhe)")
            }
        }
    }

    # 3. Blocos detalhados por dispositivo (formato compativel com Generate-NetworkMap.ps1)
    $idx = 0
    $falhasResumo = New-Object System.Collections.Generic.List[string]
    foreach ($e in $enriched) {
        $idx++
        $c = $e.Raw
        $id = $e.Ident
        $pingStr = if ($c.PSObject.Properties['Ping'] -and $c.Ping) { $c.Ping } else { 'OK' }
        $sshStr  = if ($c.PSObject.Properties['SshOk'] -and $null -ne $c.SshOk) { [string]$c.SshOk } else { 'True' }
        $colAt   = if ($c.PSObject.Properties['ColetadoEm'] -and $c.ColetadoEm) { $c.ColetadoEm } else { $FimColeta.ToString('yyyy-MM-dd HH:mm:ss') }
        $durDev  = if ($c.PSObject.Properties['DuracaoSeg'] -and $null -ne $c.DuracaoSeg) { "$($c.DuracaoSeg)s" } else { '-' }

        [void]$sb.AppendLine("")
        [void]$sb.AppendLine(" DISPOSITIVO $idx DE $totalDevs")
        [void]$sb.AppendLine($sepDsh)
        [void]$sb.AppendLine(" IP        : $($c.Ip)")
        [void]$sb.AppendLine(" Hostname  : $(if ($id.Hostname) { $id.Hostname } else { '-' })")
        [void]$sb.AppendLine(" Modelo    : $(if ($id.Modelo) { $id.Modelo } else { '-' })")
        [void]$sb.AppendLine(" Serial    : $(if ($id.Serial) { $id.Serial } else { '-' })")
        [void]$sb.AppendLine(" Firmware  : $(if ($id.Versao) { $id.Versao } else { '-' })")
        [void]$sb.AppendLine(" Uptime    : $(if ($id.Uptime) { $id.Uptime } else { '-' })")
        [void]$sb.AppendLine(" Ping      : $pingStr")
        [void]$sb.AppendLine(" SshOk     : $sshStr")
        [void]$sb.AppendLine(" Coletado  : $colAt  (Duracao: $durDev | Comandos OK: $($e.CmdOk) | Falhas: $($e.CmdEr))")
        [void]$sb.AppendLine($sepDsh)

        if ($c.Ok) {
            [void]$sb.AppendLine($c.Bloco.TrimStart("`r", "`n"))
            if ($e.CmdEr -gt 0) {
                $falhasResumo.Add("$($c.Ip) ($($id.Hostname)) : $($e.CmdEr) comando(s) com erro/timeout")
            }
        } else {
            [void]$sb.AppendLine("[ERRO] $($c.Erro)")
            $falhasResumo.Add("$($c.Ip) : falha geral na coleta ($($c.Erro))")
        }
    }

    # 4. Rodape de auditoria
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine($sepEq)
    [void]$sb.AppendLine(" FIM DO INVENTARIO - $Planta")
    [void]$sb.AppendLine(" Dispositivos processados : $totalDevs ($devsOk OK)")
    [void]$sb.AppendLine(" Comandos executados      : $($totalCmdOk + $totalCmdErr) ($totalCmdOk OK | $totalCmdErr com erro/timeout)")
    [void]$sb.AppendLine(" Ocorrencias em dispositivos : $($falhasResumo.Count)")
    foreach ($fr in $falhasResumo) {
        [void]$sb.AppendLine("   - $fr")
    }
    [void]$sb.AppendLine($sepEq)

    [System.IO.File]::WriteAllText($FilePath, $sb.ToString(), (New-Object System.Text.UTF8Encoding($true)))
}
