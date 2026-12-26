<#
================================================================================
 UPDATE-CVE-DATABASE.PS1 - ATUALIZADOR DA BASE LOCAL DE CVEs (SEM COMPILAR .EXE)
================================================================================
 Baixa os datasets publicos usados pela analise offline em Generate-NetworkMap.ps1:
  1. CISA KEV   - https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  2. FIRST EPSS - https://epss.cyentia.com/epss_scores-current.csv.gz
  3. NVD API 2.0- https://services.nvd.nist.gov/rest/json/cves/2.0

 Seguranca:
  - Somente leitura via HTTPS (TLS 1.2+) de fontes oficiais publicas.
  - Grava apenas JSON/CSV de dados em .\cve-db\ (NAO executa csc.exe e NAO gera .exe).
================================================================================
#>
param(
    [string]$CveDbDir = (Join-Path $PSScriptRoot "cve-db"),
    [int]$MaxPaginasPorQuery = 8,
    [switch]$SkipNvd,
    [switch]$SkipEpss
)

$ErrorActionPreference = "Stop"

# Garante TLS 1.2+ no Windows PowerShell 5.1 (.NET Framework)
try {
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
} catch {}

$NvdQueries = @(
    "Cisco IOS",
    "Cisco IOS XE",
    "Cisco NX-OS",
    "Cisco Catalyst",
    "FortiOS",
    "FortiGate",
    "Fortinet"
)

New-Item -ItemType Directory -Force -Path $CveDbDir | Out-Null

function Save-JsonFile([string]$Path, [object]$Obj) {
    $json = $Obj | ConvertTo-Json -Depth 10 -Compress
    [System.IO.File]::WriteAllText($Path, $json, (New-Object System.Text.UTF8Encoding($false)))
}

function Split-CveVersionTokens([string]$v) {
    if ([string]::IsNullOrWhiteSpace($v) -or $v -eq '*' -or $v -eq '-') { return "" }
    $raw = $v.ToLowerInvariant() -split '[^a-z0-9]+|(?<=[a-z])(?=\d)|(?<=\d)(?=[a-z])' |
           Where-Object { $_ }
    $sb = New-Object System.Text.StringBuilder
    foreach ($t in $raw) {
        $n = 0L
        $val = if ([int64]::TryParse($t, [ref]$n)) { $n.ToString([System.Globalization.CultureInfo]::InvariantCulture) } else { $t.ToLowerInvariant() }
        if ($sb.Length -gt 0) { [void]$sb.Append(',') }
        [void]$sb.Append($val)
    }
    return $sb.ToString()
}

# Extrai recursivamente cpeMatch de nos e sub-nos (children) da arvore NVD 2.0
function Collect-NvdNodeCpes($Nodes, $OutList) {
    if (-not $Nodes) { return }
    foreach ($node in $Nodes) {
        if ($node.cpeMatch) {
            foreach ($cm in $node.cpeMatch) {
                if (-not $cm.vulnerable) { continue }
                $crit = [uri]::UnescapeDataString([string]$cm.criteria)
                # Divide campos CPE 2.3 preservando '\:' escapado
                $parts = [regex]::Split($crit, '(?<!\\):')
                if ($parts.Count -lt 6) { continue }
                # Ignora CPEs de hardware puro ('h') que nao declaram versao de firmware
                if ($parts[2] -eq 'h') { continue }
                $vn = ($parts[3].ToLowerInvariant() -replace '[^a-z0-9]', '')
                $pn = ($parts[4].ToLowerInvariant() -replace '[^a-z0-9]', '')
                if ($vn -ne 'cisco' -and $vn -ne 'fortinet') { continue }
                if ($vn -eq 'cisco' -and $pn -notmatch '^(iosxe|ios$|ciscoios|nxos|nexus|catos|aironet|wireless|wlc|airct)') { continue }
                if ($vn -eq 'fortinet' -and $pn -notmatch '^(fortios|fortigate|sdwan)') { continue }

                $hasRange = [bool]($cm.versionStartIncluding -or $cm.versionStartExcluding -or
                                   $cm.versionEndIncluding -or $cm.versionEndExcluding)
                $verTok = Split-CveVersionTokens $parts[5]
                # Ignora entradas legadas com versao '-' (nao especificada) sem faixa de versao
                if (-not $hasRange -and [string]::IsNullOrEmpty($verTok)) { continue }

                $OutList.Add([pscustomobject]@{
                    Part                  = $parts[2]
                    Vendor                = $parts[3]
                    Product               = $parts[4]
                    Version               = $parts[5]
                    VerTok                = $verTok
                    SIncTok               = Split-CveVersionTokens $cm.versionStartIncluding
                    SEctTok               = Split-CveVersionTokens $cm.versionStartExcluding
                    EIncTok               = Split-CveVersionTokens $cm.versionEndIncluding
                    EExcTok               = Split-CveVersionTokens $cm.versionEndExcluding
                    HasRange              = $hasRange
                })
            }
        }
        if ($node.PSObject.Properties['children'] -and $node.children) {
            Collect-NvdNodeCpes -Nodes $node.children -OutList $OutList
        }
    }
}

function Invoke-NvdQuery([string]$Keyword, [int]$MaxPages) {
    $all = New-Object System.Collections.Generic.List[object]
    $startIndex = 0
    $totalResults = [int]::MaxValue
    $page = 0

    while ($startIndex -lt $totalResults -and $page -lt $MaxPages) {
        $page++
        $url = "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=" +
               [uri]::EscapeDataString($Keyword) +
               "&resultsPerPage=2000&startIndex=$startIndex"

        $resp = $null
        for ($tent = 1; $tent -le 4; $tent++) {
            try {
                $resp = Invoke-RestMethod -Uri $url -Method Get -TimeoutSec 60 `
                        -Headers @{ "User-Agent" = "scan-it-ot-network-cve-updater" }
                break
            } catch {
                if ($tent -ge 4) { throw }
                $code = $null
                if ($_.Exception.Response) {
                    try { $code = [int]$_.Exception.Response.StatusCode } catch {}
                }
                $espera = if ($code -eq 429 -or $code -eq 403) { 35 * $tent } else { 10 * $tent }
                Write-Host "  NVD rate-limit/erro ($code) na tentativa $tent/4 - aguardando ${espera}s..." -ForegroundColor Yellow
                Start-Sleep -Seconds $espera
            }
        }

        $totalResults = [int]$resp.totalResults
        foreach ($v in $resp.vulnerabilities) {
            $c = $v.cve
            $desc = ""
            foreach ($d in $c.descriptions) {
                if ($d.lang -eq "en") { $desc = $d.value; break }
            }
            $cvss = $null; $sev = "UNKNOWN"
            foreach ($mName in @("cvssMetricV40","cvssMetricV31","cvssMetricV30","cvssMetricV2")) {
                if ($c.metrics -and ($c.metrics.PSObject.Properties.Name -contains $mName)) {
                    $mm = $c.metrics.$mName | Select-Object -First 1
                    if ($mm -and $mm.cvssData) {
                        $bs = @($mm.cvssData.baseScore) | Select-Object -First 1
                        $cvss = if ($null -ne $bs) { [double]$bs } else { $null }
                        if ($mm.cvssData.PSObject.Properties.Name -contains "baseSeverity") {
                            $sv = @($mm.cvssData.baseSeverity) | Select-Object -First 1
                            $sev = if ($null -ne $sv) { [string]$sv } else { "UNKNOWN" }
                        } elseif ($null -ne $cvss) {
                            if     ($cvss -ge 9.0) { $sev = "CRITICAL" }
                            elseif ($cvss -ge 7.0) { $sev = "HIGH" }
                            elseif ($cvss -ge 4.0) { $sev = "MEDIUM" }
                            elseif ($cvss -ge 0.1) { $sev = "LOW" }
                            else                   { $sev = "NONE" }
                        }
                        break
                    }
                }
            }

            $cpeList = New-Object System.Collections.Generic.List[object]
            if ($c.configurations) {
                foreach ($cfg in $c.configurations) {
                    if ($cfg.nodes) { Collect-NvdNodeCpes -Nodes $cfg.nodes -OutList $cpeList }
                }
            }
            if ($cpeList.Count -gt 0) {
                $all.Add([pscustomobject]@{
                    Id          = $c.id
                    Published   = $c.published
                    Description = $desc
                    Cvss        = $cvss
                    Severity    = $sev
                    Cpes        = $cpeList.ToArray()
                })
            }
        }
        Write-Host ("  '{0}': pagina {1} - {2} CVEs recebidos (total API: {3})" -f $Keyword, $page, $resp.vulnerabilities.Count, $totalResults)
        $startIndex += 2000
        if ($startIndex -lt $totalResults -and $page -lt $MaxPages) { Start-Sleep -Seconds 6 }
    }
    return $all
}

Write-Host "=== UPDATE-CVE-DATABASE (100% DATA-ONLY, SEM .EXE) -> $CveDbDir ===" -ForegroundColor Cyan

# Remove qualquer executavel legado nao assinado caso exista de versoes anteriores
$legacyExe = Join-Path $CveDbDir "CveIndex.exe"
if (Test-Path -LiteralPath $legacyExe -PathType Leaf) {
    Remove-Item -LiteralPath $legacyExe -Force -ErrorAction SilentlyContinue
}

# ---------- 1) CISA KEV ----------
$kevPath = Join-Path $CveDbDir "kev.json"
try {
    Write-Host "Baixando CISA KEV..."
    $kev = Invoke-RestMethod -Uri "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json" -TimeoutSec 60
    Save-JsonFile $kevPath $kev
    Write-Host ("  KEV: {0} vulnerabilidades com exploracao conhecida" -f $kev.vulnerabilities.Count) -ForegroundColor Green
} catch {
    Write-Host "  FALHA no KEV: $($_.Exception.Message)" -ForegroundColor Red
}

# ---------- 2) FIRST EPSS ----------
if (-not $SkipEpss) {
    $epssPath = Join-Path $CveDbDir "epss.csv"
    $gzPath   = "$epssPath.gz"
    try {
        Write-Host "Baixando FIRST EPSS (pode levar alguns segundos)..."
        Invoke-WebRequest -Uri "https://epss.cyentia.com/epss_scores-current.csv.gz" -OutFile $gzPath -TimeoutSec 300
        $inStream  = $null
        $gzStream  = $null
        $outStream = $null
        try {
            $inStream  = [System.IO.File]::OpenRead($gzPath)
            $gzStream  = New-Object System.IO.Compression.GzipStream($inStream, [System.IO.Compression.CompressionMode]::Decompress)
            $outStream = [System.IO.File]::Create($epssPath)
            $gzStream.CopyTo($outStream)
        } finally {
            if ($outStream) { $outStream.Dispose() }
            if ($gzStream)  { $gzStream.Dispose() }
            if ($inStream)  { $inStream.Dispose() }
            Remove-Item -LiteralPath $gzPath -Force -ErrorAction SilentlyContinue
        }
        $linhas = 0
        foreach ($ln in [System.IO.File]::ReadLines($epssPath)) { $linhas++ }
        Write-Host "  EPSS: $linhas linhas descompactadas" -ForegroundColor Green
    } catch {
        Write-Host "  FALHA no download do EPSS: $($_.Exception.Message)" -ForegroundColor Red
    }
}

# ---------- 3) NVD (keywordSearch) ----------
$nvdPath = Join-Path $CveDbDir "nvd-cves.json"
if (-not $SkipNvd) {
    $mapa = [ordered]@{}
    foreach ($q in $NvdQueries) {
        Write-Host "Consultando NVD: '$q'..."
        try {
            $res = Invoke-NvdQuery -Keyword $q -MaxPages $MaxPaginasPorQuery
            foreach ($c in $res) { $mapa[$c.Id] = $c }
        } catch {
            Write-Host "  Consulta NVD '$q' falhou: $($_.Exception.Message)" -ForegroundColor Red
        }
        Start-Sleep -Seconds 6
    }
    $lista = @($mapa.Values)
    Save-JsonFile $nvdPath $lista
    Write-Host ("  NVD: {0} CVEs unicos salvos em nvd-cves.json" -f $lista.Count) -ForegroundColor Green

    $csvRows = foreach ($c in $lista) {
        $cpesStr = ($c.Cpes | ForEach-Object {
            "$($_.Part)|$($_.Vendor)|$($_.Product)|$($_.VerTok)|$($_.SIncTok)|$($_.SEctTok)|$($_.EIncTok)|$($_.EExcTok)|$($_.HasRange)"
        }) -join ';;'
        [pscustomobject]@{
            Id = $c.Id; Published = $c.Published; Description = $c.Description
            Cvss = $c.Cvss; Severity = $c.Severity; Cpes = $cpesStr
        }
    }
    $nvdCsv = Join-Path $CveDbDir "nvd-cves.csv"
    $csvRows | Export-Csv -LiteralPath $nvdCsv -NoTypeInformation -Encoding UTF8
    Write-Host "  NVD: salvo tambem em nvd-cves.csv (formato indexado para o relatorio)" -ForegroundColor Green

    # Filtra EPSS apenas para os CVEs relevantes (NVD + KEV)
    $epssFull = Join-Path $CveDbDir "epss.csv"
    $epssFilt = Join-Path $CveDbDir "epss-filtered.csv"
    if ((Test-Path -LiteralPath $epssFull -PathType Leaf) -and $lista.Count -gt 0) {
        $idsUteis = @{}
        foreach ($c in $lista) { $idsUteis[$c.Id] = $true }
        if (Test-Path -LiteralPath $kevPath -PathType Leaf) {
            try {
                $kevTmp = [System.IO.File]::ReadAllText($kevPath, [System.Text.Encoding]::UTF8)
                foreach ($m in [regex]::Matches($kevTmp, '"cveID"\s*:\s*"(CVE-\d{4}-\d+)"')) {
                    $idsUteis[$m.Groups[1].Value] = $true
                }
            } catch {}
        }
        $kept = 0
        $sw = New-Object System.IO.StreamWriter($epssFilt, $false, (New-Object System.Text.UTF8Encoding($false)))
        try {
            $sw.WriteLine("cve,epss,percentile")
            $first = $true
            foreach ($line in [System.IO.File]::ReadLines($epssFull, [System.Text.Encoding]::UTF8)) {
                if ($first) { $first = $false; continue }
                $p = $line.Split(',')
                if ($p.Length -ge 2 -and $idsUteis.ContainsKey($p[0].Trim())) {
                    $sw.WriteLine($line)
                    $kept++
                }
            }
        } finally {
            $sw.Dispose()
        }
        Write-Host "  EPSS filtrado: $kept CVEs -> epss-filtered.csv" -ForegroundColor Green
    }
}

Write-Host ""
Write-Host "Concluido! O proximo relatorio HTML usara a base automaticamente (100% puro PowerShell, sem .exe)." -ForegroundColor Green
