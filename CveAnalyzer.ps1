<#
================================================================================
 CVE-ANALYZER.PS1 - MOTOR OFFLINE DE ANALISE DE VULNERABILIDADES (100% PURO PS)
================================================================================
 Dot-sourced por Generate-NetworkMap.ps1. Cruza modelo/firmware de cada ativo
 inventariado contra a base local .\cve-db\ gerada por Update-CveDatabase.ps1
 (NVD + CISA KEV + FIRST EPSS).

 Principios de seguranca e precisao:
  - 100% Offline e Read-Only: nenhuma consulta de rede ou escrita em disco.
  - 100% Puro PowerShell / .NET GAC (Microsoft.VisualBasic.FileIO): NAO compila
    nem executa nenhum .exe (sem CveIndex.exe / csc.exe -> zero alertas Defender).
  - Matching conservador sem falsos positivos de CPEs genericos:
      * Ignora entradas CPE de hardware ('h') sem versao de firmware.
      * Ignora entradas CPE com versao '-' / nao especificada sem faixa (HasRange=False).
      * So reporta um CVE quando a versao do firmware cai explicitamente na versao
        ou intervalo afetado declarado pelo CPE do NVD.
================================================================================
#>

Add-Type -AssemblyName Microsoft.VisualBasic -ErrorAction SilentlyContinue

# ------------------------- Utilitarios de versao ------------------------------

function ConvertTo-NormToken([string]$s) {
    if ($null -eq $s) { return "" }
    return ($s.ToLowerInvariant() -replace '[^a-z0-9]', '')
}

# Divide versao em tokens numericos/alfabeticos em string[] ("17.9.4a" -> @("17","9","4","a"))
function Split-VersionStringTokens([string]$v) {
    $tokens = New-Object System.Collections.Generic.List[string]
    if ([string]::IsNullOrWhiteSpace($v) -or $v -eq '*' -or $v -eq '-') { return ,[string[]]@() }
    foreach ($m in [regex]::Matches($v.ToLowerInvariant(), '\d+|[a-z]+')) {
        $t = $m.Value
        $n = 0L
        if ([long]::TryParse($t, [ref]$n)) { $tokens.Add($n.ToString([System.Globalization.CultureInfo]::InvariantCulture)) }
        else { $tokens.Add($t) }
    }
    return ,$tokens.ToArray()
}

function Split-VersionTokens([string]$v) {
    $raw = Split-VersionStringTokens $v
    $out = New-Object 'object[]' $raw.Length
    for ($i = 0; $i -lt $raw.Length; $i++) {
        $n = 0L
        if ([long]::TryParse($raw[$i], [ref]$n)) { $out[$i] = $n } else { $out[$i] = $raw[$i] }
    }
    return ,$out
}

function Compare-StringTokenArrays([string[]]$a, [string[]]$b) {
    $lenA = if ($null -ne $a) { $a.Length } else { 0 }
    $lenB = if ($null -ne $b) { $b.Length } else { 0 }
    $max = if ($lenA -gt $lenB) { $lenA } else { $lenB }
    for ($i = 0; $i -lt $max; $i++) {
        $va = if ($i -lt $lenA) { $a[$i] } else { "0" }
        $vb = if ($i -lt $lenB) { $b[$i] } else { "0" }
        if ($va -ceq $vb) { continue }
        $na = 0L; $nb = 0L
        if ([long]::TryParse($va, [ref]$na) -and [long]::TryParse($vb, [ref]$nb)) {
            if ($na -lt $nb) { return -1 }
            if ($na -gt $nb) { return 1 }
        } else {
            $cmp = [string]::CompareOrdinal($va, $vb)
            if ($cmp -ne 0) { return $(if ($cmp -lt 0) { -1 } else { 1 }) }
        }
    }
    return 0
}

function Compare-CveVersion([string]$a, [string]$b) {
    return (Compare-StringTokenArrays (Split-VersionStringTokens $a) (Split-VersionStringTokens $b))
}

# ------------------------- Identidade de SO / Firmware ------------------------

function Get-DeviceOsInfo([string]$VersaoTxt, [string]$ModeloTxt) {
    $txt = "$VersaoTxt $ModeloTxt"

    # Extrai versao de firmware antes para distinguir IOS classico (<=15.x) de IOS XE (16.x/17.x)
    $fw = ""
    if ($VersaoTxt -match '(?i)version\s*:?\s*([0-9][0-9A-Za-z.\-()]*)') {
        $fw = $Matches[1].Trim()
    } elseif ($VersaoTxt -match '(?<![A-Za-z0-9.])v?(\d+\.\d+(?:\.\d+)*(?:[A-Za-z])?(?:\([0-9A-Za-z]+\)[0-9A-Za-z]*)?)\b') {
        $fw = $Matches[1]
    }
    $fw = ($fw -replace '\s*\([^)]*\)\s*$', '').Trim().TrimEnd(',', ';')

    $family = ""; $vendor = ""; $specs = @()

    if ($txt -match '(?i)fortios|fortigate') {
        $family = "FortiOS"; $vendor = "fortinet"
        $specs = @('pfx:fortios', 'pfx:fortigate', 'pfx:sdwan')
    } elseif ($txt -match '(?i)nx[\s\-]*os|nexus|n[35679]k\-') {
        $family = "Cisco NX-OS"; $vendor = "cisco"
        $specs = @('pfx:nxos', 'pfx:nexus')
    } elseif ($txt -match '(?i)catos') {
        $family = "Cisco CatOS"; $vendor = "cisco"
        $specs = @('exact:catos')
    } elseif ($txt -match '(?i)ios[\s\-]*xe|cat9k|c9\d{3}|cat3k_caa|ws\-c3[68]50|ie\-?3[234]00|ie\-?9300|isr4\d{3}|asr1\d{3}' -or
              ($fw -match '^(16|17)\.' -and $txt -match '(?i)cisco')) {
        $family = "Cisco IOS XE"; $vendor = "cisco"
        $specs = @('pfx:iosxe')
    } elseif ($txt -match '(?i)aironet|wireless|\bwlc\b|air[\-_]?ct|air[\-_]?cap|air[\-_]?ap') {
        $family = "Cisco WLAN"; $vendor = "cisco"
        $specs = @('pfx:aironet', 'pfx:wireless', 'pfx:wlc', 'pfx:airct')
    } elseif ($txt -match '(?i)cisco\s+ios|ios\s+software') {
        $family = "Cisco IOS"; $vendor = "cisco"
        $specs = @('exact:ios', 'exact:ciscoios')
    } elseif ($txt -match '(?i)cisco') {
        $family = "Cisco (generico)"; $vendor = "cisco"
        $specs = @('pfx:iosxe', 'pfx:nxos', 'pfx:nexus', 'exact:catos',
                   'pfx:aironet', 'pfx:wireless', 'pfx:wlc', 'pfx:airct',
                   'exact:ios', 'exact:ciscoios')
    }

    return @{ Family = $family; Vendor = $vendor; Specs = $specs; Firmware = $fw }
}

# ------------------------- Carregamento da base local -------------------------

function Get-CveDatabase([string]$CveDbDir) {
    $db = @{
        Dir        = $CveDbDir
        Available  = $false
        Kev        = @{}          # cveID -> $true
        Epss       = @{}          # cveID -> score (double)
        NvdCsvPath = ""
        NvdJsonPath= ""
        MatchCache = @{}          # "family|fw" -> array de CVEs
        NvdTotal   = 0
        EpssTotal  = 0
        KevTotal   = 0
    }
    if (-not (Test-Path -LiteralPath $CveDbDir -PathType Container)) { return $db }

    $inv = [System.Globalization.CultureInfo]::InvariantCulture

    # --- KEV ---
    $kevPath = Join-Path $CveDbDir "kev.json"
    if (Test-Path -LiteralPath $kevPath -PathType Leaf) {
        try {
            $kevTxt = [System.IO.File]::ReadAllText($kevPath, [System.Text.Encoding]::UTF8)
            foreach ($m in [regex]::Matches($kevTxt, '"cveID"\s*:\s*"(CVE-\d{4}-\d+)"')) {
                $db.Kev[$m.Groups[1].Value] = $true
            }
            $db.KevTotal = $db.Kev.Count
        } catch { Write-Warning "KEV parse falhou: $($_.Exception.Message)" }
    }

    # --- EPSS ---
    $epssPath = Join-Path $CveDbDir "epss-filtered.csv"
    if (-not (Test-Path -LiteralPath $epssPath -PathType Leaf)) { $epssPath = Join-Path $CveDbDir "epss.csv" }
    if (Test-Path -LiteralPath $epssPath -PathType Leaf) {
        try {
            $first = $true
            foreach ($line in [System.IO.File]::ReadLines($epssPath, [System.Text.Encoding]::UTF8)) {
                if ($first) { $first = $false; continue }
                $p = $line.Split(',')
                if ($p.Length -ge 2 -and $p[0].StartsWith('CVE-', [System.StringComparison]::Ordinal)) {
                    $score = 0.0
                    if ([double]::TryParse($p[1], [System.Globalization.NumberStyles]::Float, $inv, [ref]$score)) {
                        $db.Epss[$p[0].Trim()] = $score
                    }
                }
            }
            $db.EpssTotal = $db.Epss.Count
        } catch { Write-Warning "EPSS parse falhou: $($_.Exception.Message)" }
    }

    # --- NVD (contagem leve sem carregar centenas de milhares de objetos em memoria) ---
    $nvdCsv  = Join-Path $CveDbDir "nvd-cves.csv"
    $nvdJson = Join-Path $CveDbDir "nvd-cves.json"
    if (Test-Path -LiteralPath $nvdCsv -PathType Leaf) {
        $db.NvdCsvPath = $nvdCsv
        try {
            $cnt = 0
            foreach ($ln in [System.IO.File]::ReadLines($nvdCsv, [System.Text.Encoding]::UTF8)) {
                if ($ln.StartsWith('"CVE-', [System.StringComparison]::Ordinal)) { $cnt++ }
            }
            $db.NvdTotal = $cnt
        } catch { $db.NvdTotal = 0 }
    } elseif (Test-Path -LiteralPath $nvdJson -PathType Leaf) {
        $db.NvdJsonPath = $nvdJson
        try {
            $jTxt = [System.IO.File]::ReadAllText($nvdJson, [System.Text.Encoding]::UTF8)
            $db.NvdTotal = ([regex]::Matches($jTxt, '"Id"\s*:\s*"CVE-')).Count
        } catch { $db.NvdTotal = 0 }
    }

    $db.Available = ($db.NvdTotal -gt 0)
    return $db
}

# ------------------------- Matching em lote (100% Puro PowerShell) ------------

function Find-AllDeviceVulnerabilities([object[]]$Devices, $Db) {
    $allResults = New-Object System.Collections.Generic.List[object]
    if (-not $Db -or -not $Db.Available -or $null -eq $Devices -or $Devices.Length -eq 0) {
        return @()
    }

    $inv = [System.Globalization.CultureInfo]::InvariantCulture

    # 1. Agrupa dispositivos por perfil unico (Family|Firmware) para calcular cada firmware 1 unica vez
    $profilesMap = [ordered]@{}
    $devProfiles = New-Object System.Collections.Generic.List[object]

    foreach ($d in $Devices) {
        $info = Get-DeviceOsInfo -VersaoTxt $d.Versao -ModeloTxt "$($d.Modelo) $($d.Hostname)"
        if (-not $info.Family -or -not $info.Vendor -or -not $info.Firmware -or $info.Specs.Count -eq 0) { continue }
        $fwTok = Split-VersionStringTokens $info.Firmware
        if ($fwTok.Length -eq 0) { continue }

        $pKey = "$($info.Family)|$($info.Firmware)"
        if (-not $profilesMap.Contains($pKey)) {
            $exactSet = @{}
            $pfxList  = New-Object System.Collections.Generic.List[string]
            foreach ($sp in $info.Specs) {
                if ($sp.StartsWith('exact:', [System.StringComparison]::Ordinal)) { $exactSet[$sp.Substring(6)] = $true }
                elseif ($sp.StartsWith('pfx:', [System.StringComparison]::Ordinal)) { $pfxList.Add($sp.Substring(4)) }
            }
            $profilesMap[$pKey] = @{
                Key    = $pKey
                Family = $info.Family
                Vendor = $info.Vendor
                Fw     = $info.Firmware
                Tok    = $fwTok
                TokStr = ($fwTok -join ',')
                Exact  = $exactSet
                Pfx    = $pfxList.ToArray()
                Hits   = New-Object System.Collections.Generic.List[object]
                Seen   = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            }
        }
        $devProfiles.Add([pscustomobject]@{ Device = $d; ProfileKey = $pKey; Info = $info })
    }

    if ($profilesMap.Count -eq 0) { return @() }

    # Verifica quais perfis ainda nao estao em MatchCache
    $pendingProfiles = @($profilesMap.Values | Where-Object { -not $Db.MatchCache.ContainsKey($_.Key) })

    if ($pendingProfiles.Count -gt 0) {
        $prodTargetCache = @{}
        $sepSemi = [string[]]@(';;')

        if ($Db.NvdCsvPath -and (Test-Path -LiteralPath $Db.NvdCsvPath -PathType Leaf)) {
            $parser = New-Object Microsoft.VisualBasic.FileIO.TextFieldParser($Db.NvdCsvPath, [System.Text.Encoding]::UTF8)
            try {
                $parser.TextFieldType = [Microsoft.VisualBasic.FileIO.FieldType]::Delimited
                $parser.SetDelimiters(',')
                $parser.HasFieldsEnclosedInQuotes = $true
                $isHeader = $true
                while (-not $parser.EndOfData) {
                    $f = $parser.ReadFields()
                    if ($isHeader) { $isHeader = $false; continue }
                    if ($null -eq $f -or $f.Length -lt 6 -or [string]::IsNullOrEmpty($f[5])) { continue }

                    $cveId = $f[0]
                    $matchedHere = 0
                    foreach ($seg in $f[5].Split($sepSemi, [System.StringSplitOptions]::RemoveEmptyEntries)) {
                        $p = $seg.Split('|')
                        if ($p.Length -lt 9) { continue }
                        # Ignora CPE de hardware puro ('h') e CPE sem versao e sem faixa (versao '-')
                        if ($p[0] -ceq 'h') { continue }
                        $hasRange = ($p[8] -ceq 'True')
                        if (-not $hasRange -and $p[3].Length -eq 0) { continue }

                        $ck = "$($p[1])|$($p[2])"
                        $tList = $prodTargetCache[$ck]
                        if ($null -eq $tList) {
                            $vn = $p[1].ToLowerInvariant() -replace '[^a-z0-9]', ''
                            $pn = $p[2].ToLowerInvariant() -replace '[^a-z0-9]', ''
                            $mList = New-Object System.Collections.Generic.List[object]
                            foreach ($tp in $pendingProfiles) {
                                if ($tp.Vendor -cne $vn) { continue }
                                $isMatch = $tp.Exact.ContainsKey($pn)
                                if (-not $isMatch) {
                                    foreach ($px in $tp.Pfx) {
                                        if ($pn.StartsWith($px, [System.StringComparison]::Ordinal)) { $isMatch = $true; break }
                                    }
                                }
                                if ($isMatch) { $mList.Add($tp) }
                            }
                            $tList = $mList.ToArray()
                            $prodTargetCache[$ck] = $tList
                        }
                        if ($tList.Length -eq 0) { continue }

                        foreach ($tp in $tList) {
                            if ($tp.Seen.Contains($cveId)) { continue }
                            $aff = $false
                            if (-not $hasRange) {
                                if ($p[3] -ceq $tp.TokStr) {
                                    $aff = $true
                                } elseif ($p[3].EndsWith(',0', [System.StringComparison]::Ordinal) -or $tp.TokStr.EndsWith(',0', [System.StringComparison]::Ordinal)) {
                                    $aff = ((Compare-StringTokenArrays ([string[]]$tp.Tok) ($p[3].Split(','))) -eq 0)
                                }
                            } else {
                                $fwTok = [string[]]$tp.Tok
                                $aff = $true
                                if ($p[4].Length -gt 0 -and (Compare-StringTokenArrays $fwTok ($p[4].Split(','))) -lt 0) { $aff = $false }
                                if ($aff -and $p[5].Length -gt 0 -and (Compare-StringTokenArrays $fwTok ($p[5].Split(','))) -le 0) { $aff = $false }
                                if ($aff -and $p[6].Length -gt 0 -and (Compare-StringTokenArrays $fwTok ($p[6].Split(','))) -gt 0) { $aff = $false }
                                if ($aff -and $p[7].Length -gt 0 -and (Compare-StringTokenArrays $fwTok ($p[7].Split(','))) -ge 0) { $aff = $false }
                            }

                            if ($aff) {
                                [void]$tp.Seen.Add($cveId)
                                $matchedHere++
                                $cvVal = $null
                                $tmpD = 0.0
                                if ($f[3].Length -gt 0 -and [double]::TryParse($f[3], [System.Globalization.NumberStyles]::Float, $inv, [ref]$tmpD)) {
                                    $cvVal = $tmpD
                                }
                                $tp.Hits.Add([pscustomobject]@{
                                    Id          = $cveId
                                    Published   = $f[1]
                                    Description = $f[2]
                                    Cvss        = $cvVal
                                    Severity    = $f[4]
                                })
                            }
                        }
                        if ($matchedHere -ge $pendingProfiles.Count) {
                            # Verifica se todos os perfis pendentes ja casaram com este CVE
                            $allDone = $true
                            foreach ($tp2 in $pendingProfiles) {
                                if (-not $tp2.Seen.Contains($cveId)) { $allDone = $false; break }
                            }
                            if ($allDone) { break }
                        }
                    }
                }
            } finally {
                $parser.Close()
            }
        } elseif ($Db.NvdJsonPath -and (Test-Path -LiteralPath $Db.NvdJsonPath -PathType Leaf)) {
            $nvdList = Get-Content -LiteralPath $Db.NvdJsonPath -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($cve in @($nvdList)) {
                foreach ($cp in @($cve.Cpes)) {
                    if ($cp.Part -eq 'h') { continue }
                    $hasR = [bool]$cp.HasRange
                    $vTokStr = if ($cp.PSObject.Properties['VerTok']) { [string]$cp.VerTok } else { ((Split-VersionStringTokens $cp.Version) -join ',') }
                    if (-not $hasR -and [string]::IsNullOrEmpty($vTokStr)) { continue }
                    $vn = ConvertTo-NormToken $cp.Vendor
                    $pn = ConvertTo-NormToken $cp.Product
                    foreach ($tp in $pendingProfiles) {
                        if ($tp.Vendor -cne $vn -or $tp.Seen.Contains($cve.Id)) { continue }
                        $isMatch = $tp.Exact.ContainsKey($pn)
                        if (-not $isMatch) {
                            foreach ($px in $tp.Pfx) { if ($pn.StartsWith($px, [System.StringComparison]::Ordinal)) { $isMatch = $true; break } }
                        }
                        if (-not $isMatch) { continue }
                        $fwTok = [string[]]$tp.Tok
                        $aff = $false
                        if (-not $hasR) {
                            $aff = ((Compare-StringTokenArrays $fwTok ($vTokStr.Split(','))) -eq 0)
                        } else {
                            $aff = $true
                            $sInc = if ($cp.PSObject.Properties['SIncTok']) { [string]$cp.SIncTok } else { ((Split-VersionStringTokens $cp.VersionStartIncluding) -join ',') }
                            $sExc = if ($cp.PSObject.Properties['SEctTok']) { [string]$cp.SEctTok } else { ((Split-VersionStringTokens $cp.VersionStartExcluding) -join ',') }
                            $eInc = if ($cp.PSObject.Properties['EIncTok']) { [string]$cp.EIncTok } else { ((Split-VersionStringTokens $cp.VersionEndIncluding) -join ',') }
                            $eExc = if ($cp.PSObject.Properties['EExcTok']) { [string]$cp.EExcTok } else { ((Split-VersionStringTokens $cp.VersionEndExcluding) -join ',') }
                            if ($sInc -and (Compare-StringTokenArrays $fwTok ($sInc.Split(','))) -lt 0) { $aff = $false }
                            if ($aff -and $sExc -and (Compare-StringTokenArrays $fwTok ($sExc.Split(','))) -le 0) { $aff = $false }
                            if ($aff -and $eInc -and (Compare-StringTokenArrays $fwTok ($eInc.Split(','))) -gt 0) { $aff = $false }
                            if ($aff -and $eExc -and (Compare-StringTokenArrays $fwTok ($eExc.Split(','))) -ge 0) { $aff = $false }
                        }
                        if ($aff) {
                            [void]$tp.Seen.Add($cve.Id)
                            $tp.Hits.Add([pscustomobject]@{
                                Id          = $cve.Id
                                Published   = $cve.Published
                                Description = $cve.Description
                                Cvss        = $cve.Cvss
                                Severity    = $cve.Severity
                            })
                        }
                    }
                }
            }
        }

        foreach ($tp in $pendingProfiles) {
            $Db.MatchCache[$tp.Key] = $tp.Hits.ToArray()
        }
    }

    # 2. Expande resultados por equipamento inventariado
    foreach ($dp in $devProfiles) {
        $d = $dp.Device
        $info = $dp.Info
        $hits = $Db.MatchCache[$dp.ProfileKey]
        if (-not $hits) { continue }
        foreach ($entry in $hits) {
            $kev  = $Db.Kev.ContainsKey($entry.Id)
            $epss = if ($Db.Epss.ContainsKey($entry.Id)) { [double]$Db.Epss[$entry.Id] } else { 0.0 }
            $allResults.Add([pscustomobject]@{
                Device    = $d.Hostname
                Ip        = $d.Ip
                Modelo    = $d.Modelo
                Firmware  = $info.Firmware
                OsFamily  = $info.Family
                CveId     = $entry.Id
                Cvss      = $entry.Cvss
                Severity  = $entry.Severity
                Kev       = $kev
                Epss      = $epss
                Summary   = $entry.Description
                Published = $entry.Published
            })
        }
    }

    return $allResults.ToArray()
}

function Find-DeviceVulnerabilities($Device, $Db) {
    return (Find-AllDeviceVulnerabilities -Devices @($Device) -Db $Db)
}
