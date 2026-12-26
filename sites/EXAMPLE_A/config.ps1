# ============================================================
# SITE CONFIG TEMPLATE - copie esta pasta para cada filial real
# (ex: sites\FILIAL_SP\config.ps1), ajuste os dados abaixo e
# defina $Habilitado = $true.
# ============================================================

# Seguranca: o template EXAMPLE_A vem desabilitado por padrao para nunca
# disparar scan/login SSH acidental contra uma faixa de exemplo.
$Habilitado = $false

# Nome da filial/planta - usado no nome dos relatorios gerados
$Planta = "EXAMPLE_A"            # <<< PREENCHER

# Range IPv4 (ou CIDR em $IpInicio com $IpFim = "") dos switches Cisco (limite: 1024 IPs)
$IpInicio = "192.168.10.1"       # <<< PREENCHER (primeiro IP ou ex: "192.168.10.0/24")
$IpFim    = "192.168.10.50"      # <<< PREENCHER (ultimo IP)

# Porta SSH dos switches
$SshPort = 22

# OPCIONAL: coletar somente alguns switches especificos (comente para coletar todos com SSH OK)
# $IpsColetar = @("192.168.10.2", "192.168.10.5")

# OPCIONAL: lista customizada de comandos somente-leitura.
# AVISO: apenas comandos 'show ...' sem metacaracteres sao permitidos.
# $Comandos = @("show version", "show vlan brief", "show cdp neighbors detail")
