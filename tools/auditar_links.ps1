# Auditoria do HTML servido nas paginas dos pacotes (AUR, Repology, OBS).
#
# Uso (PowerShell 5.1 ou 7):
#   powershell -ExecutionPolicy Bypass -File tools\auditar_links.ps1
#
# Para cada URL: status HTTP, X-Robots-Tag, meta robots e cada <a> que aponta
# para byten.com.br, com o atributo rel. Observacao: o AUR usa o Anubis, que
# entrega a clientes automatizados uma pagina de desafio com noindex,nofollow.
# Nesse caso o resultado nao representa a pagina do pacote; confira no
# navegador (Ctrl+U) e na Inspecao de URL do Google Search Console.

$Urls = @(
    'https://aur.archlinux.org/packages/python-byten-verify',
    'https://repology.org/project/python:byten-verify/information',
    'https://build.opensuse.org/package/show/home:byten/python-byten-verify'
)
if ($args.Count -gt 0) { $Urls = $args }

$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) byten-verify-auditoria/1.1.0'
$TodosConformes = $true

foreach ($Url in $Urls) {
    Write-Host ('=' * 78)
    Write-Host $Url
    try {
        $Resp = Invoke-WebRequest -Uri $Url -UserAgent $UA -UseBasicParsing -MaximumRedirection 5 -ErrorAction Stop
        $Status = [int]$Resp.StatusCode
        $Html = $Resp.Content
        $XRobots = $Resp.Headers['X-Robots-Tag']
    } catch {
        if ($_.Exception.Response) {
            $Status = [int]$_.Exception.Response.StatusCode
        } else {
            $Status = 0
        }
        $Html = ''
        $XRobots = $null
        Write-Host "  falha: $($_.Exception.Message)"
    }

    $Meta = [regex]::Matches($Html, '<meta[^>]+name\s*=\s*["''](robots|googlebot)["''][^>]*>', 'IgnoreCase') |
        ForEach-Object { $_.Value }
    $Links = [regex]::Matches($Html, '<a\s[^>]*href\s*=\s*"([^"]*byten\.com\.br[^"]*)"[^>]*>', 'IgnoreCase')

    Write-Host "  status HTTP:  $Status"
    Write-Host "  X-Robots-Tag: $(if ($XRobots) { $XRobots } else { '(ausente)' })"
    Write-Host "  meta robots:  $(if ($Meta) { $Meta -join ' ' } else { '(ausente)' })"

    $Conforme = ($Status -eq 200) -and ($Links.Count -gt 0)
    if (($Meta -join ' ') -match 'noindex' -or "$XRobots" -match 'noindex') { $Conforme = $false }
    if ($Html -match 'anubis' -and $Links.Count -eq 0) {
        Write-Host '  ATENCAO: pagina de desafio do Anubis, nao a pagina do pacote.'
        $Conforme = $false
    }
    foreach ($L in $Links) {
        $Tag = $L.Value
        $Rel = ''
        $M = [regex]::Match($Tag, 'rel\s*=\s*"([^"]*)"', 'IgnoreCase')
        if ($M.Success) { $Rel = $M.Groups[1].Value }
        $Segue = -not ($Rel -match '\b(nofollow|ugc|sponsored)\b')
        if (-not $Segue) { $Conforme = $false }
        Write-Host ("  <a href=""{0}""> rel=""{1}"" -> {2}" -f $L.Groups[1].Value, $Rel, $(if ($Segue) { 'segue' } else { 'NAO segue' }))
    }
    if ($Links.Count -eq 0) { Write-Host '  nenhum <a> apontando para byten.com.br' }
    Write-Host "  resultado:    $(if ($Conforme) { 'CONFORME' } else { 'NAO CONFORME' })"
    if (-not $Conforme) { $TodosConformes = $false }
}

if ($TodosConformes) { exit 0 } else { exit 1 }
