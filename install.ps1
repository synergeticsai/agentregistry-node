# Agent Registry node installer (Windows, PowerShell). Same steps as install.sh: writes .env, builds and starts
# the node, and waits until it is online. With -Token it asks nothing. Safe to run again: it keeps your settings and your node's keys.
#
#   .\install.ps1
#   .\install.ps1 -Token arj_...                    no domain needed: a free https address made from your public IP
#   .\install.ps1 -Token arj_... -Label my-node -Domain node.example.com
#   .\install.ps1 -Token arj_... -Label my-node -PublicUrl https://node.example.com
#   .\install.ps1 -Reconfigure
# -AutoUpdate / -NoAutoUpdate are accepted, but automatic updates work on Linux only: the script then only says so.
# If Windows blocks the script: powershell -ExecutionPolicy Bypass -File .\install.ps1
param(
  [string]$Token = "",
  [string]$Label = "",
  [string]$Domain = "",
  [string]$PublicUrl = "",
  [string]$Hub = "",
  [switch]$Reconfigure,
  [switch]$AutoUpdate,
  [switch]$NoAutoUpdate
)
$ErrorActionPreference = "Continue"
Set-Location -LiteralPath $PSScriptRoot

function Ok([string]$m) { Write-Host "OK  $m" -ForegroundColor Green }
function Fail([string]$m) { Write-Host "X   $m" -ForegroundColor Red; exit 1 }
function Ask([string]$prompt, [string]$default = "") {
  $p = if ($default) { "$prompt [$default]" } else { $prompt }
  $a = Read-Host $p
  if ([string]::IsNullOrWhiteSpace($a)) { $default } else { $a.Trim() }
}
function Test-Token([string]$v) { $v -cmatch '^arj_[A-Za-z0-9_-]{43}$' }
function Test-Label([string]$v) { $v -match '^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$' }
function Test-Domain([string]$v) { $v -match '^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$' }
function Test-Url([string]$v) { $v -match '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?/?$' }
function Invoke-Quiet([scriptblock]$b) { try { & $b *> $null; $LASTEXITCODE -eq 0 } catch { $false } }

function Warn([string]$m) { Write-Host "!   $m" -ForegroundColor Yellow }
$FreeDns = if ($env:AR_FREE_DNS) { $env:AR_FREE_DNS } else { "sslip.io" }
function Get-PublicIp {
  foreach ($u in "https://checkip.amazonaws.com", "https://api.ipify.org", "https://ipv4.icanhazip.com") {
    try { $ip = "$((Invoke-WebRequest -UseBasicParsing -TimeoutSec 8 -Uri $u).Content)".Trim(); if ($ip -match '^(\d{1,3}\.){3}\d{1,3}$') { return $ip } } catch { }
  }
  return ""
}
# everything is checked before anything is started, so a typo never costs a join token
$Auto = [bool]$Token
if ($Auto -and -not (Test-Token $Token)) { Fail "That is not a join token (arj_ followed by 43 characters). Copy the whole command from the Node console again." }
if ($Domain -and -not (Test-Domain $Domain)) { Fail "-Domain takes a domain name only, for example node.example.com." }
if ($PublicUrl -and -not (Test-Url $PublicUrl)) { Fail "-PublicUrl takes an https address with no path, for example https://node.example.com." }
if ($Label -and -not (Test-Label $Label)) { Fail "-Label takes 1-63 letters, digits, dots, dashes or underscores, no spaces." }
if ($Hub -and $Hub -notmatch '^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?/?$') { Fail "-Hub takes the network's address, for example https://agentregistry.example.com." }

Write-Host "Agent Registry node installer" -ForegroundColor White
if ($AutoUpdate) { Warn "Automatic updates work on Linux only. The Node console tells you when a new version is out; paste a new install command from there to update." }
Write-Host ""

# 1. Docker
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Fail "Docker is not installed. Install Docker Desktop from https://docs.docker.com/get-docker/ and run this again." }
if (-not (Invoke-Quiet { docker compose version })) { Fail "Docker Compose v2 is missing (the 'docker compose' command). Update Docker Desktop and run this again." }
if (-not (Invoke-Quiet { docker info })) { Fail "Docker is not running. Start Docker Desktop, wait until it says it is running, and run this again." }
Ok "Docker is ready"

# 2. Settings
if ((Test-Path .env) -and -not $Reconfigure -and -not ($Token + $Label + $Domain + $PublicUrl)) {
  Ok "Using the settings in .env (run .\install.ps1 -Reconfigure to change them)"
} else {
  if (-not $Auto) {
    Write-Host ""
    Write-Host "You need a join token: sign in at https://agentregistry-stg.synergetics.ai/app and open the Node console."
    Write-Host "Its install command holds the token (arj_...). It works once and is valid for 24 hours."
  }
  while (-not (Test-Token $Token)) {
    if ($Token) { Write-Host "That is not a join token (arj_ followed by 43 characters)." -ForegroundColor Red }
    $Token = Ask "Join token"
  }
  # run again with a new token and no address: the address this node already has stays
  if ($Auto -and -not ($Domain + $PublicUrl) -and (Test-Path .env)) {
    foreach ($l in Get-Content .env) {
      if ($l -match '^NODE_DOMAIN=(.+)$') { $Domain = $Matches[1] } elseif ($l -match '^PUBLIC_URL=(.+)$') { $PublicUrl = $Matches[1] }
      elseif ($l -match '^NODE_LABEL=(.+)$' -and -not $Label) { $Label = $Matches[1] }
    }
    if ($Domain) { $PublicUrl = "" }
  }
  if ($Auto -and -not ($Domain + $PublicUrl)) {
    $ip = Get-PublicIp
    if (-not $ip) { Fail "This machine's public IP address could not be found, so the node cannot get a free address. Nothing was started and your token is unused. Run the command again with -Domain or -PublicUrl." }
    $Domain = ($ip -replace '\.', '-') + "." + $FreeDns
    Ok "No domain given: your node's address is https://$Domain (free, made from this machine's IP $ip)"
    Warn "Your router or cloud firewall must send ports 80 and 443 of $ip to this machine, and the IP must stay the same."
  }
  if ($Domain -and (Get-Command Resolve-DnsName -ErrorAction SilentlyContinue) -and -not (Resolve-DnsName -Name $Domain -Type A -ErrorAction SilentlyContinue)) {
    Fail "$Domain does not point anywhere yet. Create a DNS A record for it with this machine's public IP, wait a few minutes, then run the same command again. Nothing was started and your token is unused."
  }
  if (-not ($Domain + $PublicUrl)) {
    Write-Host ""
    Write-Host "Clients reach your node over https. Choose one:"
    Write-Host "  1) I have a domain pointing at this machine (ports 80 and 443 open): get a certificate automatically"
    Write-Host "  2) I already have an https address that forwards to port 8443 here (my own proxy or a tunnel)"
    $choice = Ask "1 or 2" "1"
  } elseif ($Domain) { $choice = "1" } else { $choice = "2" }
  switch ($choice) {
    "1" {
      while (-not (Test-Domain $Domain)) {
        if ($Domain) { Write-Host "Enter a domain name only, for example node.example.com." -ForegroundColor Red }
        $Domain = Ask "Domain"
      }
      $PublicUrl = "https://$Domain"
    }
    "2" {
      $Domain = ""
      while (-not (Test-Url $PublicUrl)) {
        if ($PublicUrl) { Write-Host "Enter an https address with no path, for example https://node.example.com." -ForegroundColor Red }
        $PublicUrl = Ask "Public https address"
      }
      $PublicUrl = $PublicUrl.TrimEnd("/")
    }
    default { Fail "Choose 1 or 2." }
  }
  # the name on the Nodes page: press Enter to use the domain
  $hostName = ($PublicUrl -replace '^https://', '') -replace ':.*$', ''
  if ($Auto -and -not $Label) { $Label = $hostName.Substring(0, [Math]::Min(63, $hostName.Length)) }
  while (-not (Test-Label $Label)) {
    if ($Label) { Write-Host "Use 1-63 letters, digits, dots, dashes or underscores, no spaces." -ForegroundColor Red }
    $Label = Ask "Node name on the Nodes page" $hostName
  }
  $lines = @(
    "# Written by install.ps1. Keep this file private: it holds your join token.",
    "AR_JOIN_TOKEN=$Token"
  )
  if ($Domain) { $lines += "NODE_DOMAIN=$Domain"; $lines += "COMPOSE_PROFILES=https" } else { $lines += "PUBLIC_URL=$PublicUrl" }
  if ($Label -ne $hostName) { $lines += "NODE_LABEL=$Label" }
  if ($Hub) { $lines += "API_URL=$($Hub.TrimEnd('/'))" }
  # only this installer's own lines are replaced: anything you added (key passphrase, RPC, port, ...) stays, and the
  # file as it was is kept in .env.bak
  if (Test-Path .env) {
    Copy-Item .env .env.bak -Force
    $own = '^(# Written by install|AR_JOIN_TOKEN=|NODE_DOMAIN=|COMPOSE_PROFILES=|PUBLIC_URL=|NODE_LABEL=' + $(if ($Hub) { '|API_URL=' } else { '' }) + ')'
    $lines += @(Get-Content .env | Where-Object { $_ -cnotmatch $own })
  }
  [System.IO.File]::WriteAllText((Join-Path $PSScriptRoot ".env"), ($lines -join "`n") + "`n")
  Ok "Settings saved in .env"
}

# 3. Build and start
Write-Host ""
Write-Host "Downloading and starting the node..."
$log = Join-Path $PSScriptRoot "build.log"
# the published image when it can be pulled; otherwise `up` builds it from this folder (a few minutes, once)
docker compose pull --quiet --ignore-pull-failures *> $null
# only what the node logs from now on counts below: an error from an earlier run must not stop this one
$since = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
docker compose up -d *> $log
if ($LASTEXITCODE -ne 0) { Get-Content $log -Tail 20; Fail "The build or start failed (full output in build.log)." }
Remove-Item $log -ErrorAction SilentlyContinue
Ok "Node started"

# 4. Wait until it answers
Write-Host "Waiting for the node to join the network and come online..."
$probe = "fetch('http://127.0.0.1:8443/health').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"
for ($i = 0; $i -lt 60; $i++) {
  if (Invoke-Quiet { docker compose exec -T node node -e $probe }) {
    $pub = ((Get-Content .env | Where-Object { $_ -like "PUBLIC_URL=*" }) -replace '^PUBLIC_URL=', '')
    if (-not $pub) { $pub = "https://" + ((Get-Content .env | Where-Object { $_ -like "NODE_DOMAIN=*" }) -replace '^NODE_DOMAIN=', '') }
    Write-Host ""
    Ok "Your node is running."
    $reached = $false
    Write-Host "Checking $pub (the certificate can take a minute)..."
    for ($j = 0; $j -lt 24 -and -not $reached; $j++) {
      try { Invoke-WebRequest -UseBasicParsing -TimeoutSec 8 -Uri "$pub/health" | Out-Null; $reached = $true } catch { Start-Sleep -Seconds 5 }
    }
    if ($reached) { Ok "$pub answers" } else {
      Warn "$pub does not answer yet, so others cannot reach your node. Open ports 80 and 443 to the internet (firewall, router)."
      Warn "It then starts to work by itself. Details: docker compose logs https"
    }
    Write-Host ""
    Write-Host "  Next            go back to the Node console: it shows your node and the last two steps (wallet, stake)"
    Write-Host "  Public address  $pub  (check from another network: curl $pub/health)"
    Write-Host "  Nodes page      https://agentregistry-stg.synergetics.ai/nodes  (shows online within a few minutes)"
    Write-Host "  Logs            docker compose logs -f node"
    Write-Host "  Stop / start    docker compose stop / docker compose start"
    Write-Host ""
    Write-Host "Back up the Docker volume 'agentregistry-node_node-data': it holds your node's keys."
    exit 0
  }
  $err = docker compose logs --no-log-prefix --since $since --tail 20 node 2>$null | Where-Object { $_ -like "error:*" } | Select-Object -Last 1
  if ($err) {
    $hint = if ($err -match 'join_disabled') { "The network is not accepting new nodes right now. Try again later; your settings are saved, so just run .\install.ps1" }
            elseif ($err -match 'token|join') { "Create a new join token in the Node console, then run: .\install.ps1 -Reconfigure" }
            elseif ($err -match 'PUBLIC_URL|endpoint') { "Check your https address, then run: .\install.ps1 -Reconfigure" }
            else { "Full log: docker compose logs node" }
    docker compose stop node *> $null
    Fail ("The node stopped: " + ($err -replace '^error:\s*', '') + "`n    $hint")
  }
  Start-Sleep -Seconds 5
}
Fail "The node did not come online within 5 minutes. See: docker compose logs node"
