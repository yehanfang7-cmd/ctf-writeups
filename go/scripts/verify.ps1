<#
.SYNOPSIS
  Automated regression for the hardening acceptance checklist (spec §10).
  Builds, backfills integrity, then asserts every machine-checkable item.

.DESCRIPTION
  Runs end-to-end and prints PASS/FAIL per check. Non-zero exit if any FAIL.
  Covers the items that do NOT need a real debugger / VMProtect / signing:
    - strings scrub (symbols, paths, username)
    - sensitive plaintext absent (layer 3)
    - layer 5: the algorithm's coefficients are absent from the client exe
      (and present in the server exe, proving the byte scan works)
    - online-licensed output (computed by the backend) diverges from the
      local preview; offline token / tampered exe get only the preview
    - tampering .text triggers silent degrade (layer 4)
    - go test ./... green

.PARAMETER Dev
  Verify the plain (-Dev) build instead of the garbled one. The strings-scrub
  checks are EXPECTED to fail on a -Dev build (no garble); they are reported as
  informational there, not counted as failures.

.EXAMPLE
  powershell -File scripts\verify.ps1
#>
param([switch]$Dev)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

# ---- toolchain ----
$go = $null
foreach ($c in @("go","C:\Program Files\Go\bin\go.exe","$env:LOCALAPPDATA\Programs\Go\bin\go.exe")) {
  if (Get-Command $c -ErrorAction SilentlyContinue) { $go = (Get-Command $c).Source; break }
  if (Test-Path $c) { $go = $c; break }
}
if (-not $go) { throw "Go toolchain not found." }
$env:Path = "$(Split-Path $go);$env:USERPROFILE\go\bin;$env:Path"
$env:CGO_ENABLED = "1"

$script:fails = 0
$script:series = "0.9,1.3,0.7,1.1,0.6,1.4,0.8,1.2"
function Check($name, [bool]$ok, [string]$detail = "") {
  $tag = if ($ok) { "PASS" } else { "FAIL"; $script:fails++ }
  $color = if ($ok) { "Green" } else { "Red" }
  Write-Host ("  [{0}] {1}" -f $tag, $name) -ForegroundColor $color
  if ($detail) { Write-Host ("         {0}" -f $detail) -ForegroundColor DarkGray }
}
function Info($name, [bool]$ok, [string]$detail = "") {
  $tag = if ($ok) { "ok  " } else { "info" }
  Write-Host ("  [{0}] {1}" -f $tag, $name) -ForegroundColor DarkGray
  if ($detail) { Write-Host ("         {0}" -f $detail) -ForegroundColor DarkGray }
}

Write-Host "==> go test ./..." -ForegroundColor Cyan
& $go test ./... 2>&1 | Out-Null
Check "go test ./... green" ($LASTEXITCODE -eq 0)

Write-Host "==> building" -ForegroundColor Cyan
$exe = "bin\sentinel_verify.exe"
New-Item -ItemType Directory -Force -Path bin | Out-Null
if (Test-Path (Join-Path $root 'build\secrets.src.json')) {
    & $go run ./tools/securegen | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "securegen failed" }
} else {
    # CI: plaintext source is gitignored; use the committed ciphertext as-is.
    Write-Host "  [INFO] build/secrets.src.json absent - using committed internal/appsecrets/secrets_gen.go"
}
if ($Dev) {
  & $go build -o $exe ./cmd/sentinel
} else {
  if (-not (Get-Command garble -ErrorAction SilentlyContinue)) { throw "garble not found." }
  & garble -literals -tiny build -ldflags "-s -w" -trimpath -o $exe ./cmd/sentinel
}
if ($LASTEXITCODE -ne 0) { throw "build failed" }

# ---- strings scrub ----
Write-Host "==> §10 strings scrub" -ForegroundColor Cyan
$txt = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($exe))
$symbols = @("ComputeSignal","CriticalCombine","parseToken","sentinel/internal/license")
# Source-path leak: derive from where the repo actually lives (not a hard-coded
# folder), in both slash styles since Go records paths with forward slashes.
$paths   = @($env:USERNAME, $root, ($root -replace '\\','/')) | Where-Object { $_ }
$secrets = @("feature.algo.full_precision","api.sentinel-licensing","s3nt1nel::grant","d3v1ce-fp")

$symLeak  = @($symbols | Where-Object { $txt.Contains($_) })
$pathLeak = @($paths   | Where-Object { $txt.Contains($_) })
$secLeak  = @($secrets | Where-Object { $txt.Contains($_) })

if ($Dev) {
  Info "symbols scrubbed (N/A on -Dev build)" ($symLeak.Count -eq 0) ("leaked: " + ($symLeak -join ", "))
  Info "paths scrubbed (N/A on -Dev build)"   ($pathLeak.Count -eq 0) ("leaked: " + ($pathLeak -join ", "))
} else {
  Check "function symbols scrubbed" ($symLeak.Count -eq 0) ("leaked: " + ($symLeak -join ", "))
  Check "paths/username scrubbed"   ($pathLeak.Count -eq 0) ("leaked: " + ($pathLeak -join ", "))
}
# Layer-3 secrets must be absent in BOTH build modes (plaintext never compiled).
Check "sensitive plaintext absent (layer 3)" ($secLeak.Count -eq 0) ("leaked: " + ($secLeak -join ", "))

# ---- layer 5: the algorithm must not be in the client ----
Write-Host "==> layer 5 algorithm absent from client" -ForegroundColor Cyan
$latin1 = [Text.Encoding]::GetEncoding(28591)
$coeffs = @(0.6180339887, 1.2720196495, 0.3819660113, 2.0581710272)
function CoeffHits([string]$file) {
  $hay = $latin1.GetString([IO.File]::ReadAllBytes($file))
  @($coeffs | Where-Object { $hay.Contains($latin1.GetString([BitConverter]::GetBytes([double]$_))) }).Count
}
$serverExe = "bin\sentinel_verify_server.exe"
& $go build -o $serverExe ./cmd/sentinel-server
if ($LASTEXITCODE -ne 0) { throw "server build failed" }
$cHits = CoeffHits $exe
$sHits = CoeffHits $serverExe
Check "coefficients absent from client exe" ($cHits -eq 0) ("client hits=$cHits/4")
Check "coefficients present in server exe (scan sanity)" ($sHits -eq 4) ("server hits=$sHits/4")

# The server's Ed25519 signing seed must not be in the client either: with it,
# anyone could mint licenses. (The client embeds only the public key.)
$seedHex = ([regex]::Match((Get-Content internal/backend/config.go -Raw), 'devSeed = "([0-9a-f]{64})"')).Groups[1].Value
$seed = [byte[]]::new(32); for ($i = 0; $i -lt 32; $i++) { $seed[$i] = [Convert]::ToByte($seedHex.Substring($i*2,2),16) }
$seedForms = @($latin1.GetString($seed), $seedHex)   # raw bytes and the hex source form
function SeedHits([string]$file) {
  $hay = $latin1.GetString([IO.File]::ReadAllBytes($file))
  @($seedForms | Where-Object { $hay.Contains($_) }).Count
}
$cSeed = SeedHits $exe
$sSeed = SeedHits $serverExe
Check "signing key absent from client exe" ($cSeed -eq 0) ("client hits=$cSeed/2")
Check "signing key present in server exe (scan sanity)" ($sSeed -ge 1) ("server hits=$sSeed/2")

# ---- integrity backfill ----
Write-Host "==> layer 4 integrity backfill" -ForegroundColor Cyan
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\backfill-integrity.ps1 -Path $exe | Out-Null
Check "integrity baseline backfilled" ($LASTEXITCODE -eq 0)

# ---- functional scenarios ----
Write-Host "==> §10 functional scenarios" -ForegroundColor Cyan
$tok = (& $go run ./tools/mocklicense mint 2>$null | Select-Object -Last 1).Trim()
function Signal($file, $argv) {
  $out = (& $file @argv 2>$null | Out-String)
  if ($out -match 'signal=([\-0-9.]+)') { return [double]$Matches[1] }
  return $null
}
# Start the backend on a free loopback port.
$port = Get-Random -Minimum 20000 -Maximum 60000
$server = Start-Process -FilePath $serverExe -ArgumentList "-addr","127.0.0.1:$port" -PassThru -WindowStyle Hidden
$env:SENTINEL_API_BASE = "http://127.0.0.1:$port"
try {
  $up = $false
  for ($i = 0; $i -lt 50 -and -not $up; $i++) {
    try { $c = New-Object Net.Sockets.TcpClient; $c.Connect("127.0.0.1", $port); $c.Close(); $up = $true } catch { Start-Sleep -Milliseconds 100 }
  }
  Check "backend started" $up ("port=$port")

  $unl = Signal $exe @("--series",$script:series)
  $off = Signal $exe @("--token",$tok,"--series",$script:series)
  $lic = Signal $exe @("--online","--token",$tok,"--series",$script:series)
  $bad = Signal $exe @("--online","--token","garbage.deadbeef","--series",$script:series)
  $foreign = (& $go run ./tools/mocklicense mint-foreign 2>$null | Select-Object -Last 1).Trim()
  $frg = Signal $exe @("--online","--token",$foreign,"--series",$script:series)
  Check "online-licensed (backend) output differs from preview" ($null -ne $lic -and $null -ne $unl -and $lic -ne $unl) ("online=$lic preview=$unl")
  Check "online-licensed output is full precision (not 1/8-quantised)" ($null -ne $lic -and ($lic * 8) -ne [math]::Round($lic * 8)) ("online=$lic")
  Check "offline token gets only the preview (no local algorithm)" ($off -eq $unl) ("offline-token=$off preview=$unl")
  Check "forged token online gets only the preview" ($bad -eq $unl) ("forged=$bad preview=$unl")
  Check "token signed by a foreign key gets only the preview" ($frg -eq $unl) ("foreign=$frg preview=$unl")

  # tamper a .text padding byte -> expect degrade to the preview even online
  $b = [IO.File]::ReadAllBytes($exe)
  $peOff=[BitConverter]::ToInt32($b,0x3C); $optSize=[BitConverter]::ToUInt16($b,$peOff+20); $num=[BitConverter]::ToUInt16($b,$peOff+6); $st=$peOff+24+$optSize
  $ptr=0;$sz=0
  for($i=0;$i -lt $num;$i++){$o=$st+$i*40;$n=[Text.Encoding]::ASCII.GetString($b,$o,8).TrimEnd([char]0);if($n -eq '.text'){$ptr=[BitConverter]::ToUInt32($b,$o+20);$sz=[BitConverter]::ToUInt32($b,$o+16)}}
  $b[[int]$ptr+[int]$sz-6] = $b[[int]$ptr+[int]$sz-6] -bxor 0xFF
  $tamExe = "bin\sentinel_verify_tampered.exe"
  [IO.File]::WriteAllBytes($tamExe,$b)
  $tam = Signal $tamExe @("--online","--token",$tok,"--series",$script:series)
  Check "tampered .text triggers silent degrade (even online)" ($null -ne $tam -and $tam -eq $unl) ("tampered=$tam (expected preview=$unl)")

  # Layer 4 under a real Win32 debugger (tools/minidbg: DEBUG_ONLY_THIS_PROCESS,
  # pumps events only). A licensed online run must silently fall back to the
  # preview. Control: the same debugger relays an unlicensed run unchanged,
  # so a broken debugger cannot masquerade as detection.
  $dbgExe = "bin\sentinel_verify_minidbg.exe"
  & $go build -o $dbgExe ./tools/minidbg
  if ($LASTEXITCODE -ne 0) { throw "minidbg build failed" }
  $dbgCtl = Signal $dbgExe @($exe,"--series",$script:series)
  $dbgLic = Signal $dbgExe @($exe,"--online","--token",$tok,"--series",$script:series)
  Check "debugger relays output (control)" ($null -ne $dbgCtl -and $dbgCtl -eq $unl) ("debugged-unlicensed=$dbgCtl preview=$unl")
  Check "debugger attached -> licensed online run gets only the preview" ($null -ne $dbgLic -and $dbgLic -eq $unl) ("debugged-licensed=$dbgLic (expected preview=$unl, normal licensed=$lic)")
  # Naive anti-anti-debug: PEB.BeingDebugged cleared (IsDebuggerPresent lies),
  # kernel debug port/object still visible -> the NtQueryInformationProcess
  # probes must still catch it.
  $dbgPeb = Signal $dbgExe @("-hide-peb",$exe,"--online","--token",$tok,"--series",$script:series)
  Check "PEB-hidden debugger still detected (debug port/object probes)" ($null -ne $dbgPeb -and $dbgPeb -eq $unl) ("hide-peb-licensed=$dbgPeb (expected preview=$unl)")
} finally {
  if ($server -and -not $server.HasExited) { Stop-Process -Id $server.Id -Force }
  Remove-Item Env:SENTINEL_API_BASE -ErrorAction SilentlyContinue
}

# ---- cleanup ----
Start-Sleep -Milliseconds 300
Remove-Item $exe,$tamExe,$serverExe,$dbgExe -ErrorAction SilentlyContinue

Write-Host ""
if ($script:fails -eq 0) {
  Write-Host "ALL CHECKS PASSED" -ForegroundColor Green
  exit 0
} else {
  Write-Host ("$($script:fails) CHECK(S) FAILED") -ForegroundColor Red
  exit 1
}
