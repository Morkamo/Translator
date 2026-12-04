[CmdletBinding()]
param([string]$Version='0.3.0',[string]$Go='go',[switch]$Offline)
$ErrorActionPreference='Stop'
if($Version -notmatch '^\d+\.\d+\.\d+$'){throw 'Invalid version'}
Set-Location $PSScriptRoot
$env:GOENV='off'
if($Offline){$env:GOPROXY='off';$env:GOSUMDB='off'}
$env:GOCACHE=Join-Path $PSScriptRoot '.work\cache'
$env:GOTMPDIR=Join-Path $PSScriptRoot '.work\tmp'
$env:GOTELEMETRYDIR=Join-Path $PSScriptRoot '.work\telemetry'
$stage=Join-Path $PSScriptRoot ('.work\release-'+[guid]::NewGuid().ToString('N'))
$out=Join-Path $PSScriptRoot ('release\v'+$Version)
$client=Join-Path $stage 'client';$server=Join-Path $stage 'server'
New-Item -ItemType Directory -Force $out,$client,$server,$env:GOTMPDIR | Out-Null
Add-Type -AssemblyName System.IO.Compression.FileSystem
function Zip-Directory($Source,$Target){
 if(Test-Path -LiteralPath $Target){Remove-Item -LiteralPath $Target}
 [IO.Compression.ZipFile]::CreateFromDirectory($Source,$Target,[IO.Compression.CompressionLevel]::Optimal,$false)
}
$oldOS=$env:GOOS;$oldArch=$env:GOARCH
try{
 $env:GOOS='windows';$env:GOARCH='amd64'
 & $Go build -trimpath -ldflags "-H=windowsgui -X main.buildVersion=$Version" -o (Join-Path $client 'Translator.exe') .
 if($LASTEXITCODE){throw 'Windows build failed'}
 Copy-Item packaging\client\README.txt,packaging\client\client.example.json $client
 $clientZip=Join-Path $out "translator-client-v$Version-windows-amd64.zip"
 Zip-Directory $client $clientZip
 Copy-Item -LiteralPath $clientZip -Destination tools\setup\payload\client.zip
 & $Go build -trimpath -ldflags "-H=windowsgui -X main.version=$Version" -o (Join-Path $out "Translator-Setup-v$Version-windows-amd64.exe") ./tools/setup
 if($LASTEXITCODE){throw 'Setup build failed'}
 $env:GOOS='linux'
 & $Go build -trimpath -ldflags "-X main.buildVersion=$Version" -o (Join-Path $server 'translator') .
 if($LASTEXITCODE){throw 'Linux build failed'}
 foreach($name in @('install.sh','README.md')){
  $text=[IO.File]::ReadAllText((Join-Path $PSScriptRoot "packaging\server\$name")).Replace("`r`n","`n")
  [IO.File]::WriteAllText((Join-Path $server $name),$text,[Text.UTF8Encoding]::new($false))
 }
 & tar.exe -czf (Join-Path $out "translator-server-v$Version-linux-amd64.tar.gz") -C $server .
 if($LASTEXITCODE){throw 'Server archive failed'}
 Copy-Item -LiteralPath (Join-Path $server 'install.sh') -Destination (Join-Path $out 'install.sh')
 $source=Join-Path $stage 'source';New-Item -ItemType Directory -Force $source | Out-Null
 Get-ChildItem -File -Filter '*.go' | Copy-Item -Destination $source
 Copy-Item go.mod,go.sum,Build.ps1 $source
 Copy-Item packaging,.github -Destination $source -Recurse
 foreach($file in @(Get-ChildItem tools -Recurse -File -Filter '*.go')){
  $relative=$file.FullName.Substring($PSScriptRoot.Length+1)
  $destination=Join-Path $source $relative
  New-Item -ItemType Directory -Force (Split-Path $destination) | Out-Null
  Copy-Item -LiteralPath $file.FullName -Destination $destination
 }
 New-Item -ItemType Directory -Force (Join-Path $source 'tools\setup\payload')|Out-Null
 Copy-Item tools\setup\payload\README.txt (Join-Path $source 'tools\setup\payload\README.txt')
 foreach($name in @('README.md','.gitignore','.gitattributes','AGENTS.md','LICENSE')){
  if(Test-Path -LiteralPath $name){Copy-Item -LiteralPath $name -Destination (Join-Path $source $name)}
 }
 Zip-Directory $source (Join-Path $out "translator-source-v$Version.zip")
 $sums=@(Get-ChildItem -LiteralPath $out -File | Where-Object {$_.Name -ne 'SHA256SUMS'} | Sort-Object Name | ForEach-Object {"$((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant())  $($_.Name)"})
 [IO.File]::WriteAllLines((Join-Path $out 'SHA256SUMS'),$sums,[Text.UTF8Encoding]::new($false))
 $public=Join-Path $PSScriptRoot ('packages\v'+$Version)
 New-Item -ItemType Directory -Force $public | Out-Null
 foreach($name in @("Translator-Setup-v$Version-windows-amd64.exe","translator-server-v$Version-linux-amd64.tar.gz",'install.sh')){
  Copy-Item -LiteralPath (Join-Path $out $name) -Destination (Join-Path $public $name)
 }
 $publicSums=@(Get-ChildItem -LiteralPath $public -File | Where-Object {$_.Name -ne 'SHA256SUMS'} | Sort-Object Name | ForEach-Object {"$((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant())  $($_.Name)"})
 [IO.File]::WriteAllLines((Join-Path $public 'SHA256SUMS'),$publicSums,[Text.UTF8Encoding]::new($false))
 Write-Host "Release ready: $out; public installers: $public"
}finally{$env:GOOS=$oldOS;$env:GOARCH=$oldArch}
