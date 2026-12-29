$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$project = Get-Item -LiteralPath $env:MOD_PROJECT
if ($project.Extension -ne '.csproj' -or $env:CONFIG -notmatch '^(Debug|Release)$') { throw 'Expected a .csproj and Debug or Release' }
$options = @('-p:DeployToGame=false', '-p:Deploy=false')
if ($env:MANAGED) {
    $dir = (Get-Item -LiteralPath $env:MANAGED).FullName
    $assembly = Join-Path $dir 'Seapower-Scripts.dll'
    $hash = (Get-FileHash -LiteralPath $assembly -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($env:EXPECTED -and $hash -ne $env:EXPECTED) { throw 'Unexpected game revision' }
    $options += @("-p:GameManaged=$dir", "-p:ManagedDir=$dir")
} elseif ($env:EXPECTED) {
    throw 'A game hash needs a local Managed directory'
}
dotnet build $project.FullName -c $env:CONFIG @options
if ($env:MANAGED) {
    if ((Get-FileHash -LiteralPath $assembly).Hash -ne $hash) { throw 'Game changed during build' }
    "game-hash=$hash" | Add-Content -LiteralPath $env:GITHUB_OUTPUT
}
