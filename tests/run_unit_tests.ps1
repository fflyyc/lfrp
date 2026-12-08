param(
    [switch]$Plaintext,
    [string]$BuildDirectory = (Join-Path ([IO.Path]::GetTempPath()) 'lfrp-unit-tests')
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
    if (-not (Test-Path -LiteralPath $vswhere -PathType Leaf)) {
        throw 'Visual Studio with the C++ toolset is required.'
    }
    $installation = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (-not $installation) {
        throw 'Visual Studio with the C++ toolset is required.'
    }
    & (Join-Path $installation 'Common7/Tools/Launch-VsDevShell.ps1') -Arch amd64 -HostArch amd64 -SkipAutomaticLocation
}

$codec = @('src/core/crypto/aes.cpp', 'src/core/packet_buffer.cpp', 'src/core/protocol/packet.cpp')
$stream = @('src/io/packet_stream.cpp', 'src/io/socket_state.cpp', 'src/io/sequence_state.cpp',
            'src/core/logging.cpp', 'src/platform/windows/socket_ops.cpp')
$selectSockets = @('src/io/socket_state.cpp', 'src/io/sequence_state.cpp', 'src/io/socket_connect.cpp',
                   'src/io/select/select_loop.cpp', 'src/io/select/select_windows.cpp',
                   'src/core/logging.cpp', 'src/platform/windows/socket_ops.cpp')
$testOptions = @()
if ($Plaintext) { $testOptions += '--plaintext' }

function Invoke-UnitTest([string]$Name, [string[]]$Sources, [string[]]$RunOptions) {
    $files = @((Join-Path $repo "tests/$Name.cpp")) + @($Sources | ForEach-Object { Join-Path $repo $_ })
    & cl.exe /nologo /std:c++17 /EHsc /source-charset:utf-8 "/I$repo/src" "/I$repo/src/platform/windows" "/Fe:$Name.exe" @files /link Ws2_32.lib
    if ($LASTEXITCODE -ne 0) { throw "Compilation failed for $Name." }
    & (Join-Path (Get-Location) "$Name.exe") @RunOptions
    if ($LASTEXITCODE -ne 0) { throw "Tests failed in $Name." }
}

$BuildDirectory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BuildDirectory)
[IO.Directory]::CreateDirectory($BuildDirectory) | Out-Null
Push-Location -LiteralPath $BuildDirectory
try {
    Invoke-UnitTest 'packet_golden' $codec $testOptions
    Invoke-UnitTest 'packet_stream_tests' ($codec + $stream) $testOptions
    Invoke-UnitTest 'select_socket_tests' $selectSockets
} finally {
    Pop-Location
}
