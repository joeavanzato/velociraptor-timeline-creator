# Cross-compiles one zipped release per OS into .\build
# ponytail: mac is arm64 only (Apple Silicon); add a darwin/amd64 entry if Intel Macs need support
$ErrorActionPreference = 'Stop'
$targets = @(
    @{ GOOS = 'windows'; GOARCH = 'amd64'; Ext = '.exe' },
    @{ GOOS = 'linux';   GOARCH = 'amd64'; Ext = '' },
    @{ GOOS = 'darwin';  GOARCH = 'arm64'; Ext = '' }
)
try {
    $env:CGO_ENABLED = '0'
    foreach ($t in $targets) {
        $env:GOOS = $t.GOOS; $env:GOARCH = $t.GOARCH
        $name = "velo-timeline-creator-$($t.GOOS)-$($t.GOARCH)"
        $bin = "build/$name/velo-timeline-creator$($t.Ext)"
        go build -trimpath -ldflags '-s -w' -o $bin .
        if ($LASTEXITCODE -ne 0) { throw "build failed for $($t.GOOS)/$($t.GOARCH)" }
        Compress-Archive -Path $bin -DestinationPath "build/$name.zip" -Force
        Remove-Item -Recurse "build/$name"
        Write-Host "built build/$name.zip"
    }
} finally {
    # env vars outlive the script in the caller's session; don't leave a stray GOOS behind
    Remove-Item env:GOOS, env:GOARCH, env:CGO_ENABLED -ErrorAction SilentlyContinue
}
