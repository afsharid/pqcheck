# Installs pqcheck from its GitHub release on Windows (Windows PowerShell
# 5.1 and PowerShell 7).
#
# Environment:
#   PQCHECK_VERSION      a release tag such as v0.1.0 (default: latest)
#   PQCHECK_INSTALL_DIR  where pqcheck.exe goes
#                        (default: %LOCALAPPDATA%\Programs\pqcheck)
#   PQCHECK_BASE_URL     the releases root (default:
#                        https://github.com/afsharid/pqcheck/releases);
#                        https, or http only for 127.0.0.1 and localhost
#
# It prints each URL it requests before it fetches it (a redirect it
# follows is checked against the rule below but not printed) and installs
# nothing unless the binary's SHA-256 matches its line in SHA256SUMS. It needs no
# administrator rights and changes no PATH. It does not check the
# release signature (see README, "Install"). Errors are thrown rather
# than exiting, so a window that ran it through iex stays open.
#
# It follows at most 10 redirects itself and checks each one against the
# PQCHECK_BASE_URL rule before it connects: https stays https, and a
# local http base never leaves 127.0.0.1 or localhost. It uses only .NET
# and cmdlets present in both Windows PowerShell 5.1 and PowerShell 7.

function Install-Pqcheck {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    Set-StrictMode -Version 2

    $version = $env:PQCHECK_VERSION
    if (-not $version) { $version = 'latest' }
    $base = $env:PQCHECK_BASE_URL
    if (-not $base) { $base = 'https://github.com/afsharid/pqcheck/releases' }
    $base = $base.TrimEnd('/')

    if ($version -ne 'latest' -and $version -cnotmatch '^v[0-9][0-9A-Za-z.+-]*\z') {
        throw "pqcheck install: PQCHECK_VERSION must be latest or a tag such as v0.1.0: $version"
    }
    # https anywhere; plain http only to this machine, for testing. Every
    # redirect must pass the same rule.
    $httpsRule = '^https://[0-9A-Za-z.:-]+(/.*)?\z'
    $localRule = '^http://(127\.0\.0\.1|localhost)(:[0-9]+)?(/.*)?\z'
    if ($base -cmatch $httpsRule) {
        $rule = $httpsRule
        $local = $false
    } elseif ($base -cmatch $localRule) {
        $rule = $localRule
        $local = $true
    } else {
        throw "pqcheck install: PQCHECK_BASE_URL must be https, or http to 127.0.0.1 or localhost: $base"
    }

    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        throw 'pqcheck install: this script is for Windows; on Linux and macOS use install.sh'
    }
    $osArch = $null
    try {
        $osArch = [string][System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
    } catch {
        $osArch = $env:PROCESSOR_ARCHITEW6432
        if (-not $osArch) { $osArch = $env:PROCESSOR_ARCHITECTURE }
    }
    switch -regex ($osArch) {
        '^(X64|AMD64)$' { $arch = 'amd64'; break }
        '^(Arm64|ARM64)$' { $arch = 'arm64'; break }
        default { throw "pqcheck install: no pqcheck build for this processor: $osArch" }
    }
    $name = "pqcheck_windows_$arch.exe"

    $dir = $env:PQCHECK_INSTALL_DIR
    if (-not $dir) {
        if (-not $env:LOCALAPPDATA) { throw 'pqcheck install: LOCALAPPDATA is not set; set PQCHECK_INSTALL_DIR' }
        $dir = Join-Path $env:LOCALAPPDATA 'Programs\pqcheck'
    }
    $target = Join-Path $dir 'pqcheck.exe'
    if (Test-Path -LiteralPath $target -PathType Container) {
        throw "pqcheck install: $target is a directory"
    }

    if (-not $local) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }
    if ($version -eq 'latest') { $url = "$base/latest/download" } else { $url = "$base/download/$version" }

    # Get-File saves one URL to a file. It follows redirects itself, so
    # Windows PowerShell 5.1 and PowerShell 7 behave the same, and refuses
    # a hop that breaks the rule before connecting to it.
    function Get-File([string]$from, [string]$to) {
        $next = $from
        for ($hop = 0; $hop -le 10; $hop++) {
            if ($next -cnotmatch $rule) {
                if ($hop -eq 0) { throw "$next breaks the PQCHECK_BASE_URL rule" }
                throw "refusing a redirect to $next, which breaks the PQCHECK_BASE_URL rule"
            }
            $uri = [Uri]$next
            $req = [Net.WebRequest]::Create($uri)
            $req.AllowAutoRedirect = $false
            $req.UserAgent = 'pqcheck-install'
            $resp = $null
            try {
                try {
                    $resp = $req.GetResponse()
                } catch {
                    # Some runtimes throw on a 3xx when they do not follow it.
                    $e = $_.Exception
                    while ($e -and -not ($e -is [Net.WebException])) { $e = $e.InnerException }
                    if ($e -and $e.Response) { $resp = $e.Response } else { throw }
                }
                $code = [int]$resp.StatusCode
                if ($code -ge 300 -and $code -le 399) {
                    $loc = $resp.GetResponseHeader('Location')
                    if (-not $loc) { throw "HTTP $code from $next without a Location" }
                    $next = ([Uri]::new($uri, $loc)).AbsoluteUri
                    continue
                }
                if ($code -lt 200 -or $code -gt 299) { throw "HTTP $code from $next" }
                $body = $resp.GetResponseStream()
                $file = [IO.File]::Create($to)
                try { $body.CopyTo($file) } finally { $file.Dispose(); $body.Dispose() }
                return
            } finally {
                if ($resp) { $resp.Close() }
            }
        }
        throw "more than 10 redirects from $from"
    }

    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('pqcheck-' + [Guid]::NewGuid().ToString('N'))
    $part = $null
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        foreach ($f in @('SHA256SUMS', $name)) {
            Write-Output "fetching $url/$f"
            try {
                Get-File "$url/$f" (Join-Path $tmp $f)
            } catch {
                throw "pqcheck install: could not fetch $url/$f; nothing installed ($($_.Exception.Message))"
            }
        }

        # Decoded from the bytes, so a byte order mark stays in the text,
        # and split on spaces and tabs only, so a CR stays in the name,
        # as with install.sh's awk. In a CRLF file no line then names
        # this binary. A BOM stays in the first line's digest only: if
        # that line names this binary its digest is not a SHA-256; a
        # later line is read as usual.
        # Count every two-field line naming this binary, then check that
        # the one digest is lowercase hex.
        $text = [Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes((Join-Path $tmp 'SHA256SUMS')))
        $want = @()
        foreach ($line in $text.Split("`n")) {
            $fields = $line.Split([char[]]" `t", [StringSplitOptions]::RemoveEmptyEntries)
            if ($fields.Count -eq 2 -and $fields[1] -ceq $name) { $want += $fields[0] }
        }
        if ($want.Count -ne 1) {
            throw "pqcheck install: SHA256SUMS has no single line for $name; nothing installed"
        }
        if ($want[0] -cnotmatch '^[0-9a-f]{64}\z') {
            throw "pqcheck install: SHA256SUMS line for $name is not a SHA-256; nothing installed"
        }
        # .NET directly: Get-FileHash is a script function that Windows
        # PowerShell 5.1 may not load when started from PowerShell 7.
        $sha = [Security.Cryptography.SHA256]::Create()
        $stream = [IO.File]::OpenRead((Join-Path $tmp $name))
        try { $digest = $sha.ComputeHash($stream) } finally { $stream.Dispose(); $sha.Dispose() }
        $got = [BitConverter]::ToString($digest).Replace('-', '').ToLowerInvariant()
        if ($got -cne $want[0]) {
            throw "pqcheck install: SHA-256 of $name is $got, SHA256SUMS says $($want[0]); nothing installed"
        }
        Write-Output "SHA-256 matches SHA256SUMS: $got  $name"

        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $part = Join-Path $dir ('.pqcheck.part.' + [Guid]::NewGuid().ToString('N') + '.exe')
        Copy-Item -LiteralPath (Join-Path $tmp $name) -Destination $part
        Move-Item -LiteralPath $part -Destination $target -Force
        $part = $null
        Write-Output "installed $target"
    } finally {
        if ($part) { Remove-Item -LiteralPath $part -Force -ErrorAction SilentlyContinue }
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }

    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $onPath = $false
    foreach ($p in @("$userPath;$env:Path".Split(';'))) {
        if ($p -and $p.TrimEnd('\') -ieq $dir.TrimEnd('\')) { $onPath = $true }
    }
    if (-not $onPath) {
        Write-Output "$dir is not on your PATH. To add it for your account, run:"
        Write-Output "  [Environment]::SetEnvironmentVariable('Path', [Environment]::GetEnvironmentVariable('Path', 'User') + ';$dir', 'User')"
    }
    Write-Output 'next: pqcheck version, then pqcheck audit'
}

Install-Pqcheck
