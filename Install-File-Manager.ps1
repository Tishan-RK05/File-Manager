# Local per-user build and installation of the customized File Manager.
# Does not change Explorer, file associations, startup, Open/Save dialogs, or existing Rustyfiles.
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
if (!(Test-Path (Join-Path $root 'Cargo.toml'))) { throw "Source folder not found: $root" }

try {
    $rustBin = Join-Path $env:USERPROFILE '.cargo\bin'
    $cargo = Get-Command cargo.exe -ErrorAction SilentlyContinue
    if (!$cargo -and !(Test-Path (Join-Path $rustBin 'cargo.exe'))) {
        Write-Host 'Downloading the official Rust installer (rustup)...' -ForegroundColor Cyan
        $downloadDir = Join-Path ([IO.Path]::GetTempPath()) ('filemanager-rustup-' + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $downloadDir | Out-Null
        $installer = Join-Path $downloadDir 'rustup-init.exe'
        Invoke-WebRequest -Uri 'https://static.rust-lang.org/rustup/dist/x86_64-pc-windows-msvc/rustup-init.exe' -OutFile $installer -UseBasicParsing
        & $installer -y --profile minimal --default-toolchain stable
        if ($LASTEXITCODE -ne 0) { throw "Rust setup failed ($LASTEXITCODE)." }
    }
    $env:Path = "$rustBin;$env:Path"
    $cargo = Get-Command cargo.exe -ErrorAction Stop
    & $cargo.Source --version
    if ($LASTEXITCODE -ne 0) { throw 'Rust is not working yet.' }

    Write-Host 'Compiling File Manager and its companion tools. First builds can take a while.' -ForegroundColor Cyan
    Push-Location $root
    try {
        & $cargo.Source build --release --locked -p rf-app -p rf-dialog -p rf-shellguard -p rf-elevate
        if ($LASTEXITCODE -ne 0) { throw "Build failed ($LASTEXITCODE). No application changes were installed." }
    } finally { Pop-Location }

    $build = Join-Path $root 'target\release'
    $installRoot = Join-Path $env:LOCALAPPDATA 'Programs\FileManager'
    $releaseRoot = Join-Path $installRoot 'releases'
    # Each installation is a complete new release. Windows may keep the old EXE or
    # DLL mapped even after a process exits, so never overwrite a running release.
    $releaseId = (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0,8)
    $dest = Join-Path $releaseRoot $releaseId
    $files = @('filemanager.exe','directlook.exe','rustyfiles_dialog.dll','rustyfiles-shellguard.exe','rustyfiles-elevated.exe')
    foreach ($name in $files) {
        if (!(Test-Path -LiteralPath (Join-Path $build $name) -PathType Leaf)) { throw "Build output missing: $name" }
    }
    # Close only processes running from this installation, including background helpers.
    # Never stop Windows Explorer or a different installation with the same executable name.
    $installDirs = @($installRoot)
    if (Test-Path -LiteralPath $releaseRoot -PathType Container) {
        $installDirs += @(Get-ChildItem -LiteralPath $releaseRoot -Directory | Where-Object { $_.Name -match '^\d{8}-\d{6}-[a-f0-9]{8}$' -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } | Select-Object -ExpandProperty FullName)
    }
    $installedExePaths = @(foreach ($dir in $installDirs) {
        foreach ($name in ($files | Where-Object { $_ -like '*.exe' })) { Join-Path $dir $name }
    })
    function Get-InstalledFileManagerProcesses {
        foreach ($proc in (Get-Process -ErrorAction SilentlyContinue)) {
            try {
                if ($proc.Path -and $installedExePaths -contains $proc.Path) { $proc }
            } catch { }
        }
    }
    $running = @(Get-InstalledFileManagerProcesses)
    if ($running.Count -gt 0) {
        Write-Host 'File Manager or one of its background helpers is still running.' -ForegroundColor Yellow
        $running | Select-Object ProcessName, Id | Format-Table -AutoSize | Out-Host
        $answer = Read-Host 'Finish any file transfers first. Close these processes to install the update? [y/N]'
        if ($answer -notmatch '^(y|yes)$') { throw 'Update cancelled before replacing application files.' }
        foreach ($proc in $running) {
            try { if ($proc.MainWindowHandle -ne [IntPtr]::Zero) { [void]$proc.CloseMainWindow() } } catch { }
        }
        Start-Sleep -Seconds 3
        # Helpers may have no window or may relaunch until the main process exits.
        foreach ($proc in @(Get-InstalledFileManagerProcesses)) {
            try { Stop-Process -Id $proc.Id -Force -ErrorAction Stop } catch {
                if (!$proc.HasExited) { Write-Warning "Could not close $($proc.ProcessName). Restart Windows before launching the new release." }
            }
        }
        Start-Sleep -Milliseconds 750
        if (@(Get-InstalledFileManagerProcesses).Count -gt 0) {
            Write-Warning 'An old File Manager process is still running. Restart Windows before launching the new release.'
        }
    }
    Write-Host "Installing a fresh release. Existing binaries will not be overwritten." -ForegroundColor Cyan
    New-Item -ItemType Directory -Path $dest -Force | Out-Null
    foreach ($name in $files) {
        Copy-Item -LiteralPath (Join-Path $build $name) -Destination $dest -Force
    }
    Copy-Item -LiteralPath (Join-Path $root 'LICENSE') -Destination $dest -Force
    $shell = New-Object -ComObject WScript.Shell
    $startMenu = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\File Manager.lnk'
    $shortcut = $shell.CreateShortcut($startMenu)
    $shortcut.TargetPath = Join-Path $dest 'filemanager.exe'
    $shortcut.WorkingDirectory = $dest
    $shortcut.IconLocation = (Join-Path $dest 'filemanager.exe') + ',0'
    $shortcut.Description = 'File Manager'
    $shortcut.Save()
    Write-Host 'The Start menu now points to the new release. Any older pinned taskbar shortcut may need to be unpinned and pinned again.'
    Write-Host "File Manager is installed at $dest. Search for File Manager in Start." -ForegroundColor Green
    Write-Host 'Windows Explorer remains the default. The application is unsigned.'
} catch {
    Write-Error $_ -ErrorAction Continue
    Write-Host 'If the installation failed, share the error output with ChatGPT.'
    exit 1
}



