<#
.SYNOPSIS
    HolyCheck CheckMods — Minecraft mod проверка на читы и неизвестные моды.
.DESCRIPTION
    Сканирует папки пользователя на .jar моды, сверяет с базой читов (GitHub Gist),
    проверяет содержимое модов, хеши через Modrinth API, определяет переименованные читы.
.PARAMETER FullScan
    Полный скан всех дисков (C:, D:, и т.д.)
.PARAMETER Help
    Показать справку.
.PARAMETER Json
    Путь к JSON-файлу для вывода результатов.
.EXAMPLE
    .\checkmods_standalone.ps1
    .\checkmods_standalone.ps1 -FullScan
    .\checkmods_standalone.ps1 -Json results.json
#>

param(
    [switch]$FullScan,
    [switch]$Help,
    [string]$Json = "",
    # Extra folders to scan, e.g. game dirs of running Minecraft processes that
    # live outside .minecraft (custom launchers). Passed by the desktop app.
    [string[]]$ExtraDirs = @()
)

if ($Help) {
    Get-Help $MyInvocation.MyCommand.Path -Detailed
    exit 0
}

# ── Конфигурация ────────────────────────────────────────────────────────────
$SCRIPT_VERSION = "1.0.0"
$RED_URL_DEFAULT = "https://gist.githubusercontent.com/IOPODL/8487494183e47a7e9d66c93a9a54efb0/raw/rednames.txt"
$MODRINTH_API = "https://api.modrinth.com/v2"
$XAIRO_MIN_VERSION = [version]"25.3.0"

# Папки для сканирования
$SCAN_DIRS = @(
    "$env:USERPROFILE\Downloads",
    "$env:USERPROFILE\Desktop",
    "$env:USERPROFILE\Documents",
    "$env:APPDATA\.minecraft\mods",
    "$env:APPDATA\.tlauncher\legacy\Minecraft\game\mods",
    "$env:APPDATA\PrismLauncher\instances",
    "$env:LOCALAPPDATA\PrismLauncher\instances",
    "$env:USERPROFILE\curseforge\minecraft\Instances",
    "$env:USERPROFILE\OneDrive\Desktop",
    "$env:USERPROFILE\.lunarclient\profiles",
    # MultiMC
    "$env:APPDATA\MultiMC\instances",
    "$env:LOCALAPPDATA\MultiMC\instances",
    # ATLauncher
    "$env:APPDATA\ATLauncher\instances",
    # PolyMC / Prism Launcher alternative
    "$env:APPDATA\PolyMC\instances",
    "$env:LOCALAPPDATA\PolyMC\instances",
    # GDLauncher
    "$env:LOCALAPPDATA\GDLauncher\instances",
    # HMCL (Hello Minecraft! Launcher)
    "$env:APPDATA\hmcl",
    # TechnicLauncher
    "$env:APPDATA\.technic\mods",
    # SKLauncher
    "$env:APPDATA\.minecraft\SKlauncher\mods",
    # Legacy Fabric
    "$env:APPDATA\.legacyfabric\mods"
)

# Дополнительные папки (например, gameDir запущенного Minecraft вне .minecraft).
# Добавляем и саму папку, и её mods/ — читы обычно лежат именно там.
foreach ($extra in $ExtraDirs) {
    if ([string]::IsNullOrWhiteSpace($extra)) { continue }
    $SCAN_DIRS += $extra
    $SCAN_DIRS += (Join-Path $extra 'mods')
}

# Полный скан — все диски
if ($FullScan) {
    $drives = Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Root -match '^[A-Z]:\\' }
    foreach ($drive in $drives) {
        $root = $drive.Root
        if ($root -eq "$env:SystemDrive\") { continue }  # C: уже покрыт
        $SCAN_DIRS += @(
            "$root\Users\*\Downloads",
            "$root\Users\*\Desktop",
            "$root\Users\*\Documents",
            "$root\Users\*\AppData\Roaming\.minecraft\mods",
            "$root\Users\*\OneDrive\Desktop"
        )
    }
}

# Исключения
$EXCLUDE_DIRS = @(
    "$env:SystemRoot", "$env:ProgramFiles", "${env:ProgramFiles(x86)}", "$env:ProgramData"
)
$EXCLUDE_FOLDERS = @(
    'libraries', 'assets', 'runtime', 'versions',
    'jdk', 'jre', 'java', 'python', 'node_modules',
    'gradle', 'maven', 'pip', 'venv',
    '__pycache__', '.git', '.idea', '.vs'
)
$EXCLUDE_FILE_PATTERNS = @(
    'libraries', 'assets', 'runtime', 'versions'
)

# Расширения архивов для проверки внутри
$ARCHIVE_EXTS = @('.zip', '.rar', '.7z')

# ── Загрузка базы читов ─────────────────────────────────────────────────────
$CHEAT_NAMES = [System.Collections.Generic.HashSet[string]]::new()
$RED_SOURCES = @()

function Load-CheatDatabase {
    Write-Host "[*] Загрузка базы читов..." -ForegroundColor Cyan

    # 1. URL по умолчанию
    $RED_SOURCES += $RED_URL_DEFAULT

    # 2. Переменные окружения
    $envUrl = [Environment]::GetEnvironmentVariable("HOLYCHECK_CHECKMODS_RED_URL", "User")
    if ($envUrl) { $RED_SOURCES += $envUrl }
    $envUrls = [Environment]::GetEnvironmentVariable("HOLYCHECK_CHECKMODS_RED_URLS", "User")
    if ($envUrls) { $RED_SOURCES += $envUrls -split ';' }

    # 3. Файл рядом со скриптом
    $localFile = Join-Path $PSScriptRoot "checkmods_red_sources.txt"
    if (Test-Path $localFile) { $RED_SOURCES += @(Get-Content $localFile | Where-Object { $_ -match '^https?://' }) }

    # 4. Файл в APPDATA
    $appDataFile = "$env:APPDATA\HolyCheck\checkmods_red_sources.txt"
    if (Test-Path $appDataFile) { $RED_SOURCES += @(Get-Content $appDataFile | Where-Object { $_ -match '^https?://' }) }

    # Загружаем каждый источник
    foreach ($url in $RED_SOURCES) {
        try {
            Write-Host "  → $url" -ForegroundColor Gray
            $content = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 15 -ErrorAction Stop
            $lines = ($content.Content -split "`n" | ForEach-Object { $_.Trim() }) | Where-Object { $_ -ne '' -and $_ -notmatch '^#' }
            foreach ($line in $lines) {
                [void]$CHEAT_NAMES.Add($line.ToLowerInvariant())
            }
            Write-Host "    Загружено $($lines.Count) записей" -ForegroundColor Green
        }
        catch {
            Write-Host "    Ошибка: $_" -ForegroundColor Yellow
        }
    }

    Write-Host "[+] Всего в базе: $($CHEAT_NAMES.Count) читов" -ForegroundColor Green
}

# ── Modrinth API ────────────────────────────────────────────────────────────
$MODRINTH_CACHE = @{}

function Get-ModrinthVersion {
    param([string]$Sha512)

    if ($MODRINTH_CACHE.ContainsKey($Sha512)) {
        return $MODRINTH_CACHE[$Sha512]
    }

    try {
        $url = "$MODRINTH_API/version_file/$Sha512?algorithm=sha512"
        $resp = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 10 -ErrorAction Stop
        $data = $resp.Content | ConvertFrom-Json
        $result = @{
            Found = $true
            Name = $data.name
            ProjectId = $data.project_id
            VersionNumber = $data.version_number
        }
        $MODRINTH_CACHE[$Sha512] = $result
        return $result
    }
    catch {
        if ($_.Exception.Response.StatusCode -eq 404) {
            $MODRINTH_CACHE[$Sha512] = @{ Found = $false }
            return $MODRINTH_CACHE[$Sha512]
        }
        return $null  # Сетевая ошибка
    }
}

# ── SHA-512 хеш файла ──────────────────────────────────────────────────────
function Get-FileSha512 {
    param([string]$Path)
    try {
        $sha = [System.Security.Cryptography.SHA512]::Create()
        $stream = [System.IO.File]::OpenRead($Path)
        $hash = $sha.ComputeHash($stream)
        $stream.Close()
        return [BitConverter]::ToString($hash).Replace('-', '').ToLowerInvariant()
    }
    catch { return $null }
}

# ── Чтение метаданных мода из .jar ─────────────────────────────────────────
function Read-ModMetadata {
    param([string]$JarPath)

    $meta = @{
        Name = $null
        Version = $null
        ModLoader = $null
        McVersion = $null
        Authors = @()
        Description = $null
        Sources = @()
    }

    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::OpenRead($JarPath)

        # fabric.mod.json
        $entry = $zip.Entries | Where-Object { $_.FullName -eq 'fabric.mod.json' }
        if ($entry) {
            $reader = New-Object System.IO.StreamReader($entry.Open())
            $json = $reader.ReadToEnd() | ConvertFrom-Json
            $reader.Close()
            $meta.Name = $json.name
            $meta.Version = $json.version
            $meta.Description = $json.description
            if ($json.authors) { $meta.Authors = @($json.authors) }
            $meta.ModLoader = 'Fabric'
            $meta.Sources += 'fabric.mod.json'
        }

        # quilt.mod.json
        $entry = $zip.Entries | Where-Object { $_.FullName -eq 'quilt.mod.json' }
        if ($entry) {
            $reader = New-Object System.IO.StreamReader($entry.Open())
            $json = $reader.ReadToEnd() | ConvertFrom-Json
            $reader.Close()
            if (-not $meta.Name) { $meta.Name = $json.quilt_loader.metadata.name }
            if (-not $meta.Version) { $meta.Version = $json.quilt_loader.version }
            $meta.ModLoader = 'Quilt'
            $meta.Sources += 'quilt.mod.json'
        }

        # mods.toml (Forge)
        $entry = $zip.Entries | Where-Object { $_.FullName -match 'META-INF/mods\.toml$' }
        if (-not $entry) { $entry = $zip.Entries | Where-Object { $_.FullName -match 'mods\.toml$' -and $_.FullName -notmatch 'META-INF' } }
        if ($entry) {
            $reader = New-Object System.IO.StreamReader($entry.Open())
            $toml = $reader.ReadToEnd()
            $reader.Close()
            if ($toml -match '(?m)^\s*displayName\s*=\s*"(.+)"') { if (-not $meta.Name) { $meta.Name = $Matches[1] } }
            if ($toml -match '(?m)^\s*version\s*=\s*"(.+)"') { if (-not $meta.Version) { $meta.Version = $Matches[1] } }
            if (-not $meta.ModLoader) { $meta.ModLoader = 'Forge' }
            $meta.Sources += 'mods.toml'
        }

        # mcmod.info
        $entry = $zip.Entries | Where-Object { $_.FullName -eq 'mcmod.info' }
        if ($entry) {
            $reader = New-Object System.IO.StreamReader($entry.Open())
            try { $json = $reader.ReadToEnd() | ConvertFrom-Json } catch {}
            $reader.Close()
            if ($json -and $json[0]) {
                if (-not $meta.Name) { $meta.Name = $json[0].name }
                if (-not $meta.Version) { $meta.Version = $json[0].version }
                if (-not $meta.Description) { $meta.Description = $json[0].description }
                $meta.Sources += 'mcmod.info'
            }
        }

        # MANIFEST.MF
        $entry = $zip.Entries | Where-Object { $_.FullName -eq 'META-INF/MANIFEST.MF' }
        if ($entry) {
            $reader = New-Object System.IO.StreamReader($entry.Open())
            $mf = $reader.ReadToEnd()
            $reader.Close()
            if ($mf -match '(?m)^Implementation-Title:\s*(.+)$') { if (-not $meta.Name) { $meta.Name = $Matches[1] } }
            if ($mf -match '(?m)^Implementation-Version:\s*(.+)$') { if (-not $meta.Version) { $meta.Version = $Matches[1] } }
            $meta.Sources += 'MANIFEST.MF'
        }

        $zip.Dispose()
    }
    catch {
        # Не читается как zip — возможно переименованный DLL или бинарник
    }

    if (-not $meta.Sources.Count) { $meta.Sources += @() }
    return $meta
}

# ── Распаковка .class имён из .jar ─────────────────────────────────────────
function Get-JarClassNames {
    param([string]$JarPath)

    $classes = @()
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::OpenRead($JarPath)
        foreach ($entry in $zip.Entries) {
            if ($entry.FullName -match '\.class$') {
                $className = $entry.FullName -replace '/', '.' -replace '\.class$', ''
                $classes += $className
            }
        }
        $zip.Dispose()
    }
    catch {}
    return $classes
}

# ── Проверка на Xaero's Minimap >= 25.3.0 ─────────────────────────────────
function Test-XaeroMinimap {
    param([string]$JarPath, $Meta)

    if ($Meta.Name -match 'Xaero|xaero|Xaeros|xaeros') {
        if ($Meta.Version) {
            try {
                $ver = [version]($Meta.Version -replace '[^0-9.]', '')
                if ($ver -ge $XAIRO_MIN_VERSION) {
                    return $true
                }
            }
            catch {}
        }
        # Если версию не удалось определить, но имя Xaero — подозрительно
    }

    # Проверка по классам
    $classes = Get-JarClassNames -JarPath $JarPath
    $hasMinimap = $classes | Where-Object { $_ -match 'xaero|minimap' }
    if ($hasMinimap) {
        # Есть Xaero-классы, проверяем версию
        foreach ($c in $classes) {
            if ($c -match 'version|Version') {
                $verMatch = [regex]::Match($c, '(\d+)\.(\d+)')
                if ($verMatch.Success) {
                    $major = [int]$verMatch.Groups[1].Value
                    $minor = [int]$verMatch.Groups[2].Value
                    if (($major -gt 25) -or ($major -eq 25 -and $minor -ge 3)) {
                        return $true
                    }
                }
            }
        }
    }
    return $false
}

# ── Проверка на переименованный чит ────────────────────────────────────────
function Test-RenamedCheat {
    param([string]$JarPath, $Meta, [string[]]$ClassNames)

    $jarName = [System.IO.Path]::GetFileNameWithoutExtension($jarPath)

    # 1. Имя файла не совпадает с именем внутри
    if ($Meta.Name -and $Meta.Name -ne '') {
        $normalizedMeta = $Meta.Name.ToLowerInvariant() -replace '\s+', ''
        $normalizedFile = $jarName.ToLowerInvariant() -replace '\s+', ''
        $lev = [LevenshteinDistance]::Calculate($normalizedFile, $normalizedMeta)
        # Если расстояние Левенштейна > 50% длины — подозрительно
        $maxLen = [Math]::Max($normalizedFile.Length, $normalizedMeta.Length)
        if ($maxLen -gt 0 -and ($lev / $maxLen) -gt 0.5) {
            return @{ Renamed = $true; Reason = "Имя файла '$jarName' не соответствует имени внутри '$($Meta.Name)'" }
        }
    }

    # 2. Имя файла не совпадает с главным классом
    $mainClass = $ClassNames | Where-Object { $_ -match 'Main|main|Start' } | Select-Object -First 1
    if ($mainClass) {
        $mainClassSimple = $mainClass -split '\.' | Select-Object -Last 1
        if ($mainClassSimple -and $mainClassSimple.Length -gt 3) {
            $normClass = $mainClassSimple.ToLowerInvariant()
            $normFile = $jarName.ToLowerInvariant() -replace '\s+', ''
            if ($normFile -notmatch $normClass -and $normClass -notmatch $normFile) {
                # Класс не похож на имя файла — подозрительно
            }
        }
    }

    # 3. .jar.jar в конце (двойное расширение)
    if ($JarPath -match '\.jar\.jar$') {
        return @{ Renamed = $true; Reason = "Двойное расширение .jar.jar" }
    }

    # 4. Внутри .jar лежит другой .jar (вложение)
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::OpenRead($JarPath)
        $nested = $zip.Entries | Where-Object { $_.FullName -match '\.jar$' -and $_.Length -gt 10000 }
        $zip.Dispose()
        if ($nested) {
            return @{ Renamed = $true; Reason = "Содержит вложенный .jar: $($nested.FullName -join ', ')" }
        }
    }
    catch {}

    return @{ Renamed = $false }
}

# ── Класс для расстояния Левенштейна ──────────────────────────────────────
Add-Type -TypeDefinition @"
public class LevenshteinDistance {
    public static int Calculate(string s, string t) {
        int n = s.Length;
        int m = t.Length;
        int[,] d = new int[n + 1, m + 1];
        if (n == 0) return m;
        if (m == 0) return n;
        for (int i = 0; i <= n; d[i, 0] = i++) {}
        for (int j = 0; j <= m; d[0, j] = j++) {}
        for (int i = 1; i <= n; i++) {
            for (int j = 1; j <= m; j++) {
                int cost = (t[j - 1] == s[i - 1]) ? 0 : 1;
                d[i, j] = System.Math.Min(System.Math.Min(d[i - 1, j] + 1, d[i, j - 1] + 1), d[i - 1, j - 1] + cost);
            }
        }
        return d[n, m];
    }
}
"@

# ── 7-Zip для архивов ─────────────────────────────────────────────────────
function Find-7z {
    $paths = @(
        "C:\Program Files\7-Zip\7z.exe",
        "C:\Program Files (x86)\7-Zip\7z.exe",
        "$env:ProgramFiles\7-Zip\7z.exe",
        "${env:ProgramFiles(x86)}\7-Zip\7z.exe"
    )
    foreach ($p in $paths) {
        if (Test-Path $p) { return $p }
    }
    # Ищем в PATH
    $which = Get-Command "7z.exe" -ErrorAction SilentlyContinue
    if ($which) { return $which.Source }
    return $null
}

function Test-ArchiveForJars {
    param([string]$ArchivePath, [string]$SevenZPath)

    $jarsInside = @()
    $ext = [System.IO.Path]::GetExtension($ArchivePath).ToLowerInvariant()

    if ($ext -eq '.zip') {
        try {
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            $zip = [System.IO.Compression.ZipFile]::OpenRead($ArchivePath)
            foreach ($entry in $zip.Entries) {
                if ($entry.FullName -match '\.jar$' -and $entry.Length -gt 10000) {
                    $jarsInside += @{ Name = $entry.Name; Size = $entry.Length }
                }
            }
            $zip.Dispose()
        }
        catch {}
    }
    elseif (($ext -eq '.rar' -or $ext -eq '.7z') -and $SevenZPath) {
        try {
            $output = & $SevenZPath l "$ArchivePath" -ba 2>&1
            foreach ($line in $output) {
                if ($line -match '\.jar\s+$' -or $line -match '\.jar\s+\d+\s+') {
                    $parts = $line -split '\s+', 4
                    if ($parts.Count -ge 4) {
                        $jarsInside += @{ Name = $parts[3]; Size = 0 }
                    }
                }
            }
        }
        catch {}
    }

    return $jarsInside
}

# ── Основной скан ──────────────────────────────────────────────────────────
$RESULTS = @{
    Cheats = @()
    Renamed = @()
    Unknown = @()
    XaeroMinimap25 = @()
    ScannedDirs = @()
    TotalMods = 0
    TotalArchives = 0
    Errors = @()
    Stats = @{
        KnownClean = 0
        KnownCheat = 0
        Renamed = 0
        Unknown = 0
        XaeroFlagged = 0
        Failed = 0
    }
}

function Scan-Mods {
    Write-Host "`n[HolyCheck CheckMods v$SCRIPT_VERSION]" -ForegroundColor Cyan
    Write-Host ("=" * 60)

    Load-CheatDatabase

    $sevenZ = Find-7z
    if ($sevenZ) {
        Write-Host "[+] 7-Zip найден: $sevenZ" -ForegroundColor Green
    } else {
        Write-Host "[-] 7-Zip не найден (.rar/.7z не будут проверены)" -ForegroundColor Yellow
    }

    Write-Host "`n[*] Сканирование папок..." -ForegroundColor Cyan

    $allJars = @{}
    $scannedDirs = @()

    foreach ($dirPattern in $SCAN_DIRS) {
        # Резолвим wildcards
        $resolved = @()
        if ($dirPattern -match '\*') {
            $base = Split-Path $dirPattern -Parent
            $leaf = Split-Path $dirPattern -Leaf
            if (Test-Path $base) {
                $subDirs = Get-ChildItem -Path $base -Directory -ErrorAction SilentlyContinue
                foreach ($sub in $subDirs) {
                    $full = Join-Path $sub.FullName $leaf
                    if ($full -match '\*') { continue }
                    if (Test-Path $full) { $resolved += $full }
                }
            }
        } else {
            if (Test-Path $dirPattern) { $resolved += $dirPattern }
        }

        foreach ($dir in $resolved) {
            if ($scannedDirs -contains $dir) { continue }
            $shouldSkip = $false
            foreach ($excl in $EXCLUDE_DIRS) {
                if ($dir.ToLowerInvariant().StartsWith($excl.ToLowerInvariant())) { $shouldSkip = $true; break }
            }
            if ($shouldSkip) { continue }

            $scannedDirs += $dir
            Write-Host "  📁 $dir" -ForegroundColor Gray

            try {
                $items = Get-ChildItem -Path $dir -Recurse -Depth 2 -File -ErrorAction SilentlyContinue |
                    Where-Object {
                        $_.Extension -match '^\.(jar|zip|rar|7z)$' -and
                        $_.Length -gt 1000 -and
                        -not ($_.DirectoryName.ToLowerInvariant() -match '\\libraries\\|\\assets\\|\\runtime\\|\\versions\\')
                    }

                foreach ($item in $items) {
                    $path = $item.FullName.ToLowerInvariant()
                    $skip = $false
                    foreach ($fp in $EXCLUDE_FILE_PATTERNS) {
                        if ($path -match [regex]::Escape($fp)) { $skip = $true; break }
                    }
                    if ($skip) { continue }

                    $ext = $item.Extension.ToLowerInvariant()
                    if ($ext -in $ARCHIVE_EXTS) {
                        $RESULTS.TotalArchives++
                        $inside = Test-ArchiveForJars -ArchivePath $item.FullName -SevenZPath $sevenZ
                        if ($inside.Count -gt 0) {
                            Write-Host "    📦 $($item.Name) → $($inside.Count) .jar внутри" -ForegroundColor Yellow
                            foreach ($j in $inside) {
                                $key = "$($item.FullName):$($j.Name)"
                                if (-not $allJars.ContainsKey($key)) {
                                    $allJars[$key] = @{
                                        Name = $j.Name
                                        Path = "$($item.FullName) → $($j.Name)"
                                        Size = $j.Size
                                        Source = "archive:$($item.FullName)"
                                    }
                                }
                            }
                        }
                        continue
                    }

                    # .jar файл
                    $key = $item.FullName
                    if (-not $allJars.ContainsKey($key)) {
                        $allJars[$key] = @{
                            Name = $item.Name
                            Path = $item.FullName
                            Size = $item.Length
                            Source = "direct"
                        }
                    }
                }
            }
            catch {
                $RESULTS.Errors += "Ошибка сканирования $dir : $_"
            }
        }
    }

    # Список просканированных папок нужен в отчёте/JSON (раньше не заполнялся).
    $RESULTS.ScannedDirs = $scannedDirs

    # Фильтр: убираем дубликаты по хешу
    Write-Host "`n[*] Найдено .jar файлов: $($allJars.Count)" -ForegroundColor Cyan
    Write-Host "[*] Анализ каждого файла..." -ForegroundColor Cyan
    Write-Host

    $processed = 0
    foreach ($key in $allJars.Keys) {
        $jar = $allJars[$key]
        $processed++
        $pct = [math]::Round(($processed / $allJars.Count) * 100)
        Write-Progress -Activity "HolyCheck CheckMods" -Status "Анализ $($jar.Name)" -PercentComplete $pct

        $RESULTS.TotalMods++
        $fileName = $jar.Name.ToLowerInvariant()
        $filePath = $jar.Path

        # ── 1. Проверка по имени (известные читы) ──
        $cheatHit = $null
        foreach ($cheat in $CHEAT_NAMES) {
            if ($fileName -match [regex]::Escape($cheat)) {
                $cheatHit = $cheat
                break
            }
        }

        if ($cheatHit) {
            Write-Host "  ❌ CHEAT: $($jar.Name) | $($jar.Path)" -ForegroundColor Red
            $RESULTS.Cheats += @{
                FileName = $jar.Name
                Path = $jar.Path
                Size = $jar.Size
                Match = $cheatHit
                Type = "known_name"
            }
            $RESULTS.Stats.KnownCheat++
            continue
        }

        # ── 2. Чтение метаданных ──
        $meta = Read-ModMetadata -JarPath $key
        $classNames = Get-JarClassNames -JarPath $key

        # ── 3. Проверка метаданных по базе читов ──
        if ($meta.Name) {
            $metaNameLower = $meta.Name.ToLowerInvariant()
            foreach ($cheat in $CHEAT_NAMES) {
                if ($metaNameLower -match [regex]::Escape($cheat)) {
                    Write-Host "  ❌ CHEAT: $($jar.Name) | $($jar.Path) (метаданные: $($meta.Name))" -ForegroundColor Red
                    $RESULTS.Cheats += @{
                        FileName = $jar.Name
                        Path = $jar.Path
                        Size = $jar.Size
                        Match = $cheat
                        Type = "known_metadata"
                        MetadataName = $meta.Name
                        MetadataVersion = $meta.Version
                    }
                    $RESULTS.Stats.KnownCheat++
                    $cheatHit = $cheat
                    break
                }
            }
            if ($cheatHit) { continue }
        }

        # ── 4. Проверка на Xaero's Minimap >= 25.3.0 ──
        $isXaero = Test-XaeroMinimap -JarPath $key -Meta $meta
        if ($isXaero) {
            Write-Host "  ⚠️  XAERO: $($jar.Name) | $($jar.Path) (>= $XAIRO_MIN_VERSION)" -ForegroundColor Magenta
            $RESULTS.XaeroMinimap25 += @{
                FileName = $jar.Name
                Path = $jar.Path
                Size = $jar.Size
                MetadataName = $meta.Name
                MetadataVersion = $meta.Version
            }
            $RESULTS.Stats.XaeroFlagged++
        }

        # ── 5. Проверка на переименованный чит ──
        $renameCheck = Test-RenamedCheat -JarPath $key -Meta $meta -ClassNames $classNames
        if ($renameCheck.Renamed) {
            Write-Host "  ⚠️  RENAME: $($jar.Name) | $($jar.Path) — $($renameCheck.Reason)" -ForegroundColor Yellow
            $RESULTS.Renamed += @{
                FileName = $jar.Name
                Path = $jar.Path
                Size = $jar.Size
                Reason = $renameCheck.Reason
                MetadataName = $meta.Name
            }
            $RESULTS.Stats.Renamed++
        }

        # ── 6. Modrinth API проверка ──
        $sha512 = Get-FileSha512 -Path $key
        if ($sha512) {
            $modrinthResult = Get-ModrinthVersion -Sha512 $sha512
            if ($modrinthResult -and -not $modrinthResult.Found) {
                # Не найден в Modrinth
                Write-Host "  ❓ UNKNOWN: $($jar.Name) | $($jar.Path)" -ForegroundColor Gray
                $RESULTS.Unknown += @{
                    FileName = $jar.Name
                    Path = $jar.Path
                    Size = $jar.Size
                    Sha512 = $sha512
                    MetadataName = $meta.Name
                }
                $RESULTS.Stats.Unknown++
            }
            elseif ($modrinthResult -and $modrinthResult.Found) {
                # Найден в Modrinth — чистый
                $RESULTS.Stats.KnownClean++
            }
            else {
                # Сетевая ошибка — не смогли проверить
            }
        }
        else {
            $RESULTS.Stats.Failed++
        }
    }

    Write-Progress -Activity "HolyCheck CheckMods" -Completed
}

# ── Вывод результатов ──────────────────────────────────────────────────────
function Show-Results {
    Write-Host "`n" -NoNewline
    Write-Host ("=" * 60) -ForegroundColor Cyan
    Write-Host "  HolyCheck CheckMods v$SCRIPT_VERSION — Итоги" -ForegroundColor Cyan
    Write-Host ("=" * 60) -ForegroundColor Cyan
    Write-Host "  Сканировано папок:    $($RESULTS.ScannedDirs.Count)"
    Write-Host "  Всего модов:          $($RESULTS.TotalMods)"
    Write-Host "  Архивов проверено:    $($RESULTS.TotalArchives)"
    Write-Host "  Известные читы:       $($RESULTS.Stats.KnownCheat)" -ForegroundColor $(if($RESULTS.Stats.KnownCheat -gt 0){'Red'}else{'Green'})
    Write-Host "  Переименовано:        $($RESULTS.Stats.Renamed)" -ForegroundColor $(if($RESULTS.Stats.Renamed -gt 0){'Yellow'}else{'Green'})
    Write-Host "  Xaero >= ${XAIRO_MIN_VERSION}: $($RESULTS.Stats.XaeroFlagged)" -ForegroundColor $(if($RESULTS.Stats.XaeroFlagged -gt 0){'Magenta'}else{'Green'})
    Write-Host "  Не найдено в Modrinth: $($RESULTS.Stats.Unknown)" -ForegroundColor $(if($RESULTS.Stats.Unknown -gt 5){'Yellow'}else{'Gray'})
    Write-Host "  Известно чистых:      $($RESULTS.Stats.KnownClean)"
    Write-Host "  Ошибок:               $($RESULTS.Errors.Count)"
    Write-Host ("=" * 60) -ForegroundColor Cyan

    # Детальный вывод
    if ($RESULTS.Cheats.Count -gt 0) {
        Write-Host "`n❌ НАЙДЕНЫ ЧИТЫ:" -ForegroundColor Red
        foreach ($c in $RESULTS.Cheats) {
            Write-Host "  CHEAT: $($c.FileName) | $($c.Path)" -ForegroundColor Red
        }
    }

    if ($RESULTS.Renamed.Count -gt 0) {
        Write-Host "`n⚠️  ПЕРЕИМЕНОВАННЫЕ:" -ForegroundColor Yellow
        foreach ($r in $RESULTS.Renamed) {
            Write-Host "  RENAME: $($r.FileName) | $($r.Path)" -ForegroundColor Yellow
            Write-Host "    → $($r.Reason)" -ForegroundColor DarkYellow
        }
    }

    if ($RESULTS.XaeroMinimap25.Count -gt 0) {
        Write-Host "`n⚠️  XAERO'S MINIMAP >= ${XAIRO_MIN_VERSION}:" -ForegroundColor Magenta
        foreach ($x in $RESULTS.XaeroMinimap25) {
            Write-Host "  XAERO: $($x.FileName) | $($x.Path)" -ForegroundColor Magenta
        }
    }

    if ($RESULTS.Unknown.Count -gt 0) {
        Write-Host "`n❓ НЕИЗВЕСТНЫЕ (не найдены в Modrinth):" -ForegroundColor Gray
        foreach ($u in $RESULTS.Unknown) {
            Write-Host "  UNKNOWN: $($u.FileName) | $($u.Path)" -ForegroundColor Gray
        }
    }

    if ($RESULTS.Errors.Count -gt 0) {
        Write-Host "`n⚠️  ОШИБКИ:" -ForegroundColor Yellow
        foreach ($e in $RESULTS.Errors) {
            Write-Host "  $e" -ForegroundColor Yellow
        }
    }

    Write-Host "`n[✓] Сканирование завершено." -ForegroundColor Green
}

# ── Запуск ─────────────────────────────────────────────────────────────────
# Порядок важен: раньше JSON писался ДО Scan-Mods, поэтому в файл всегда
# попадали нули (TotalMods = 0, пустая статистика).
Scan-Mods
Show-Results

# ── Вывод в JSON ────────────────────────────────────────────────────────────
if ($Json -ne "") {
    $RESULTS | ConvertTo-Json -Depth 5 | Out-File -FilePath $Json -Encoding UTF8
    Write-Host "[✓] Результаты сохранены в $Json" -ForegroundColor Green
}
