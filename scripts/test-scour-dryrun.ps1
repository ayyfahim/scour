# Fixture test for scour-dryrun.ps1: fake TEMP/AppData + a mocked AI. Nothing leaves this PC.
# -Part main, leftovers or providers runs one third, so they can run side by side (each with its own -Work).
param([string]$Script, [string]$Work, [ValidateSet('all', 'main', 'leftovers', 'providers')][string]$Part = 'all')
$ErrorActionPreference = "Stop"
$fail = 0
function Check($name, $ok) { if ($ok) { Write-Host "PASS $name" } else { Write-Host "FAIL $name"; $script:fail++ } }
function Act($end) { $h = @($ai | Where-Object { $_.anonymized_path.EndsWith($end) }); if ($h.Count) { $h[0].action } else { "" } }
function MakeFile($p, [long]$size, [int]$age) {
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($p))
    $f = [IO.File]::Create($p); $f.SetLength($size); $f.Close()
    $t = [DateTime]::UtcNow.AddDays(-$age)
    [IO.File]::SetCreationTimeUtc($p, $t); [IO.File]::SetLastWriteTimeUtc($p, $t)
}
[void][IO.Directory]::CreateDirectory($Work)
$Work = (New-Object IO.DirectoryInfo($Work)).FullName -replace '\\+', '\'
$fx = Join-Path $Work "fx"
$local = "$fx\AppData\Local"
$MB = 1048576
MakeFile "$local\Temp\old_installer\setup.exe" (2*$MB) 20
MakeFile "$local\Temp\old_installer\x.dll" 1000 20
MakeFile "$local\Temp\fresh\new.bin" (2*$MB) 0
MakeFile "$local\Temp\repo\.git\config" 10 20
MakeFile "$local\Temp\repo\big.bin" (2*$MB) 20
MakeFile "$local\Temp\single.db" (2*$MB) 20
MakeFile "$local\Temp\single.log" (2*$MB) 20
MakeFile "$local\Temp\deep\a\b\c\cert.pfx" (2*$MB) 20
foreach ($app in @("AppOne", "AppTwo")) {
    MakeFile "$local\$app\cc\data.bin" (2*$MB) 40
    [IO.File]::WriteAllText("$local\$app\cc\CACHEDIR.TAG", "Signature: 8a477f597d28d172789f06886806bc55")
}
# A Python program installed by uv carries the same tag, but is no cache
MakeFile "$fx\AppData\Roaming\uv\tools\sometool\lib.bin" (2*$MB) 40
MakeFile "$fx\AppData\Roaming\uv\tools\sometool\pyvenv.cfg" 10 40
[IO.File]::WriteAllText("$fx\AppData\Roaming\uv\tools\sometool\CACHEDIR.TAG", "Signature: 8a477f597d28d172789f06886806bc55")
MakeFile "$local\Mozilla\Firefox\Profiles\ab.default\cache2\entries\e1" (2*$MB) 5
MakeFile "$local\Mozilla\Firefox\Profiles\ab.default\storage\s1" (2*$MB) 5
[void][IO.Directory]::CreateDirectory("$fx\AppData\Roaming")
$roaming = "$fx\AppData\Roaming"
MakeFile "$roaming\Code\CachedData\v1\main.code" (2*$MB) 5
MakeFile "$roaming\Code\User\History\h1\e1" (2*$MB) 5
MakeFile "$local\Steam\htmlcache\Default\Cache\Cache_Data\f_0001" (2*$MB) 5
MakeFile "$local\Steam\htmlcache\Default\Network\Cookies" (2*$MB) 5
$teams = "$local\Packages\MSTeams_8wekyb3d8bbwe\LocalCache\Microsoft\MSTeams\EBWebView"
MakeFile "$teams\WV2Profile_tfw\Code Cache\js\x" (2*$MB) 5
MakeFile "$teams\WV2Profile_tfw\IndexedDB\chat" (2*$MB) 5
$m = "$fx\Media"
MakeFile "$m\ep12_final.mp4" (3*$MB) 90
MakeFile "$m\thumbnail.png" 100 90
$uni = "$m\caf" + [char]0xE9 + "_old.mp4"
MakeFile $uni (2*$MB) 90
MakeFile "$m\Family_2019\kids.mp4" (4*$MB) 400
MakeFile "$m\Mixed\Backup\b.zip" (2*$MB) 400
MakeFile "$m\Mixed\render_old\r.mov" (2*$MB) 400
MakeFile "$m\Secret\s.mp4" (2*$MB) 400
MakeFile "$m\DriveFS\upload.bin" (2*$MB) 400
MakeFile "$m\.ssh\id_big" (2*$MB) 400
# "cachetwo" starts with the same letters as the tagged "cache", but is its own cache
foreach ($c in @("cache", "cachetwo")) {
    MakeFile "$m\Tagged\$c\data.bin" (2*$MB) 40
    [IO.File]::WriteAllText("$m\Tagged\$c\CACHEDIR.TAG", "Signature: 8a477f597d28d172789f06886806bc55")
}
MakeFile "$m\abandoned_test\t.bin" (2*$MB) 90
MakeFile "$m\my_thesis\t.bin" (2*$MB) 90
MakeFile "$m\Twins.old\a.bin" (2*$MB) 90
# One 6 MB file under two names must count once
MakeFile "$m\Twins\a.bin" (6*$MB) 90
& cmd.exe /c mklink /H "$m\Twins\b.bin" "$m\Twins\a.bin" | Out-Null
# Real two-second clips, padded to count as big files
$clips = Join-Path $PSScriptRoot "..\crates\scour-core\tests\fixtures"
foreach ($ext in @("mp4", "mkv")) {
    $clip = "$m\Clips\2024_01.$ext"
    [void][IO.Directory]::CreateDirectory("$m\Clips")
    [IO.File]::Copy("$clips\clip.$ext", $clip)
    $f = [IO.File]::Open($clip, [IO.FileMode]::Open); $f.SetLength(2*$MB); $f.Close()
}

$env:TEMP = "$local\Temp"; $env:LOCALAPPDATA = $local; $env:APPDATA = "$fx\AppData\Roaming"
$global:sent = New-Object System.Collections.ArrayList
$global:failTimes = 0
# Answers like Gemini, OpenRouter or OpenAI, depending on the address
function global:Invoke-RestMethod {
    param($Method, $Uri, $Headers, $ContentType, $Body, $TimeoutSec, $MaximumRedirection, $ErrorAction)
    $text = [Text.Encoding]::UTF8.GetString($Body)
    [void]$global:sent.Add(@{ Uri = $Uri; Text = $text; Key = $Headers["x-goog-api-key"]; Bearer = $Headers["Authorization"] })
    if ($global:failTimes -gt 0) { $global:failTimes--; throw (New-Object System.Net.WebException("The operation has timed out")) }
    $o = $text | ConvertFrom-Json
    $openAi = $Uri.Contains("openai.com"); $router = $Uri.Contains("openrouter.ai")
    $items = if ($openAi) { $o.input[0].content[0].text } elseif ($router) { $o.state } else { $o.input[0].text }
    $ids = if ($openAi) { @($o.questions | ForEach-Object { $_.name }) } else { @($o.questions.PSObject.Properties | ForEach-Object { $_.Name }) }
    $ans = @{}; $list = @()
    foreach ($id in $ids) {
        $n = $id.Split("_")[1]
        $line = [regex]::Match($items, "(?m)^Item ${n}: (.*)$").Groups[1].Value
        $path = ($line -split " -- ")[0]
        if ($id.StartsWith("action_")) {
            $pr = @{ skip = 0.95; suggest_cleanup = 0.03; review_required = 0.02 }
            if ($path -match "(Media|Tagged)$") { $pr = @{ go_deeper = 0.9; skip = 0.1 } }
            elseif ($path -match "(ep12_final\.mp4|_old\.mp4|Mixed|render_old)$") { $pr = @{ suggest_cleanup = 0.93; skip = 0.07 } }
            $top = @($pr.GetEnumerator() | Sort-Object Value -Descending)[0]
            if ($openAi) { $list += [PSCustomObject]@{ type = "choice"; name = $id; choice = $top.Key; probabilities = @($pr.GetEnumerator() | ForEach-Object { [PSCustomObject]@{ value = $_.Key; probability = $_.Value } }) } }
            elseif ($router) { $ans[$id] = [PSCustomObject]@{ type = "choice"; choice = $top.Key; confidence = $top.Value } }
            else { $ans[$id] = [PSCustomObject]@{ type = "choice"; probabilities = [PSCustomObject]$pr } }
        } else {
            $yes = 0.02
            if ($id.StartsWith("junk_") -and $path -match "(abandoned_test|my_thesis)$") { $yes = 0.92 }
            if ($id.StartsWith("keep_") -and $path -match "my_thesis$") { $yes = 0.9 }
            if ($openAi) { $list += [PSCustomObject]@{ type = "predicate"; name = $id; probability = $yes } } else { $ans[$id] = [PSCustomObject]@{ type = "noul"; noul = $yes } }
        }
    }
    if ($openAi) { return [PSCustomObject]@{ answers = $list } }
    return [PSCustomObject]@{ answers = [PSCustomObject]$ans }
}
$out = Join-Path $Work "report.json"
$rb = Join-Path $Work "rules.md"
[IO.File]::WriteAllText($rb, "Clean old YouTube videos.`nNever touch: family, backup")
if ($Part -eq "all" -or $Part -eq "main") {
& $Script -Paths $m -Exclude "$m\Secret,$local\AppTwo" -MinFolderMB 1 -MinCandidateMB 1 -NoPrompt -RunAi -ApiKey "test-key" -Rulebook $rb -OutputPath $out | Out-Null
$raw = [IO.File]::ReadAllText($out)
$r = $raw | ConvertFrom-Json
$l1 = @($r.layer1_known_rules | ForEach-Object { $_.anonymized_path })
Write-Host ($l1 -join "`n")
Check "temp: old installer offered" (@($l1 -like "*old_installer").Count -eq 1)
Check "temp: single log file offered" (@($l1 -like "*single.log").Count -eq 1)
Check "temp: database and deep key never offered" (@($l1 | Where-Object { $_ -like "*single.db" -or $_ -like "*\deep" }).Count -eq 0)
$l2 = @($r.layer2_structural_fingerprints | ForEach-Object { $_.anonymized_path })
Check "exclude: AppData cache honoured" ((@($l2 -like "*AppOne*").Count -eq 1) -and (@($l2 -like "*AppTwo*").Count -eq 0))
Check "uv: installed Python tool is no cache" (@($l2 -like "*sometool*").Count -eq 0)
Check "cache next to a cache with a similar name" (@($l2 -like "*\Tagged\*").Count -eq 2)
Check "drivefs and ssh keys: never even listed" (-not ($raw -match "DriveFS|\.ssh"))
Check "temp: fresh/repo/Temp itself not offered" (@($l1 | Where-Object { $_ -like "*fresh" -or $_ -like "*repo" -or $_ -like "*\Temp" }).Count -eq 0)
Check "firefox cache2 only" ((@($l1 -like "*Firefox*").Count -eq 1) -and (@($l1 -like "*cache2").Count -eq 1))
Check "vs code: cache only" ((@($l1 -like "*\Code\CachedData").Count -eq 1) -and (@($l1 -like "*\Code\User*").Count -eq 0))
Check "steam: web cache only, never the login" ((@($l1 -like "*htmlcache*").Count -eq 1) -and (@($l1 -like "*htmlcache\Default\Cache\Cache_Data").Count -eq 1))
Check "teams: cache in every profile, never chats" ((@($l1 -like "*EBWebView*").Count -eq 1) -and (@($l1 -like "*WV2Profile_tfw\Code Cache").Count -eq 1))
$twins = @($r.top_folder_summaries | Where-Object { $_.anonymized_path.EndsWith("Twins") })
Check "hard links: counted once" ($twins.Count -eq 1 -and $twins[0].total_size_bytes -eq 6*$MB -and $r.scan_stats.deduplicated_hardlinks -eq 1)
foreach ($ext in @("mp4", "mkv")) {
    $v = @($r.tier1_video_probes | Where-Object { $_.anonymized_path.EndsWith("2024_01.$ext") })
    Check "video: $ext length and size" ($v.Count -eq 1 -and [Math]::Abs($v[0].duration_secs - 2) -lt 0.2 -and $v[0].width -eq 160 -and $v[0].height -eq 120)
}
$ai = @($r.ai_triage_preview)
$ai | ForEach-Object { Write-Host ("{0} {1} {2} | {3}" -f $_.action, $_.kind, ($_.anonymized_path -split "Media")[-1], $_.reason) }
Check "ai: opens Media" ((Act "Media") -eq "GO_DEEPER")
Check "ai: big file suggested" ((Act "ep12_final.mp4") -eq "SUGGEST_CLEANUP")
Check "ai: unicode name survives" ((Act ("caf" + [char]0xE9 + "_old.mp4")) -eq "SUGGEST_CLEANUP")
Check "ai: parent with Backup blocked" ((Act "Mixed") -eq "BLOCKED_BY_SAFETY")
Check "ai: sibling of Backup offered" ((Act "render_old") -eq "SUGGEST_CLEANUP")
$extra = @($ai | Where-Object { $_.anonymized_path.EndsWith("abandoned_test") })
Check "ai: clear leftovers outside the Rulebook are only for review" ($extra.Count -eq 1 -and $extra[0].action -eq "REVIEW_REQUIRED" -and $extra[0].reason -like "Not in your Rulebook*")
Check "ai: something to keep is never listed as leftover" ((Act "my_thesis") -eq "SKIP")
$all = ($global:sent | ForEach-Object { $_.Text }) -join "`n"
$items = ([regex]::Matches($all, 'Item \d+: .*?(?= -- )') | ForEach-Object { $_.Value }) -join "`n"
Check "ai: not asked about what the rules already offer" (($items -match "Tagged") -and -not ($items -match "\\cache"))
Check "ai: told what the rules suspect" ($all -match "Twins\.old -- [^\r\n]*?scan note: may be old backup")
Check "ai: biggest first" ($global:sent[1].Text -match "Item 0: [^|]*?Twins -- ")
Check "privacy: Family, Backup, excluded never sent as items" (-not ($items -match "Family_2019|\\Backup|Secret") -and -not $all.Contains("Secret"))
Check "privacy: username never sent or reported" (-not ($all.ToLower().Contains("\\" + $env:USERNAME.ToLower())) -and -not $raw.ToLower().Contains("\\" + $env:USERNAME.ToLower()))
Check "key in header, not url" ($global:sent[0].Key -eq "test-key" -and -not $global:sent[0].Uri.Contains("key="))
Check "endpoint" ($global:sent[0].Uri.EndsWith("/v1beta/decisions"))
}
if ($Part -eq "all" -or $Part -eq "leftovers") {
# Leftovers: old app versions, updater downloads, copies, archives and video working files
foreach ($v in @("app-1.2.9", "app-1.2.10")) {
    MakeFile "$local\Acme\$v\acme.exe" (2*$MB) 30
    MakeFile "$local\Acme\$v\acme.dll" 1000 30
    MakeFile "$local\Vaulted\$v\acme.exe" (2*$MB) 30
}
MakeFile "$local\Vaulted\app-1.2.9\data\user.sqlite" 1000 30
foreach ($v in @("20.1.0", "22.1.0")) { MakeFile "$local\node\$v\node.exe" (2*$MB) 30 }
MakeFile "$local\Half\3.1.0\a.exe" (4*$MB) 30
MakeFile "$local\Half\3.2.0\a.exe" 1000 30
MakeFile "$local\acme-updater\pending\setup.exe" (2*$MB) 30
MakeFile "$local\other-updater\installer.exe" (2*$MB) 30
MakeFile "$local\other-updater\settings.json" 10 30
MakeFile "$local\Acme\downloads\pkg.msix" (2*$MB) 30
MakeFile "$local\Acme\newpkg\pkg.msix" (2*$MB) 0
MakeFile "$local\zen\Profiles\p.default\cache2\entries\e1" (2*$MB) 5
MakeFile "$local\zen\Profiles\p.default\storage\s1" (2*$MB) 5
MakeFile "$fx\.codex\sessions\2026\chat.jsonl" (2*$MB) 5
MakeFile "$fx\.cache\normal\x.bin" (2*$MB) 30
MakeFile "$fx\.cache\browser\Default\Cookies" (2*$MB) 30
MakeFile "$fx\.m2\settings.xml" (2*$MB) 30
$lo = "$fx\Stuff"
MakeFile "$lo\repo.backup-20260101\a.bin" (2*$MB) 30
MakeFile "$lo\repo\a.bin" (2*$MB) 30
MakeFile "$lo\alone.bak" (2*$MB) 30
MakeFile "$lo\clip.mp4.rejected-dark" (2*$MB) 30
MakeFile "$lo\tool.zip" (2*$MB) 30
MakeFile "$lo\tool\t.bin" (3*$MB) 30
MakeFile "$lo\notes.zip" (2*$MB) 30
MakeFile "$lo\notes\n.txt" 100 30
MakeFile "$lo\Ep1\final.mp4" (2*$MB) 30
MakeFile "$lo\Ep1\edit\part..1.mp4" (3*$MB) 30
MakeFile "$lo\Ep2\edit\only.mp4" (3*$MB) 30
MakeFile "$lo\Portable\cache2\entries\0123456789ABCDEF0123456789ABCDEF01234567" (2*$MB) 30
[IO.File]::WriteAllBytes("$lo\Portable\cache2\index", [byte[]](0, 0, 0, 13, 1, 2))
MakeFile "$lo\Unknown\cache2\entries\precious.txt" (2*$MB) 30
[IO.File]::WriteAllBytes("$lo\Unknown\cache2\index", [byte[]](0, 0, 0, 13, 1, 2))

foreach ($c in @("SqlCache", "NotSqlCache")) { MakeFile "$lo\$c\sqldb0" (2*$MB) 30 }
[IO.File]::WriteAllText("$lo\SqlCache\index", "SQLCacheWal3")
[IO.File]::WriteAllText("$lo\NotSqlCache\index", "my own notes")
foreach ($n in @("index", "data_0", "data_1", "data_2", "data_3")) { MakeFile "$lo\OpenApp\$n" $MB 30 }
$openApp = [IO.File]::Open("$lo\OpenApp\index", [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
MakeFile "$local\Acme\partial\partial.msix" (2*$MB) 30
MakeFile "$local\Acme\partial\validator" 10 30

$env:USERPROFILE = $fx
$out5 = Join-Path $Work "leftovers.json"
& $Script -Paths $lo -MinFolderMB 1 -MinCandidateMB 1 -NoPrompt -OutputPath $out5 | Out-Null
$openApp.Close()
$r5 = [IO.File]::ReadAllText($out5) | ConvertFrom-Json
$l5 = @($r5.layer5_leftovers | ForEach-Object { $_.anonymized_path })
$l5r1 = @($r5.layer1_known_rules | ForEach-Object { $_.anonymized_path })
$held = @($r5.held_back | ForEach-Object { $_.anonymized_path })
$any = @($l5) + @($l5r1) + @($r5.layer2_structural_fingerprints | ForEach-Object { $_.anonymized_path })
Write-Host ($l5 -join "`n")
function Has($list, $end) { return (@($list | Where-Object { $_.EndsWith($end) }).Count -eq 1) }
Check "old version: offered, the newest never" ((Has $l5 "\Acme\app-1.2.9") -and -not (Has $any "app-1.2.10"))
Check "old version: a database inside holds it back" ((Has $held "\Vaulted\app-1.2.9") -and -not (Has $any "\Vaulted\app-1.2.9"))
Check "old version: toolchains and half downloads are left alone" (@($any | Where-Object { $_ -match "\\node\\|\\Half\\" }).Count -eq 0)
Check "updater: only a pure download folder" ((Has $l5 "\acme-updater") -and -not (Has $any "\other-updater"))
Check "installer download: old one offered, new one held back" ((Has $l5 "\Acme\downloads") -and (Has $held "\Acme\newpkg"))
Check "chromium sql cache: checked by content" ((Has $any "\SqlCache") -and -not (Has $any "\NotSqlCache"))
Check "chromium cache of an open app: held back" ((Has $held "\OpenApp") -and -not (Has $any "\OpenApp"))
Check "unfinished app download offered" (Has $l5 "\Acme\partial")
Check "zen: cache only" ((Has $l5r1 "p.default\cache2") -and @($any -like "*storage*").Count -eq 0)
Check "home: chats need a review" (@($r5.layer1_known_rules | Where-Object { $_.anonymized_path.EndsWith(".codex\sessions") -and $_.risk -eq "review" }).Count -eq 1)
Check "home: a login inside .cache holds it back" ((Has $l5r1 ".cache\normal") -and (Has $held ".cache\browser") -and @($any -like "*.m2*").Count -eq 0)
Check "backup: only with the original next to it" ((Has $l5 "repo.backup-20260101") -and -not (Has $any "alone.bak"))
Check "rejected clip offered" (Has $l5 "clip.mp4.rejected-dark")
Check "archive: only when really unpacked" ((Has $l5 "tool.zip") -and -not (Has $any "notes.zip"))
Check "video work folder: only next to finished videos" ((Has $l5 "Ep1\edit") -and -not (Has $any "Ep2\edit"))
Check "firefox-type cache: checked by content" ((Has $any "Portable\cache2") -and @($any -like "*Unknown*").Count -eq 0)
}
if ($Part -eq "all" -or $Part -eq "providers") {
# Other providers get the same questions in their own format, and one hiccup does not end the run
foreach ($case in @(@("typesafe/jev-1.16", "https://openrouter.ai/api/v1/decisions"), @("gpt-6-luna", "https://api.openai.com/v1/decisions"))) {
    $global:sent.Clear(); $global:failTimes = 1
    & $Script -Paths $m -Exclude "$m\Secret" -MinFolderMB 1 -NoPrompt -SkipSystemRules -RunAi -ApiKey "k2" -AiModel $case[0] -Rulebook $rb -OutputPath $out | Out-Null
    $ai = @(([IO.File]::ReadAllText($out) | ConvertFrom-Json).ai_triage_preview)
    $same = (Act "ep12_final.mp4") -eq "SUGGEST_CLEANUP" -and (Act "Mixed") -eq "BLOCKED_BY_SAFETY" -and (Act "abandoned_test") -eq "REVIEW_REQUIRED" -and (Act "my_thesis") -eq "SKIP"
    Check "$($case[0]): same verdicts after a retry" ($same -and $global:sent[0].Text -eq $global:sent[1].Text)
    Check "$($case[0]): right address, key only in its header" ($global:sent[0].Uri -eq $case[1] -and $global:sent[0].Bearer -eq "Bearer k2" -and $null -eq $global:sent[0].Key)
    if ($case[0].Contains("/")) { Check "openrouter: no data collection" ($global:sent[0].Text.Contains('"data_collection":"deny"')) }
}
$global:sent.Clear(); $global:failTimes = 9
& $Script -Paths $m -MinFolderMB 1 -NoPrompt -SkipSystemRules -RunAi -ApiKey "k" -OutputPath $out | Out-Null
Check "ai: gives up after one retry" ($global:sent.Count -eq 2)
$global:failTimes = 0
# Files directly in a drive are listed from 10 MB on, others from the normal limit.
# A temporary drive letter stands in for the drive.
$drive = "$Work\drive"
MakeFile "$drive\loose_trace.gz" (11*$MB) 30
MakeFile "$drive\loose_small.gz" (5*$MB) 30
MakeFile "$drive\sub\inside.gz" (11*$MB) 30
$letter = @("T", "U", "V", "W", "X", "Y") | Where-Object { -not (Test-Path "${_}:\") } | Select-Object -First 1
& subst.exe "${letter}:" $drive
try {
    & $Script -Paths "${letter}:\" -MinFolderMB 50 -NoPrompt -SkipSystemRules -OutputPath $out | Out-Null
} finally { & subst.exe "${letter}:" /D }
$big = @(([IO.File]::ReadAllText($out) | ConvertFrom-Json).large_files | ForEach-Object { $_.anonymized_path })
Check "loose files: listed from 10 MB on" ($big.Count -eq 1 -and $big[0].EndsWith("loose_trace.gz"))
# spend cap
$global:sent.Clear()
& $Script -Paths $m -MinFolderMB 1 -NoPrompt -SkipSystemRules -RunAi -ApiKey "k" -MaxAiUsd 0.0000001 -OutputPath $out | Out-Null
Check "spend cap stops before first call" ($global:sent.Count -eq 0)
}
exit $fail
