# Fixture test for scour-dryrun.ps1: fake TEMP/AppData + a mocked Gemini. Nothing leaves this PC.
param([string]$Script, [string]$Work)
$ErrorActionPreference = "Stop"
$fail = 0
function Check($name, $ok) { if ($ok) { Write-Host "PASS $name" } else { Write-Host "FAIL $name"; $script:fail++ } }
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
MakeFile "$local\Mozilla\Firefox\Profiles\ab.default\cache2\entries\e1" (2*$MB) 5
MakeFile "$local\Mozilla\Firefox\Profiles\ab.default\storage\s1" (2*$MB) 5
[void][IO.Directory]::CreateDirectory("$fx\AppData\Roaming")
$m = "$fx\Media"
MakeFile "$m\ep12_final.mp4" (3*$MB) 90
MakeFile "$m\thumbnail.png" 100 90
$uni = "$m\caf" + [char]0xE9 + "_old.mp4"
MakeFile $uni (2*$MB) 90
MakeFile "$m\Family_2019\kids.mp4" (4*$MB) 400
MakeFile "$m\Mixed\Backup\b.zip" (2*$MB) 400
MakeFile "$m\Mixed\render_old\r.mov" (2*$MB) 400
MakeFile "$m\Secret\s.mp4" (2*$MB) 400

$env:TEMP = "$local\Temp"; $env:LOCALAPPDATA = $local; $env:APPDATA = "$fx\AppData\Roaming"
$global:sent = New-Object System.Collections.ArrayList
function global:Invoke-RestMethod {
    param($Method, $Uri, $Headers, $ContentType, $Body, $TimeoutSec, $MaximumRedirection, $ErrorAction)
    $text = [Text.Encoding]::UTF8.GetString($Body)
    [void]$global:sent.Add(@{ Uri = $Uri; Text = $text; Key = $Headers["x-goog-api-key"] })
    $o = $text | ConvertFrom-Json
    $ans = @{}
    foreach ($q in $o.questions.PSObject.Properties) {
        if (-not $q.Name.StartsWith("action_")) { continue }
        $n = $q.Name.Substring(7)
        $line = [regex]::Match($o.input[0].text, "(?m)^Item ${n}: (.*)$").Groups[1].Value
        $path = ($line -split " -- ")[0]
        $pr = @{ skip = 0.95; suggest_cleanup = 0.03; review_required = 0.02 }
        if ($path.EndsWith("Media")) { $pr = @{ go_deeper = 0.9; skip = 0.1 } }
        elseif ($path -match "(ep12_final\.mp4|_old\.mp4|Mixed|render_old)$") { $pr = @{ suggest_cleanup = 0.93; skip = 0.07 } }
        $ans["action_$n"] = [PSCustomObject]@{ type = "choice"; probabilities = [PSCustomObject]$pr }
        $ans["keep_$n"] = [PSCustomObject]@{ type = "noul"; noul = 0.02 }
    }
    return [PSCustomObject]@{ answers = [PSCustomObject]$ans }
}
$out = Join-Path $Work "report.json"
$rb = Join-Path $Work "rules.md"
[IO.File]::WriteAllText($rb, "Clean old YouTube videos.`nNever touch folders named Family/Backup.")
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
Check "temp: fresh/repo/Temp itself not offered" (@($l1 | Where-Object { $_ -like "*fresh" -or $_ -like "*repo" -or $_ -like "*\Temp" }).Count -eq 0)
Check "firefox cache2 only" ((@($l1 -like "*Firefox*").Count -eq 1) -and (@($l1 -like "*cache2").Count -eq 1))
$ai = @($r.ai_triage_preview)
$ai | ForEach-Object { Write-Host ("{0} {1} {2} | {3}" -f $_.action, $_.kind, ($_.anonymized_path -split "Media")[-1], $_.reason) }
function Act($end) { $h = @($ai | Where-Object { $_.anonymized_path.EndsWith($end) }); if ($h.Count) { $h[0].action } else { "" } }
Check "ai: opens Media" ((Act "Media") -eq "GO_DEEPER")
Check "ai: big file suggested" ((Act "ep12_final.mp4") -eq "SUGGEST_CLEANUP")
Check "ai: unicode name survives" ((Act ("caf" + [char]0xE9 + "_old.mp4")) -eq "SUGGEST_CLEANUP")
Check "ai: parent with Backup blocked" ((Act "Mixed") -eq "BLOCKED_BY_SAFETY")
Check "ai: sibling of Backup offered" ((Act "render_old") -eq "SUGGEST_CLEANUP")
$all = ($global:sent | ForEach-Object { $_.Text }) -join "`n"
$items = ([regex]::Matches($all, 'Item \d+: .*?(?= -- )') | ForEach-Object { $_.Value }) -join "`n"
Check "privacy: Family, Backup, excluded never sent as items" (-not ($items -match "Family_2019|\\Backup|Secret") -and -not $all.Contains("Secret"))
Check "privacy: username never sent or reported" (-not ($all.ToLower().Contains("\\" + $env:USERNAME.ToLower())) -and -not $raw.ToLower().Contains("\\" + $env:USERNAME.ToLower()))
Check "key in header, not url" ($global:sent[0].Key -eq "test-key" -and -not $global:sent[0].Uri.Contains("key="))
Check "endpoint" ($global:sent[0].Uri.EndsWith("/v1beta/decisions"))
# spend cap
$global:sent.Clear()
& $Script -Paths $m -MinFolderMB 1 -NoPrompt -SkipSystemRules -RunAi -ApiKey "k" -MaxAiUsd 0.0000001 -OutputPath $out | Out-Null
Check "spend cap stops before first call" ($global:sent.Count -eq 0)
exit $fail
