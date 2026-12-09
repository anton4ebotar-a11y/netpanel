<#
  Публикация новой версии NetPanel одной командой.
  Положите скачанный архив netpanel-X.Y.Z-src.tar.gz в папку «Загрузки» (или укажите путь) и запустите из папки репозитория:

      powershell -ExecutionPolicy Bypass -File tools\publish.ps1
      powershell -ExecutionPolicy Bypass -File tools\publish.ps1 -Archive C:\путь\netpanel-0.7.0-src.tar.gz -Notes "что нового"

  Скрипт распакует архив поверх репозитория, закоммитит, поставит тег vX.Y.Z и отправит всё на GitHub.
  Дальше GitHub Actions сам соберёт и выпустит релиз. Файл release.key скрипт не трогает.
#>
param(
  [string]$Archive = "",
  [string]$Notes = "",
  [switch]$Yes
)
$ErrorActionPreference = "Stop"
function Fail($m) { Write-Host "Ошибка: $m" -ForegroundColor Red; exit 1 }

$repo = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if (-not (Test-Path (Join-Path $repo ".git"))) { Fail "$repo — не git-репозиторий. Запускайте скрипт из клона (netpanel-git)." }
if (-not (Get-Command git -ErrorAction SilentlyContinue)) { Fail "Git не найден. Установите Git for Windows." }
if (-not (Get-Command tar -ErrorAction SilentlyContinue)) { Fail "Не найдена команда tar (нужна Windows 10 1803 или новее)." }

if (-not $Archive) {
  $dl = Join-Path $env:USERPROFILE "Downloads"
  $f = Get-ChildItem $dl -Filter "netpanel-*-src*.tar.gz" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
  if (-not $f) { Fail "В $dl нет netpanel-*-src.tar.gz. Скачайте архив из чата или укажите -Archive." }
  $Archive = $f.FullName
}
if (-not (Test-Path $Archive)) { Fail "Файл не найден: $Archive" }
Write-Host "Архив: $Archive"

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("netpanel-pub-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory $tmp | Out-Null
try {
  tar -xzf $Archive -C $tmp
  if ($LASTEXITCODE -ne 0) { Fail "Не удалось распаковать архив." }
  $src = Join-Path $tmp "netpanel"
  if (-not (Test-Path (Join-Path $src "VERSION"))) { Fail "В архиве нет netpanel\VERSION — это не тот архив." }
  $ver = (Get-Content (Join-Path $src "VERSION") -Raw).Trim()
  if ($ver -notmatch '^\d+\.\d+\.\d+$') { Fail "Странная версия в VERSION: '$ver'" }
  $tag = "v$ver"

  Push-Location $repo
  try {
    if (git tag -l $tag) { Fail "Тег $tag уже существует. Версия не повышена? Попросите новый архив." }
    if (git status --porcelain) { Write-Host "В репозитории есть несохранённые изменения — они тоже попадут в коммит." -ForegroundColor Yellow }

    # копируем поверх, ничего не удаляя; служебное и секретное пропускаем
    robocopy $src $repo /E /XD .git node_modules dist target __pycache__ .venv /XF release.key *.key /NFL /NDL /NJH /NJS /NP | Out-Null
    if ($LASTEXITCODE -ge 8) { Fail "Не удалось скопировать файлы (robocopy $LASTEXITCODE)." }

    git add -A
    $changed = git status --short
    if (-not $changed) { Fail "Изменений нет: эта версия уже в репозитории." }
    Write-Host ""; Write-Host "Будет отправлено ($tag):"; $changed | Select-Object -First 40 | ForEach-Object { "  $_" }
    if (($changed | Measure-Object).Count -gt 40) { "  ..." }
    if ($changed -match 'release\.key|\.key$') { Fail "В список попал файл ключа — остановился. Проверьте .gitignore." }
    if (-not $Yes) { $a = Read-Host "Отправить на GitHub? (y/N)"; if ($a -notmatch '^[yYдД]') { Write-Host "Отменено. Изменения оставлены в рабочей папке (git add уже выполнен)."; exit 0 } }

    if (-not $Notes) { $Notes = "Версия $ver" }
    git commit -m "${ver}: $Notes" | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "git commit не удался (проверьте git config user.name / user.email)." }
    git push
    if ($LASTEXITCODE -ne 0) { Fail "git push не удался. Если ветка разошлась: git pull --rebase, затем запустите скрипт снова с тем же архивом." }
    git tag -a $tag -m $Notes
    git push origin $tag
    if ($LASTEXITCODE -ne 0) { Fail "Не удалось отправить тег $tag." }
  } finally { Pop-Location }
} finally { Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue }

$origin = (git -C $repo remote get-url origin) -replace '\.git$', ''
Write-Host ""
Write-Host "Готово: тег $tag отправлен. Сборка релиза: $origin/actions" -ForegroundColor Green
Write-Host "Через 2-3 минуты в панели нажмите «Проверить» -> «Установить»."
