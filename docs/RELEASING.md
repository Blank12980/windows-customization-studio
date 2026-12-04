# Подписанные релизы Такта

GitHub Actions запускает [Release](../.github/workflows/release.yml) при отправке тега `vMAJOR.MINOR.PATCH`. Тег должен указывать на коммит в `main` и совпадать с версией пакета `takt` в `Cargo.toml`. CI проверяет форматирование, Clippy и тесты, затем передаёт собранный `takt.exe` на подпись.

В релиз входят подписанный EXE, portable ZIP с тем же подписанным `takt.exe`, открытый сертификат `takt-signing.cer` и файл контрольных сумм `SHA256SUMS.txt`. SignTool подписывает EXE с SHA-256, получает метку времени RFC 3161 и проверяет Authenticode перед упаковкой. Ошибка проверки или отсутствие сертификата останавливает публикацию. [Документация SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool)

## Настройка подписи

Создайте в PowerShell 7 сертификат self-signed для подписи кода и используйте его для следующих релизов до ротации.

```powershell
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Takt Release Signing' `
    -CertStoreLocation Cert:\CurrentUser\My -KeyAlgorithm RSA -KeyLength 3072 `
    -HashAlgorithm SHA256 -KeyExportPolicy Exportable -NotAfter (Get-Date).AddYears(2)
$pfx = Join-Path $env:LOCALAPPDATA 'Takt-Release-Signing.pfx'
$password = Read-Host 'Пароль нового PFX' -AsSecureString
Export-PfxCertificate -Cert $cert -FilePath $pfx -Password $password
```

В **Settings → Environments** создайте окружение `release`. Добавьте два секрета окружения. `TAKT_SIGNING_PFX_BASE64` содержит PFX в Base64, `TAKT_SIGNING_PFX_PASSWORD` содержит пароль PFX. Эти команды GitHub CLI выполняются из репозитория.

```powershell
[Convert]::ToBase64String([IO.File]::ReadAllBytes($pfx)) | gh secret set TAKT_SIGNING_PFX_BASE64 --env release
gh secret set TAKT_SIGNING_PFX_PASSWORD --env release
```

Храните резервную копию PFX и пароль вне репозитория. Base64 — это представление файла, а защиту обеспечивают пароль PFX и хранилище секретов GitHub. Ограничьте создание тегов `v*` доверенными сопровождающими. При ротации обновите оба секрета и сообщите пользователям SHA-256 нового публичного сертификата. [Секреты GitHub Actions](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-secrets)

## Локальная проверка сборки и подписи

Потребуются PowerShell 7, Windows SDK с SignTool и доступ к `timestamp.digicert.com` по порту 80. Выполните команды в PowerShell с правами администратора и под той же учётной записью, где создан сертификат. `-TrustSelfSigned` временно добавляет открытый сертификат в хранилище корней для проверки, а затем удаляет его, если добавил сам. [Служба меток времени DigiCert](https://knowledge.digicert.com/solution/troubleshooting-timestamping-problems)

```powershell
cargo build --release --locked
if ($LASTEXITCODE -ne 0) { throw 'Сборка завершилась ошибкой.' }
.\scripts\New-ReleaseAssets.ps1 -BinaryPath .\target\release\takt.exe `
    -VersionTag v0.9.1 -CertificateThumbprint $cert.Thumbprint `
    -OutputDirectory (Join-Path $env:TEMP "takt-signing-check-$([guid]::NewGuid())") -TrustSelfSigned
```

## Публикация новой версии

1. Обновите версию `takt` в `Cargo.toml` и `Cargo.lock`, внесите запись в `CHANGELOG.md` и проведите изменения через `main` отдельными коммитами по [правилам участия](../CONTRIBUTING.md#история-коммитов).
2. Получите актуальный `main` и проверьте коммит, который пометите тегом. В примере используется `v0.9.2`.

   ```powershell
   git fetch origin main
   git log --oneline v0.9.1..origin/main
   git log --full-history --name-status v0.9.1..origin/main -- dev/
   git ls-tree --name-only origin/main -- dev
   ```

   Две проверки пути `dev/` должны вернуть пустой результат. В следующих релизах подставляйте в диапазон предыдущий опубликованный тег.

3. Поставьте аннотированный тег и отправьте только его. Публикацию с готовыми файлами выполнит GitHub Actions.

   ```powershell
   git tag -a v0.9.2 origin/main -m 'Release v0.9.2'
   git push origin refs/tags/v0.9.2
   ```

## Проверка скачанного релиза

Сравните SHA-256 EXE или ZIP с `SHA256SUMS.txt` через `Get-FileHash -Algorithm SHA256`. Для проверки издателя self-signed релиза отдельно сверяйте SHA-256 файла `takt-signing.cer` со значением, полученным от сопровождающего по доверенному каналу. Если вы доверяете этому сертификату, импортируйте его для своего пользователя и проверьте EXE из релиза или архива. Self-signed сертификат требует явного доверия Windows и сам по себе не подтверждает репутацию в SmartScreen.

```powershell
Get-FileHash -Algorithm SHA256 .\takt-signing.cer
# Выполните импорт после сверки отпечатка.
$trusted = Import-Certificate -FilePath .\takt-signing.cer -CertStoreLocation Cert:\CurrentUser\Root
$signature = Get-AuthenticodeSignature -LiteralPath .\takt.exe
$signature | Format-List Status, SignerCertificate, TimeStamperCertificate
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $trusted.Thumbprint) {
    throw 'Подпись недействительна или совпадение с сертификатом издателя не подтверждено.'
}
```

В примере `takt.exe` извлечён из portable ZIP. Для standalone EXE укажите его имя в `-LiteralPath`.
