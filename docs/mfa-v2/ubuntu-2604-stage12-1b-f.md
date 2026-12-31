# Ubuntu 26.04 — MFA v2 для штатного polkit, этап 12.1B-F

Исходный HEAD `27c8d33e57beacc85fe03c308ad05d3deb493c47` с принятыми изменениями 12.1B и отчётом [12.1B-R](ubuntu-2604-polkit-research.md) в рабочем дереве. Квалифицированы Ubuntu 26.04 amd64, штатный socket helper `127-2ubuntu1.1`, отдельный текстовый агент `pkttyagent`, TOTP и HOTP.

**Итог 12.1B — DONE в экспериментальном OTP-профиле.** Матрица B17.01–B17.22 пройдена. B17.02 фиксирует известный отказ встроенного агента как ожидаемый результат.

## Контракт доверия

До подключения хранилища временный PAM-модуль в изолированной VM проверил границу запроса. Штатный helper с действительным `PAM_USER` и результатом первичной проверки прошёл. Другой процесс с UID/GID 0 и тем же заявленным пользователем получил отказ. Fixture использовал одно безвредное сообщение, файлы и операции MFA отсутствовали. Доказательства в `boundary.log`.

Production-проверка состоит из следующих частей.

- Выделенный сокет `polkit-factor.sock` в централизованном runtime FIC, режим 0600. Daemon проверяет `SO_PEERCRED`, совпадение `SCM_CREDENTIALS` с отправителем пакета и привязывает PID через `SO_PEERPIDFD`. Проверяются inode штатного executable, cgroup экземпляра socket helper, загруженный PAM-модуль и эффективный unit systemd. Другой отправитель на унаследованном соединении отвергается. PAM worker перед отправкой проверяет PID, executable и cgroup настоящего `fic.service`.
- Штатные helper, unit, socket и PAM baseline квалифицированы по контрольным суммам. При admission проверяются эффективные unit paths, отсутствие drop-ins и необходимость перечитать units. Активная Authority учитывает точный набор маршрутов, известные файлы и доступность доверенного endpoint.
- Штатный PAM helper выполняет одну транзакцию. Проверенный граф пропускает к `pam_fic_factor` только после успешного `pam_unix`. Worker проверяет наличие первичного токена, берёт субъект из `PAM_USER` и повторно сверяет его перед завершением. Пароль остаётся в штатной PAM-транзакции. Daemon определяет локального пользователя и incarnation через существующее хранилище. UID инициатора polkit не выбирает регистрацию.
- Начало создаёт серверный одноразовый билет на 45 секунд, привязанный к живому helper, snapshot регистрации и Authority. Pending-запросов не больше 16. Перед проверкой под существующей lease повторно проверяются scope, профиль, generation, граф и локальная учётная запись. `MfaOtp` повторно проверяет snapshot, revision и incarnation под штатным StoreLock. Успех возвращается после durable commit.
- Сокет обрабатывает две фиксированные операции фактора. Административные команды, новые регистрации и файловый доступ через этот интерфейс отсутствуют. Отмена, отказ или исчезновение peer закрывают операцию. Если durable commit завершился, но ответ потерян, использованный код остаётся израсходованным.

Переиспользованы `FicAdminSocket`, `FicIpcClient`, `AdminSocketTransport`, `Authority`, `SystemLogin`, `MfaOtp`, `MfaSubjectStore` и MutationJournal. Endpoint работает в цикле действующего daemon. ENABLE и reapply проверяют его готовность. Disable освобождает PAM-проекцию через MutationJournal. Штатный account, session и password графы polkit сохранены, Ubuntu допускает свой точный `pam_env` без Debian-специфичного второго правила. Контракт Debian 13 остаётся прямым.

## Матрица B17

| ID | Проверка | Результат |
| --- | --- | --- |
| B17.01 | Штатный polkit без MFA | PASS. `pkttyagent` и `pkexec --disable-internal-agent /usr/bin/id -u` вернули UID 0 |
| B17.02 | Внутренний агент polkit 127 | PASS как проверка известного ограничения. Код 127 с `No session for cookie`, UID 0 не получен |
| B17.03 | TOTP | PASS, реальное `pkexec` с UID 0 |
| B17.04 | HOTP | PASS, реальное `pkexec` с UID 0, в том числе после reboot |
| B17.05 | Субъект | PASS. Вызов от другого непривилегированного UID использовал запись выбранного администратора. Запись инициатора побайтно совпала |
| B17.06 | Неверные данные | PASS, неверный пароль не меняет запись MFA. Неприемлемые и повторные OTP отклоняются |
| B17.07 | Отсутствие регистрации | PASS, зарегистрированный инициатор не заменяет отсутствующую регистрацию выбранного администратора |
| B17.08 | Отмена conversation | PASS, остановка агента на запросе OTP сохранила запись. Тот же код затем прошёл |
| B17.09 | Replay между маршрутами | PASS, `su` отверг HOTP, уже использованный в polkit |
| B17.10 | Конкурентный запрос | PASS. Пока polkit ожидал OTP, `su` подтвердил тот же HOTP. Polkit отверг устаревший snapshot, следующий HOTP прошёл |
| B17.11 | Rate limiting | PASS, после серии неприемлемых кодов ранее не использованный HOTP отклонён в polkit и `su` |
| B17.12 | Отказ daemon или IPC | PASS. Остановленный daemon, задержанный ответ IPC и истёкший запрос дали отказ. Неизрасходованные коды прошли после восстановления |
| B17.13 | Неподтверждённый клиент | PASS, root вне helper получает отказ. IPC-тест отвергает запись из процесса, унаследовавшего чужое соединение |
| B17.14 | Разделение полномочий | PASS, административная команда отвергнута на runtime endpoint. Билет обслуживает только две операции фактора |
| B17.15 | Изменение Authority или регистрации | PASS. После restart, смены generation или revoke во время диалога исходный запрос отклонён |
| B17.16 | ENABLE и reapply | PASS. При reapply прежняя generation; неподтверждённый unit drop-in остановил publication |
| B17.17 | Restart и reboot | PASS, сохранены регистрация и generation. Реальный HOTP после reboot при активных faillock, Password Quality и Password History |
| B17.18 | DISABLE | PASS, FIC PAM override снят, общие PAM-политики и регистрация сохранены, password-only снова даёт UID 0 |
| B17.19 | Повторный ENABLE | PASS, новая generation и реальный HOTP |
| B17.20 | Штатная изоляция | PASS, SHA256 vendor unit, socket и PAM совпали до и после. Прототип сохранил read-only границу, полная проверка прошла через IPC |
| B17.21 | Debian 13 ACC-22 | PASS, штатный пакетный runner подтвердил прямой HOTP polkit. Ubuntu runtime не участвует |
| B17.22 | Экспериментальный статус | PASS. Обычная и экспериментальная сборки Ubuntu, OFF по умолчанию, release с ON отвергнут |

## Регрессии и границы

- Ubuntu `B-options` подтвердил изменение трёх параметров faillock с сохранением generation и реальный TTY-вход. `B-password` подтвердил foreign/managed Quality, History, смену пароля, reapply, `pam_cap`, restart, reboot и DISABLE. `B-privilege` подтвердил `sudo-rs`, `sudo-i`, `sudo.ws`, `su` и `su-l`. Отдельный `sudo -u` между двумя непривилегированными UID потребовал MFA инициатора и запустил команду под запрошенным UID.
- Debian backend собран, целевые PAM/C2/Authority lifecycle CTest прошли 8 из 8. Для ACC-22 исходные штатные DEB `1.0.6~alpha` сверены по SHA256, затем в тестовом основном DEB заменены собранные daemon и PAM worker. Native ACC-22 завершился с кодом 0.
- В изолированном Ubuntu контейнере прошли IPC paths, протокол, transport в обоих режимах, PAM control-flow и оба System proof, MFA admin, flow, OTP и profile. Обычный запуск Unix-socket тестов в основном sandbox дал SKIP. Контейнерный прогон выполнил их реально. Статические проверки упаковки, синтаксис runner и `git diff --check` прошли.
- Известная регрессия встроенного агента остаётся в проверенной версии polkit. Используется штатный отдельный агент. [Upstream #686](https://github.com/polkit-org/polkit/issues/686)
- Global FIDO с установленным polkit отклоняется до publication. Для дальнейшей квалификации нужны доказательство доступа к устройству при сохранении его штатной изоляции, безопасный срок жизни FIDO challenge и нативный device/agent E2E. Графические агенты и self-enrollment polkit за пределами данного этапа.

## Воспроизведение и журналы

Используется подготовка Ubuntu Minimal Cloud, SHA256 и CMake staging из [12.1B](ubuntu-2604-stage12-1b.md). Режимы runner `B17`, `B17-faults`, `B-options`, `B-password` и `B-privilege` запускаются на отдельных временных дисках.

```bash
runner=tests/integration/mfa-v2/system/ubuntu-2604/run.sh
bash "$runner" "$image" "$staging" "$ubuntu_debs" B17 "$logs/ubuntu-B17.log"
bash "$runner" "$image" "$staging" "$ubuntu_debs" B17-faults "$logs/ubuntu-B17-faults.log"
```

[Нативный B17](/var/tmp/fic-121bf/ubuntu-B17-final.log) · [Ошибки и смена generation](/var/tmp/fic-121bf/ubuntu-B17-faults.log) · [Доказательство происхождения helper](/var/tmp/fic-121bf/boundary.log) · [Скрипты контрольной точки](/var/tmp/fic-121bf/fixture/run.sh) · [Debian ACC-22](/var/tmp/fic-121bf/debian-ACC22.log) · [Ubuntu целевые тесты](/var/tmp/fic-121bf/ubuntu-targeted.log)
