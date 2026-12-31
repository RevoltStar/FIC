# Ubuntu 26.04 — локальные PAM-политики и повышение привилегий MFA v2

База `27c8d33e57beacc85fe03c308ad05d3deb493c47`. Предыдущие доказательства находятся в [исследовании 12.0](ubuntu-2604-portability-research.md) и [отчёте 12.1A](ubuntu-2604-stage12-1a.md).

Статус этапа **DONE, 24 PASS в экспериментальном OTP-профиле**. Приёмка polkit закрыта в [12.1B-F](ubuntu-2604-stage12-1b-f.md) для квалифицированной Ubuntu 26.04 с отдельным штатным агентом.

## Реализация

- Экспериментальный System MFA использует тот же PAM worker, Activation Authority, MutationJournal, хранилище, Enrollment Grant и защиту от повторного использования OTP, что и Debian 13. Провайдер задаётся общим профилем.
- System MFA проверяет точный набор установленных локальных маршрутов. `sudo` и `sudo-i` допускают штатные Ubuntu `pam_env` с `user_readenv=0`. Worker использует существующий список платформенных путей к `sudo-rs` и `sudo.ws` с проверками файла и фактического executable. `su-l` проверяется как штатный alias `su` с существующим исключением `pam_rootok`.
- В топологии с faillock проверяются принадлежащие FIC slots и локальный subject gate. Сохраняется положение `pam_cap` перед `authsucc`. Проверка повторного apply и параметров применяет полное доказательство действующего MFA-графа для охваченных сервисов. Предварительные проверки провайдера и конфигурации остаются обязательными. Неудачный OTP прекращает транзакцию до сброса tally и не вызывает `authfail`.
- C2 проверяет штатный `pam_pwquality`, управляемые quality/history slots и общую password-топологию. Синхронная запись графа активной MFA разрешается только под эксклюзивной lease Authority и через тот же MutationJournal. После изменения Authority заново проверяет граф и обновляет activation proof с той же generation. Изменение стратегии faillock требует предварительного снятия MFA.
- Штатный `polkit-agent-helper@.service` на Ubuntu использует `ProtectSystem=strict`. Для квалифицированного helper OTP проверяет действующий `fic.service` через узкий runtime-интерфейс и общий store. Неизвестная поставка helper и global FIDO при установленном polkit отклоняются при admission.

## Нативная матрица

| ID | Проверка | Результат |
| --- | --- | --- |
| B01 | PreauthRequired | PASS, вход с MFA, reapply и DISABLE обеих политик |
| B02 | PreauthRequisite | PASS, вход с MFA, reapply и DISABLE обеих политик |
| B03 | Authsucc | PASS, вход с MFA, reapply и DISABLE обеих политик |
| B04 | Изменение faillock при сохранении generation | PASS, `deny` на всех трёх стратегиях. `deny`, `fail_interval` и `unlock_time` вместе проверены в `ubuntu-B-options.log` |
| B05 | Счётчики, lockout и сброс | PASS, неверный пароль повышает tally, неверный OTP сохраняет tally, успешный вход сбрасывает tally, заблокированная запись отклоняется до ввода пароля |
| B06 | Password Quality | PASS, штатный foreign профиль и FIC-owned Quality отклоняют слабый пароль |
| B07 | Password History | PASS, отдельный History и совместно с Quality отклоняют ранее использованный пароль |
| B08 | Quality и History одновременно | PASS, реальный `passwd` и live apply |
| B09 | Штатный foreign pwquality profile | PASS, реальный ENABLE со штатной конфигурацией |
| B10 | Включение, изменение и выключение совместных политик | PASS, независимое отключение и повторное включение History и FIC-owned Quality в Applied, с той же generation |
| B11 | sudo-rs | PASS, TOTP и UID 0 |
| B12 | sudo-rs, sudo-i | PASS, TOTP и UID 0 |
| B13 | Trusted privilege exception | PASS, переход root → локальный пользователь без OTP |
| B14 | sudo.ws | PASS, TOTP и UID 0 |
| B15 | su | PASS, TOTP цели и реальный переход между двумя UID |
| B16 | su-l | PASS, TOTP цели и реальный переход между двумя UID |
| B17 | polkit-1 | PASS с `pkttyagent`, TOTP и HOTP. Известный отказ встроенного агента 127 подтверждён отдельно. [Матрица B17.01–B17.22](ubuntu-2604-stage12-1b-f.md) |
| B18 | pam_cap | PASS, контрольный сеанс и сеансы MFA сохранили capability sets при снятом `CAP_NET_BIND_SERVICE`. Основной прогон установил и штатный `pam_wtmpdb` для локального сеанса |
| B19 | Совместные PAM-политики после restart и reboot | PASS, реальный TOTP-вход с PreauthRequisite, Quality и History, прежняя generation и регистрация, `ubuntu-B-final.log` |
| B20 | DISABLE с сохранением PAM-политик | PASS, сохранены общие auth/password stacks и регистрация, штатный парольный TTY восстановлен |
| B21 | Повторный ENABLE и reapply | PASS, `U2`, прежняя generation при reapply, новая при повторном ENABLE |
| B22 | Неподдерживаемая топология | PASS, посторонний `pam_group.so` отклонён, настоящий TTY-вход не состоялся |
| B23 | Debian 13 | PASS, 8 целевых тестов и нативный `DEB minimal System MFA TTY and release PASS` |
| B24 | Экспериментальный статус | PASS, обычная сборка `fic` и `fic-cli`, флаг OFF и явный отказ конфигурации release с флагом ON |

## Ограничение polkit

[Исследование 12.1B-R](ubuntu-2604-polkit-research.md) подтвердило штатную парольную авторизацию через отдельный `pkttyagent` и независимость ограничения записи от выбора агента. [Реализация 12.1B-F](ubuntu-2604-stage12-1b-f.md) делегирует durable проверку OTP daemon в рамках исходной изоляции helper.

На `polkitd` и `pkexec` версии `127-2ubuntu1.1` команда `pkexec /usr/bin/id -u` из настоящей TTY-сессии запустила socket-activated helper. Его `/proc/PID/mountinfo` показал `ro` для `/etc/security/fic-mfa-v2`, `/etc/security/fic-mfa-v2-confirmed` и `/opt/fic/db/mfa-v2`. `/run/fic/mfa-v2` доступен на запись. Для HOTP и TOTP лимитов и защиты от replay требуется запись в постоянное хранилище. Отдельно штатный password-only запрос дошёл до ответа helper после PAM, затем polkit вернул `No session for cookie` и `pkexec` завершился с кодом 127. Зафиксирован отказ ENABLE с неизменными общими PAM-файлами и `login`. Штатный systemd unit и PAM-профиль polkit сохранены. Журнал `ubuntu-B17-tty.log`.

## Воспроизведение

Ubuntu Minimal Cloud 26.04 от 2026-12-15, SHA256 `6276f470cea9c21de7398fddc0bc4fece670cded8b054792a797e5f80586fd2b`. Runner использует временный KVM overlay, отключает SSH в минимальном госте и устанавливает штатные зависимости из каталога Ubuntu DEB. Экспериментальные компоненты FIC берутся из staging CMake. Синтетические настройки меняются только в госте.

```bash
cmake -S . -B "$build" -DFIC_TARGET_PLATFORM=ubuntu-26.04 -DFIC_EXPERIMENTAL_UBUNTU_SYSTEM_MFA=ON
cmake --build "$build" --target fic fic-pam-factor fic-cli fic-dick
(
  umask 022
  for component in fic fic-cli fic-dick; do
    DESTDIR="$staging" cmake --install "$build" --component "$component" || exit
  done
)
runner=tests/integration/mfa-v2/system/ubuntu-2604/run.sh
bash "$runner" "$image" "$staging" "$ubuntu_debs" B "$logs/ubuntu-B.log"
bash "$runner" "$image" "$staging" "$ubuntu_debs" B-options "$logs/ubuntu-B-options.log"
bash "$runner" "$image" "$staging" "$ubuntu_debs" B-password "$logs/ubuntu-B-password.log"
bash "$runner" "$image" "$staging" "$ubuntu_debs" B-privilege "$logs/ubuntu-B-privilege.log"
bash "$runner" "$image" "$staging" "$ubuntu_debs" B17 "$logs/ubuntu-B17.log"
bash "$runner" "$image" "$staging" "$ubuntu_debs" U2 "$logs/ubuntu-U2.log"
```

Пакеты в госте: `libpam0g` и `libpam-modules` `1.7.0-5ubuntu3.2`, `libpam-cap` `1:2.75-10ubuntu2`, `libpam-pwquality` `1.4.5-5build1`, `libpam-wtmpdb` `0.75.0-5ubuntu1`, `systemd` `259.9-0ubuntu0.1`, `sudo-rs` `0.2.13-0ubuntu1.3`, `sudo` `1.9.17p2-1ubuntu3.3`, `liboath0t64` `2.6.14-1`. Версии всех установленных зависимостей, SHA256 образа и пакетов, целевые Ubuntu-тесты и полные журналы находятся в `/var/tmp/fic-121b/`.

Debian 13 проверен существующим минимальным пакетным runner. Базовые DEB `1.0.6~alpha` сверены с сохранёнными SHA256; в тестовом DEB заменены собранные daemon и PAM worker. Применённые контрольные суммы записаны в `debian-tested.sha256`, нативный вывод в `debian-minimal.log`.

Целевые Debian CTest по PAM, C2 и состоянию MFA прошли 8 из 8 (`121b-debian-final.log`). В Ubuntu прошли общий PAM-анализатор, оба целевых теста System-топологии и тесты MFA admin, flow, OTP и profile (`ubuntu-targeted-tests.log`). `PamPackagingChecks.py`, `static_checks.py`, синтаксические проверки runner и `git diff --check` прошли.

## Граница следующего подэтапа

При исследовании SSH следует отдельно проверить область inventory, штатный `ssh.socket` и собственное доказательство `PAMServiceName`. Текущие результаты относятся к локальному входу и локальным privileged routes.
