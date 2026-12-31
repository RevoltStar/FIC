# Ubuntu 26.04 — экспериментальный System MFA v2, этап 12.1A

Статус **DONE** для экспериментальной TTY-поддержки.

## Исходное состояние

База `fc5d9b9ad65f092c475524a2bf1ed501692efe6b` на `main`. В рабочем дереве при старте находился незакоммиченный отчёт этапа 12.0 `ubuntu-2604-portability-research.md`. Испытательная платформа — Ubuntu 26.04.1 amd64, образ Minimal Cloud 2026-12-15 и ядро `7.0.0-48-generic`. Эталон — Debian 13.8. Гости запускаются в QEMU/KVM с временными дисками. Ubuntu использует закрытую сеть QEMU для DHCP. Входы проверяются на отдельной паре виртуальных последовательных портов.

Ubuntu toolchain использует штатные Linux-PAM 1.7.0, liboath 2.6.14, libfido2 1.16.0, libqrencode 4.1.1 и Qt 6.10.2. Dev-пакеты провайдеров распакованы в отдельный sysroot. Для запуска используется штатный Ubuntu runtime. Артефакты Ubuntu собраны с помощью `cmake -DFIC_TARGET_PLATFORM=ubuntu-26.04 -DFIC_EXPERIMENTAL_UBUNTU_SYSTEM_MFA=ON`. Пакетный admission в госте проходит через существующие infrastructure helper и `complete-install`, с обязательными PAM hooks системного `pam-auth-update`.

## Архитектурные изменения

- Экспериментальный флаг по умолчанию выключен, ограничен одной платформой и запрещён для release. Штатный DEB builder явно выключает его даже для переиспользованного CMake cache. C включён на уровне общего проекта только при экспериментальной сборке, где проверка языка в тестах и подкаталогах должна иметь общий родительский контекст. Стадируются настоящий daemon, CLI, `pam_fic_factor.so` и существующий Incident Access Gate. Объекты SSH и Unlock не публикуются в экспериментальный staging.
- Экспериментальный install-компонент поставляет пустой доверенный родитель `/opt/fic/db` по аналогии с Debian. Без него общий postinst создаёт родитель с setgid и backend корректно отказывает с `StateDirectory`: новый каталог состояния наследует группу родителя. Отдельно проверено, что staging с групповыми правами записи отвергается до запуска backend.
- `Ubuntu2604Profile` объявляет ограниченный TTY-профиль. Daemon регистрирует `mfa_required` и применяет управляющие операции через те же Activation Authority, MutationJournal, durable state и ownership witnesses, что и Debian. Отсутствие Unlock Grace не превращает повторное применение в ошибку и не изменяет его семантику на Debian.
- В первой нативной проверке daemon подтверждал ENABLE, а PAM worker отказывал на стадии `authority` до OTP. В worker пути FIC инициализировались только при сборке SSH, хотя System authority читает установленную конфигурацию и без SSH. Инициализация теперь выполняется для backend. Сохраняется сверка путей с `FicProductPaths::production()`.
- `SystemLoginTopology` сопоставляет точный files-only граф, в том числе нейтральные штатные FIC faillock hooks. При наличии `optional pam_cap.so` в Ubuntu `common-auth` правило переносится в собственную проекцию `login` после успешного фактора. Подтверждённый шаблон не допускает других optional-модулей и смену числовых переходов. Остальной общий PAM остаётся штатным. Доверенность файлов и модулей, успешность всех путей и применение продолжают доказываться существующими проверками. Граф Ubuntu имеет собственный префикс digest. Дайджест Debian сохранён.
- NSS использует существующие квалифицированные формы `files` и `files systemd`, имя, UID и incarnation. Mixed и активные парольные политики отклоняются. Ubuntu wtmpdb отложен. Экспериментальный scope ограничен `login`. Установленные штатные SSH, DM, XRDP и VNC препятствуют активации и подтверждению System MFA этого профиля. Прочие локальные PAM services остаются за пределами эксперимента.
- Алгоритмы OTP, FIDO, bootstrap, Enrollment Grant, replay, хранения, IPC и rollback переиспользуются. Источники подэтапов 12.1B и далее не меняют admission на текущем этапе.

## Проверки и evidence

| Сценарий | Результат | Evidence |
| --- | --- | --- |
| Ubuntu configure/build daemon, CLI, PAM и infrastructure | PASS | `121a-configure-final.log`, `121a-build2.log`, `121a-runtime-paths-build.log` |
| Ubuntu install, ABI, зависимости | PASS | `121a-runtime-paths-install.log`, `121a-linkage.log`. В staging два PAM-модуля с mode 0644 и родитель данных с mode 0755. PAM factor ссылается на штатные SONAME и не содержит RUNPATH |
| Профиль, OTP/FIDO, enrollment, Admin, хранилище и PAM proof | PASS | `121a-core-final.log` (5/5), `ubuntu-storage-final.log` (3/3), `ubuntu-topology-final.log` и `121a-debian-ctest.log`. Хранилище и графы проверены в изолированных контейнерах |
| Ubuntu A01–A11, A18 и L01–L02 | PASS | `ubuntu-U1.log`, `ubuntu-U2-repeated-disable.log`. Реальный TTY с TOTP и HOTP при `mfa_required=ENABLE`, отказ с неверным паролем, кодом и replay. У пользователя без регистрации сеанс не открыт. U2 сохранил оба capability sets штатного TTY-сеанса, включая снижение bounding set посредством `pam_cap` |
| Ubuntu A12–A17 | PASS | `ubuntu-U1.log` (TOTP и HOTP), `ubuntu-U2.log` (HOTP). Настоящий self-enrollment с подтверждённой регистрацией и открытием сеанса, отмена, истёкший и отозванный Grant, запрет входа после отзыва регистрации |
| Ubuntu L03–L07 | PASS | Оба гостя сохранили регистрацию и generation после restart и reboot. После DISABLE вернулся штатный парольный вход и исходные PAM-файлы. Новый ENABLE сохранил регистрацию и создал новую generation |
| Ubuntu L08 | PASS | Два последовательных DISABLE после reboot в U2 сохранили Released, исходный PAM и рабочий штатный TTY. `ubuntu-U2-repeated-disable.log` |
| Ubuntu L09–L11 | PASS | Неразрешённое правило в `common-auth` убрало статус Applied и вызвало отказ реального входа. На U1 реальное препятствие публикации `login` через ext4 immutable оставило исходный файл. После снятия препятствия reapply завершил публикацию. `ubuntu-U1.log`, `ubuntu-U2.log` |
| Debian сборка и графы | PASS | `121a-debian-build.log`, `121a-debian-ctest.log`, 3/3 |
| Debian реальный TTY, restart, DISABLE | PASS | `debian-minimal.log`. Штатный пакетный fixture использовал DEB 1.0.6~alpha с пересобранными daemon и PAM worker. Установка, вход с HOTP, restart с сохранением generation и штатный пароль после DISABLE прошли |
| Штатная видимость функций | PASS | Обычная конфигурация Ubuntu не содержит worker и CLI v2. Экспериментальный флаг отвергнут для Debian и release. `121a-ordinary.log`, `121a-rejected.log`, `121a-release-refused.log`. Статические упаковочные проверки и `git diff --check` прошли |
| FIDO с реальным устройством, GDM, SSH MFA, mixed, полный DEB lifecycle | DEFERRED | За пределами 12.1A |

Логи сборки и нативных проверок хранятся в `/var/tmp/fic-121a/`. Ubuntu runner находится в `tests/integration/mfa-v2/system/ubuntu-2604/run.sh`. Он принимает проверенный Ubuntu cloud image, результат `DESTDIR`-установки компонентов `fic`, `fic-cli`, `fic-dick` с `umask 022`, каталог штатных зависимостей Ubuntu с именованием `PACKAGE.deb`, режим U1/U2 и путь к консольному журналу.

## Открытые вопросы

Блокеров 12.1A нет. Поддержка других маршрутов, FIDO native acceptance и production DEB остаются отложенными. Экспериментальный запуск не изменяет текущую матрицу production-поддержки.

Два наблюдения относятся к следующим подэтапам. Установка `libpam-pwquality` активирует его штатный foreign password profile. В 12.1A этот граф преднамеренно отклоняется. Для U1/U2 использован исходный профиль Ubuntu Minimal, где пакет отсутствует. При запуске FIC на образе после штатного PURGE SSH обычная SSH-политика сообщила `untrusted SSH EnvironmentFile` при отсутствующем сервере. Daemon продолжил работу, и это отдельная ветвь от System MFA preflight.
