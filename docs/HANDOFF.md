# HANDOFF

Правила поиска по коду, диагностических итераций и экономии контекста
вынесены в отдельный документ. Ссылка на него добавлена в `AGENTS.md`.
[Правила работы и экономии токенов](agent-workflow.md)

## MFA v2 — Ubuntu 26.04, этап 12.1D

**12.1D — DONE, 36/36 PASS в экспериментальном профиле и целевой регрессии Debian 13.**

* База `452db8d5`, [CI №489 прошёл](https://github.com/RevoltStar/FIC/actions/runs/53101867273).
  Экспериментальная сборка переносит узкий mixed-профиль Debian 13 на Ubuntu
  с `passwd: files sss`, `shadow: files`, одним POSIX LDAP-доменом и штатным
  `ssh.socket`. Admission привязывает защищённую ConfigDB к NSS responder
  с учётом штатного непривилегированного пользователя `sssd`.
* Прошли локальные TTY и SSH с HOTP/TOTP, доменный пароль и Ed25519,
  SSH self-enrollment, `sudo`, `su`, polkit, оба preauth-режима, Quality и
  History. Нативно проверены недоступность LDAP/SSSD, identity cache,
  сохранение generation при повторном применении, restart/reboot и DISABLE.
* Виртуальный CTAP2 прошёл TTY. При глобальном FIDO локальные SSH-маршруты
  отказали, доменные прошли. С установленным polkit FIDO ожидаемо отказан
  на admission. Флаг сборки OFF по умолчанию.
* Проверены совместимый SSSD writer на ранее квалифицированной версии I3
  с приватными publication mounts, отказ включению password cache и
  release/re-enable при изменении границ UID.
* Debian 13 `OPERATIONS` подтвердил mixed SSH и lifecycle в нативном
  стенде этапа 9. Собраны семь штатных Debian DEB, прошли проверки payload
  и целевые CTest Ubuntu и Debian.
* [Матрица, версии, регрессии и воспроизведение](mfa-v2/ubuntu-2604-stage12-1d.md).
  Журналы находятся в `/var/tmp/fic-121d/`.

## MFA v2 — Ubuntu 26.04, этап 12.1C

**12.1C — DONE, 36/36 PASS в экспериментальном профиле.**

* База `72e215bc`, CI №487 прошёл. Экспериментальная сборка добавляет
  локальную SSH MFA через штатный `ssh.socket`. Общая Authority и
  MutationJournal сохранены. Receipt связывает sshd с unit, штатным
  генератором, фактическими listeners и наследованием FD.
* В OpenSSH 10.2 интерактивная стадия получает новый PAM handle.
  Проверенное состояние пароля наследуется из monitor того же соединения
  и потребляется один раз. Debian 13 сохранил привязку через PAM handle.
* Нативно прошли password/Ed25519 с HOTP и TOTP, self-enrollment с QR,
  восстановление после отказа публикации, reapply, restart, reboot и
  DISABLE. Пройдены совместные polkit, wtmpdb, Quality/History, оба
  preauth-режима и изменение `deny`. Виртуальный CTAP2 прошёл TTY,
  опубликованные SSH-маршруты ожидаемо отклонили локальный FIDO.
* C16 прошёл как ожидаемый отказ совместной активации SSH MFA и
  `authsucc` с сохранением PAM-конфигурации по контракту Debian 13.
  Mixed SSSD и конфигурации SSH вне проверяемой штатной socket activation
  остаются за пределами поддержки.
  [Матрица, воспроизведение и ограничения](mfa-v2/ubuntu-2604-stage12-1c.md).
  Журналы находятся в `/var/tmp/fic-121c/`.
* Follow-up к `9989f4c2` подтверждает автоматический C25 без ручного
  reapply и восстановление C27 из `Partial` после публикации SSH.
  C14–C15 проверяют фактический tally, блокировку и сброс для password
  и Ed25519. C17 покрывает все три параметра faillock. Production-код
  не менялся. Три целевых CTest прошли. Журналы в `/var/tmp/fic-121c-followup/`.

## MFA v2 — Ubuntu 26.04, этап 12.1B

* База `27c8d33e`. Экспериментальный профиль расширен для локальных
  `sudo`, `sudo-i`, `su`, `su-l`, управляемого faillock и C2. Общие
  Authority, MutationJournal, хранилище и PAM worker переиспользуются.
* Матрица 12.1B: 24 PASS в экспериментальном OTP-профиле. Нативно прошли все три стратегии faillock,
  изменения `deny`, `fail_interval` и `unlock_time`, foreign и FIC-owned
  Password Quality, History, `sudo-rs`, `sudo-i`, `sudo.ws`, `su` и `su-l`.
  TOTP с совместными PAM-политиками пережил restart/reboot, DISABLE
  сохранил политики и регистрацию. На Debian 13 прошёл пакетный тест
  TTY с HOTP и DISABLE и все восемь целевых CTest.
* B17 закрыт для `polkit` версии `127-2ubuntu1.1` с отдельным `pkttyagent`.
  Helper сохраняет штатный sandbox. Durable OTP проверяет `fic.service`
  через узкий runtime endpoint с привязкой к PID, PAM helper и Authority.
  Пройдены TOTP, HOTP, смена generation, потеря IPC, reboot и DISABLE.
  Debian 13 ACC-22 повторён с прежним прямым PAM worker. Профиль сборки OFF
  по умолчанию. Встроенный агент 127 сохраняет известное ограничение #686.
  Global FIDO с polkit отклоняется preflight до отдельной квалификации.
* [Матрица 12.1B и воспроизведение](mfa-v2/ubuntu-2604-stage12-1b.md).
  Журналы находятся в `/var/tmp/fic-121b/`.
* [Реализация, контракт и матрица 12.1B-F](mfa-v2/ubuntu-2604-stage12-1b-f.md),
  журналы `/var/tmp/fic-121bf/`. [Исследование 12.1B-R](mfa-v2/ubuntu-2604-polkit-research.md).
* Follow-up к `e7157d39`. Authority учитывает effective-конфигурацию polkit
  и готовность socket unit. При drift или остановке сокета получен
  `RecoveryRequired`. Восстановление и reapply сохраняют generation,
  DISABLE сохраняет регистрацию. Нативный `B17-review` проверяет HOTP, TOTP
  и зависимость TTY, sudo/sudo-i и su/su-l от демона при установленном polkit.
  Добавлен экспериментальный CI job Ubuntu 26.04. Локально Ubuntu CTest
  дали 7 PASS и 2 root-only SKIP, Debian CTest дали 8 PASS. Штатный payload
  Ubuntu с флагом OFF проверен. Журналы находятся в `/var/tmp/fic-121b-review/`.

## MFA v2 — Ubuntu 26.04, этап 12.1A

* База `fc5d9b9a`. `FIC_EXPERIMENTAL_UBUNTU_SYSTEM_MFA=ON` включает
  локальный System MFA только для Ubuntu 26.04. Штатные DEB оставляют
  флаг выключенным.
* Общие authority, MutationJournal и worker используются для `login`.
  Для Ubuntu допускаются только штатная локальная топология и её вариант
  с точным `optional pam_cap.so`. Опубликованный фактор остаётся обязательным.
* Экспериментальная сборка Ubuntu и целевые графы PAM прошли. Debian 13
  прошёл целевые тесты, штатный TTY с HOTP, restart, DISABLE и вход после снятия.
* 12.1A завершён. U1 и U2 прошли нативный TTY с TOTP/HOTP, отказ replay,
  целевой self-enrollment, restart/reboot и release. U2 сохранил
  capability sets штатного сеанса и прошёл два DISABLE подряд. U1
  восстановился после отказа публикации PAM.
* [Результаты 12.1A](mfa-v2/ubuntu-2604-stage12-1a.md), журналы
  `/var/tmp/fic-121a/`.

## MFA v2 — lifecycle 11.6

* База `e68dc7e6`. Нативные Debian 13 VM, штатные DEB версий
  `1.0.1~alpha` (v1) и `1.0.2~alpha`–`1.0.5~alpha` (v2).
* В позднем PURGE Debian 13 проверяются существующие FICR1 receipts v2.
  Восстановление provisioning завершает только начатое создание
  пустого хранилища без MFA owner в MutationJournal. Postinst сбрасывает
  лимит запусков systemd после INSTALLED.
* PASS для штатных upgrade/reinstall в Released, отказов с Applied,
  REMOVE/PURGE и повторной установки, отказа in-place v1 → v2,
  сохранности FIDO и восстановления provisioning после reboot.
  Прерванные INSTALL, UPGRADE, REMOVE и поздний PURGE подтверждены
  отдельными нативными результатами на `1.0.5~alpha`.
* Follow-up к `ba182740` на `1.0.6~alpha` подтвердил продолжение PURGE
  после удаления первого объекта и восстановление provisioning из трёх
  промежуточных состояний. `fic.postrm` принимает корректный 243-байтовый
  FICR1 в пределах общего лимита 320 байт и сохраняет повреждённые receipts.
  Целевые CTest прошли 8 из 8. Программные замечания 11.6 закрыты.
* [Матрица, версии и методика](mfa-v2/production-stage11.md#116--жизненный-цикл-debian-пакетов).
  Журналы и SHA256 основной приёмки в `/var/tmp/fic-116-logs/`,
  follow-up в `/var/tmp/fic-116-followup/`.

## MFA v2 — итоговая пакетная приёмка 11.5E.4

* База follow-up `7734c40d`, проверяемый production `b20fbc5c`. Все семь
  штатных DEB `1.0.2~alpha` совпали с сохранёнными SHA256.
* Существующий runner этапа 10 устанавливает DEB гостевым APT и
  работает с `fic.service` и production IPC. Пакетный runner проверяет
  маркеры завершения EXTRA и запрещает его сочетание с диагностическим
  unlock helper. Исправлены граница окна rate limiting и кросс-UID
  `su`. Проверка журналов охватывает пароль и seed в hex и Base32.
* Нативно подтверждены минимальный TTY, KDE/SDDM и GNOME/GDM на X11
  и Wayland, XRDP и TigerVNC, виртуальные CTAP1 и CTAP2, `polkit`,
  обе стратегии faillock, Password History и DAC, GUI-регистрация,
  self-enrollment в ACTIVE и изоляция Grace двух сеансов одного UID.
* Combined SSH mixed требует документированное `shadow: files`.
  Связка с `shadow: files sss` воспроизводимо отклонена. Поддерживаемый
  профиль прошёл XRDP и настоящий mixed SSH. Локальные пароль и
  Ed25519 с HOTP работают при остановленных LDAP и SSSD. Доменный
  Ed25519 работает без LDAP при прогретом кэше; без SSSD оба доменных
  входа отклонены. Generation и регистрация сохранены при отказах,
  штатный DISABLE восстановил PAM и SSH.
* При глобальном FIDO локальные SSH, XRDP и TigerVNC отклоняют вход.
  После DISABLE восстановлены штатные маршруты. CTAP1 и CTAP2 открыли
  TTY. Отключение каждого ключа вызвало отказ.
* Физические A6/A7 — NOT TESTED. Результаты всех маршрутов и точные
  границы проверок — в [итоговой матрице](mfa-v2/acceptance-stage11-5e4.md).
  Там же приведены команды подготовки образов. Журналы в
  `/var/tmp/fic-115e4-logs/`.

## MFA v2 — follow-up 11.5E.3D

* База `24b8a4d5`. XFCE ждёт свежий шаг TOTP при закрытом
  диалоге. Пакетный fixture проверяет кандидаты через `libpwquality`
  до передачи в `chpasswd` и `passwd`.
* Диагностика EBUSY читает procfs в одном фоновом worker на процесс.
  Cleanup ограничивает ожидание выборки своим дедлайном, даже
  если чтение ещё продолжается. Целевые CTest прошли 2 из 2.
* На Debian 13 прошли `LOCK_TOTP`, 14 целевых нативных проверок
  cleanup и полный штатный пакетный TOTP с GNOME Keyring, включая
  смену пароля, reboot и DISABLE.
* [Решения и приёмка](mfa-v2/production-stage11.md#follow-up-стабильности-115e3d).
  Журналы в `/tmp/fic-115e3d/`.

## MFA v2 — SSH cleanup EBUSY 11.5E.3C

* База `eb31f01a`. Verified activation дополняет cleanup error
  идентификаторами mount и namespace, точным совпадением FD и
  возможным совпадением mapping. Замер укладывается в существующий
  retry budget. Исторический спонтанный держатель неизвестен.
* На Debian 13 KVM общий нативный набор verified activation прошёл
  223 проверки без пропусков. Покрыты обычный cleanup, короткое и
  длительное удержание, замена identity и повторная активация после
  снятия остатка испытательным стендом. Целевые CTest прошли 2 из 2.
* Periodic apply, ручной reapply и restart daemon оставили тот же mount
  и `RecoveryRequired`. После обычного unmount доказанного остатка
  в изолированной VM ручной reapply восстановил `Applied` и обновил
  SSH receipt при прежней generation и регистрации. Реальные TTY и SSH
  с MFA прошли в той же загрузке.
* [Выводы о восстановлении](mfa-v2/production-stage11.md#диагностика-ebusy-при-verified-activation-ssh-115e3c).
  Журналы в `/tmp/fic-115e3c/`.

## MFA v2 — синхронизация XFCE fixture 11.5E.3B

* База `67474d40`. Пакетный fixture и XFCE fixture этапа 10
  ждут через AT-SPI готовое поле текущего диалога с меткой OTP.
  Пакетный сценарий привязывает результат к свежему journal cursor
  и проверяет сохранение исходного сеанса после каждой попытки.
* На изолированных Debian 13 KVM штатные DEB с HOTP без GNOME Keyring
  и TOTP с GNOME Keyring прошли XFCE FULL и Grace PASSWORD до reboot,
  отказы для replay, неверного пароля и OTP, FULL после reboot и
  DISABLE. Диагностический прогон TOTP прошёл также с задержкой OTP
  на шесть секунд. Прогон `LOCK_HOTP` этапа 10 прошёл со штатной
  пользовательской шиной D-Bus в тестовом образе.
* См. [контракт fixture и приёмку](mfa-v2/production-stage11.md#синхронизация-пакетного-теста-xfce-115e3b).
  Нативные журналы в `/tmp/fic-115e3b/`. Причина исторического
  `denied FULL` и держатель mount при исходном `EBUSY` всё ещё
  неизвестны.

## MFA v2 — исследование 11.5E.3A

* База `cfe80127`. [Отчёт 11.5E.3A](mfa-v2/stability-stage11-5e3a.md)
  содержит исходные наблюдения, нативные сравнения и критерии следующего
  изменения. Журналы и диагностические обвязки в `/tmp/fic-115e3a/`.
* SSH. Исходный журнал подтвердил `CleanupFailed` на PAM module bind
  после READY и 52 попыток ordinary umount. Изолированная Debian 13
  с теми же DEB воспроизвела остаток и `RecoveryRequired` при
  удержании реального PAM mapping 8 с. Без удержания и после
  следующего reboot сохранился generation 4, контрольный DISABLE
  прошёл. В отдельной калибровке fanotify mount mark снимался, очередь
  и event FD удерживали bind до закрытия. Держатель исходного EBUSY
  не зафиксирован.
* XFCE. Исторический `denied FULL` произошёл в ранее открытом сеансе
  после ENABLE. Штатный и диагностический прогоны с установленным
  GNOME Keyring подтвердили FULL до и после reboot. При искусственной
  задержке OTP prompt прежний fixture подавал код рано и не открывал
  locker. Ожидание текущего prompt вернуло тот же сеанс. Дефект
  синхронизации fixture подтверждён, точная причина старого
  `denied FULL` и production-регрессия не подтверждены.

## MFA v2 — 11.5E.2

* База `e14d2ca5`. System Login допускает Debian KDE с `libpam-fprintd`.
  При новой активации MutationJournal владеет локальным deny override
  `kde-fingerprint`. Точный административный deny сохраняется по тому же
  inode, конфликтующий профиль отклоняется до публикации. Контракт
  `kde-smartcard` сохраняется. CLI и GUI показывают предупреждение RU/EN.
* На исходной Debian 13.8 VM, перенесённой в QEMU/libvirt
  (`192.168.122.74`), штатные DEB подтвердили ENABLE, повторный apply,
  restart, PAM отказ в обходном сервисе, вход SDDM и FULL unlock Plasma
  Wayland и X11. На обоих типах сеансов неверный пароль и неверный TOTP
  оставляли экран заблокированным. Проверены отказ для нестандартной
  административной конфигурации и сохранение точной deny конфигурации.
* Изолированная VM без пакета прошла ENABLE, PAM deny, SDDM, KDE FULL
  unlock и DISABLE. Первый reboot исходной VM сохранил generation 2 и
  DISABLE восстановил штатный PAM. При повторном reboot generation 6
  получен отдельный сбой SSH verified activation (`umount2 EBUSY`).
  Следующая загрузка вернула generation 6 в `Applied`, штатный DISABLE
  подтвердил `Released`, исходные контрольные суммы PAM и регистрации.
* Сборка и девять целевых CTest в `/tmp/fic-115e2/`. Нативные журналы
  исходной VM в `/var/tmp/fic-115e2-live/`. См.
  [контракт и матрицу 11.5E.2](mfa-v2/production-stage11.md#штатный-kde-plasma-с-libpam-fprintd-115e2).

## MFA v2 — follow-up 11.5E.1

* База `d67625d6`. System Login принимает точный Debian `Password-Final`
  GNOME Keyring в конце `common-password` и продолжает закреплять байты
  модуля и проверять отсутствие обхода Password Quality/History.
  Пакетный образ устанавливает GNOME Keyring и словарь CrackLib через apt.
* Штатные DEB `1.0.2~alpha` собраны, целевые CTest прошли 9 из 9.
  В отдельной Debian 13 KVM с TOTP прошли сохранённый ENABLE,
  смена пароля, TTY, SSH password/Ed25519 с PTY и без PTY,
  LightDM/XFCE, restart, reboot и DISABLE. В отдельном полном прогоне
  XFCE FULL unlock получил `denied FULL`.
  `wtmpdb` при MFA содержит две записи на соединение с PTY и одну
  без PTY. Исключение по имени `fic-sshd-mfa` потеряло бы единственную
  запись без PTY, поэтому поведение учёта сохранено.
* `192.168.1.170` подтвердила исходную регистрацию TOTP `admsys` и
  штатный SSH с PTY и без PTY до ENABLE. После запуска пакетного
  прогона VirtualBox зафиксировал `GURU_MEDITATION` и `Stuck` для
  `Debian13`. Итог применения и состояние временной регистрации после
  аварии остаются непроверенными. Состояние VM сохранено для диагностики.
* Журналы сборки, CTest, VirtualBox и отдельных KVM-прогонов в
  `/tmp/fic-115e1-keyring/`. Результаты приёмки описаны в
  [production-stage11.md](mfa-v2/production-stage11.md).

## MFA v2 — 11.5E.1

* База `0ae287c9`. System Login допускает точное правило Debian
  `session optional pam_wtmpdb.so skip_if=sshd`, отдельно и перед
  `pam_systemd.so`. Оба модуля входят в существующее доказательство
  доверенности и digest. Пакетный образ устанавливает профиль через apt.
* Штатные DEB `1.0.2~alpha`. На чистой Debian 13 KVM с `libpam-wtmpdb`
  подтверждены активация, TTY, SSH password/Ed25519, LightDM, restart,
  reboot и DISABLE с HOTP и TOTP. `kvm-accounting.log` и
  `kvm-totp-retry.log` завершились с кодом 0. Целевые и статические
  CTest прошли 9 из 9.
* На `192.168.1.170` отказ session stack исчез. Следующую ошибку
  password stack устраняет описанный выше follow-up.
* Журналы в `/tmp/fic-115e1/`.

## MFA v2 — закрытие 11.5D (follow-up 11.5D.3C)

* База `4487e7d9`. Follow-up устраняет три дефекта ревью: ложные инциденты
  при управляемой остановке SSH, избыточные требования при выходе из ACTIVE и
  потерю владения при отказе fsync после удаления witness. Контракт описан в
  [production-stage11.md](mfa-v2/production-stage11.md), разбор 11.5D.3B — в
  [incident-ssh-11-5d3b.md](mfa-v2/incident-ssh-11-5d3b.md).
* P1.1: в ACTIVE проход применяет SSH-барьер (`recomputeAccessReadiness`) до
  зависимых политик; `NET/SshEdit/ssh_use_pam` отмечается инфраструктурным
  отказом только при реальном отказе SSH-предусловия после восстановления.
  `PolicyIncidentReporter` и Dependency не менялись.
* P1.2: `restoreIncidentSsh()`/`captureIncidentSshPlan()` разделяют требования
  по режиму. OFF/PASSIVE без MFA восстанавливает только службы с записью
  владения; при generation ≠ 0 сохраняются проверки MFA и обновление runtime
  receipt; условия ACTIVE (Incident account gate, bridge, systemd environment)
  не требуются.
* P2.1: `SshAccessContainmentBackend` различает отказ удаления и удаление без
  подтверждённой долговечности (`witnessRemovalPending_`,
  `confirmWitnessAbsence`), `load()` подтверждает отсутствие до новых
  притязаний, `block()` не делает компенсирующую остановку в этом состоянии.
  Контракт `AtomicFileWriter` не менялся.
* Регрессии 11.5D.3C и follow-up в `/tmp/fic-115d3c-followup/`:
  `final3-stock.log`, `final3-mfa.log`, `baseline-*.log` (воспроизведение
  дефектов до исправления), `full-build.log`, `full-ctest.log`,
  `baseline-witness.log`. Тесты: `ssh_runtime_tests`,
  `incident_apply_routing_static_checks`, `firewall_static_checks` (обновлена
  под новый admission-колбэк), полный CTest и отдельный non-root прогон
  `mutation_journal_tests`.
* 11.5D закрыт.

## MFA v2 — 11.5D.3C

* База `59258d42`. Debian 13 проверяет UsePAM до управляемой остановки, связывает
  эффективный PAM-маршрут с владельцем SSH MFA и подтверждает новый
  listener существующим verified reapply. Запись владения остановкой
  сохраняется до проверки и публикации receipt.
* Архитектурный разбор предыдущего блокера в
  [11.5D.3B](mfa-v2/incident-ssh-11-5d3b.md). Новый контракт описан в
  [production-stage11.md](mfa-v2/production-stage11.md).
* Пакетные прогоны `active-after-opt.log` и `active-first-cleanup.log`
  подтвердили оба порядка активации, обе цепочки SSH
  self-enrollment, обычные входы password/Ed25519 + HOTP, отказ при
  Incident STANDARD, restart, reboot и DISABLE в ACTIVE. Тест ждёт
  завершения очистки mount namespace после выхода из SSH перед повторным
  переходом в ACTIVE.
* `recovery.log` подтвердил новый listener и вход с MFA после реальной
  остановки по drift, переход ACTIVE → OFF и повторный apply с прежней
  generation. `negative.log` подтвердил отказ при отсутствии account gate
  и сохранение остановки SSH администратором.
* `start-final.log` и `receipt-final.log` подтвердили отказ при занятом
  порте и атомарной замене файла журнала с `EBUSY`. После устранения
  обоих отказов SSH и MFA вернулись с прежней generation без ручного
  reapply. `active-first-opt.log` зафиксировал отказ verified activation
  при изменении mount namespace и компенсирующую остановку SSH.
* Полная сборка Debian 13. CTest без root-зависимых тестов: 261 прошёл,
  11 пропущено. В отдельном root-контейнере прошли 10 тестов группы
  storage/DM. Журналы сборки, CTest и Debian 13 KVM в `/tmp/fic-115d3c/`.

## MFA v2 — исследование 11.5D.3B

* База `87389082`. Debian 13 KVM воспроизвела остановку SSH и отказ ACTIVE
  без MFA и при действующей MFA. После штатного восстановления SSH
  владелец и generation сохраняются, а MFA остаётся RecoveryRequired
  из-за новой идентичности listener. Ручной verified reapply в PASSIVE
  восстановил Applied и реальный Ed25519 + HOTP при прежней generation.
* [Разбор](mfa-v2/incident-ssh-11-5d3b.md) описывает несовместимость
  verified apply с остановкой и отдельный контракт PAM-сервиса MFA
  в версии до 11.5D.3C.
* Логи Debian 13 в `/tmp/fic-115d3b/`. Собраны целевые тесты. Восемь
  CTest прошли в основном запуске, MutationJournal прошёл под обычным UID.

## MFA v2 — этап 11.5D

* База `main` — `700ab0e6`. CI №467 завершился успешно во всех семи jobs.
* 11.5D.1 включает безопасный fallback Grace в публикацию Applied,
  с сохранением generation при reapply и предупреждением RU/EN.
  Debian 13 CTest `pam_mfa_activation_state_tests` прошёл
  (`/tmp/fic-115d-grace-test.log`).
* Семь штатных DEB собраны. Оба пакетных прогона Debian 13 KVM с
  libnss-systemd (HOTP и TOTP) прошли ENABLE, fallback поверх 60 минут,
  реальную FULL-разблокировку XFCE после reboot и DISABLE.
  Логи в `/tmp/fic-115d/`, четыре целевых CTest в
  `/tmp/fic-115d-regressions.log`.
* 11.5D.2 проверил нативные CLI и GUI на штатных DEB. Отмена сохраняет
  профиль и записи, подтверждение отзывает несовместимые записи.
  Debian 13 IPC-тест подтвердил отказ при устаревшем плане, сохранение
  совместимых записей и точный отчёт при сбое после отзыва.
  Журналы в `/tmp/fic-115d-profile/` и `/tmp/fic-115d-profile-storage.log`.
* 11.5D.3 переиспользует штатный Incident Access Gate. OFF и PASSIVE
  нативно прошли для SSH password и Ed25519. Проверены отказ gate,
  недоступный daemon, истечение Grant и обычный MFA-вход.
  Штатный положительный ACTIVE остаётся заблокирован согласованием
  остановленного SSH с verified apply `ssh_use_pam` в Incident Response.
  Логи в `/tmp/fic-115d-enrollment/`.
* 11.5D.4 завершён по варианту B. Ограничение authsucc сохранено.
  Старый SSH-прототип и текущий контракт владения разобраны в
  `production-stage11.md`. Шесть регрессий в `/tmp/fic-115d-authsucc-tests.log`.
  Из этапа 11.5D открыта штатная положительная приёмка ACTIVE из 11.5D.3.

## Отмена процессов в тестах fic-core

* CI №466 на Debian 13 завершил `process_cancellation_tests` аварийно при
  чтении PID потомка. Исходный журнал не определяет сценарий.
* В контейнере Debian 13.8 задержка 500 мс перед fork в `stdout-exit`
  воспроизводит тот же assert в исходном fixture.
* Fixture публикует отдельный PID атомарно после подготовки. Subreaper
  очищает усыновлённых потомков даже при отсутствии публикации.
  Бюджет запуска тестовой команды увеличен с 250 мс до 1 с, граница
  возврата в 2 с и watchdog fixture в 5 с сохранены.
  Production-исполнители не менялись.
* Debian 13.8: три целевых CTest прошли. Cancellation прошёл дважды
  без нагрузки и дважды на одном CPU с четырьмя конкурентами.
  Исправленный fixture прошёл также с задержкой 500 мс.
* Логи и исходники контролируемого эксперимента в
  `/tmp/fic-cancellation-review/`.

## MFA v2 — совместимость политик Debian 13 (11.5C)

* База `main` — `52e21fac`. [Контракт и приёмка](mfa-v2/production-stage11.md#related-115c).
  DAC, запреты автологина и nopasswdlogin рекомендованы. Проверяется
  фактическая конфигурация. RELEASE не должен восстанавливать обход MFA.
* Обычные SSH-политики используют verified adapter и обновляют подтверждение
  публикации в MutationJournal. Общая authority проверяет оба графа при
  прежнем generation. Смена PAM-топологии и authsucc остаются ограничены.
* Сохраняется [граница 11.5B](mfa-v2/production-stage11.md#live-115b).
  Applied защищает новые попытки. Начатые ранее могут завершиться по старым
  правилам, сеансы сохраняются. Не возвращать эвристики процессов при ENABLE.
  Verified restart, проверки TigerVNC и drain SSH для RELEASE сохраняются.
* В `/tmp/fic-115c-final/` сборка семи DEB и manifest, 36 целевых CTest
  (`ctest4.log`), MutationJournal под обычным UID (`journal.log`) и отдельный
  тест владения empty-password (`empty.log`) прошли.
* Debian 13 KVM со штатным libnss-systemd — `ssh5.log` (HOTP) и `pam5.log`
  (TOTP) прошли с reboot, TTY, SSH, LightDM, XFCE unlock и DISABLE.
* Полная матрица провайдеров, DM и удалённых маршрутов остаётся для 11.5E.

## MFA v2 — production DEB Debian 13 (11.4)

* База `main` — `6f17914d5f2aca6096a51c275be979cbb63f78d0`.
  Отдельное исправление CLI `bdd85160` проверяет отсутствующий языковой
  ресурс и сохраняет exit code 1 без административной мутации.
* Профиль Debian 13 включает MFA v2 в обычных daemon, CLI, GUI, PAM
  и привилегированном helper. Штатные семь DEB находятся в
  `/tmp/fic-stage114/debs-final-review`. Manifest, ELF ABI, DESTDIR,
  зависимости и provenance QtConcurrent проверены. Остальные профили
  сохранили прежний payload в проверенных сборках и DESTDIR.
* При чистой установке `fic.service` подготавливает production state
  после `INSTALLED` и сохраняет `Released` до ENABLE. Переход с пакета
  v1 требует штатного освобождения ресурсов и удаления. Для upgrade
  пакета v2 нужен DISABLE, ограничение active REMOVE сохранено.
* Нативная чистая установка через apt прошла на Debian 13 KVM.
  Подтверждены HOTP и QR из штатного CLI, оба GUI, совместная активация
  System/SSH/LightDM, реальные TTY/SSH и LightDM/XFCE сеансы,
  отказ неверного фактора, restart/reboot, FULL unlock исходного
  XFCE-сеанса и парольный TTY после DISABLE.
  Журнал `/tmp/fic-stage114/native-final-review.log`, exit 0.
  Целевые регрессии, ASan/UBSan и DESTDIR всех пяти профилей прошли.
  CI #457 прошёл на базовом коммите.
* Follow-up CI #458. `pam_packaging_static_checks` проверяет штатный PAM
  payload v2, отсутствие профилей v1 в DEB и сохранение empty-password hook.
  Проверки содержимого v1 fixtures сохранены. CTest и DESTDIR прошли локально
  на всех пяти профилях. Production-код и упаковка не менялись.
* [Матрица, журналы и воспроизведение 11.4](mfa-v2/production-stage11.md#production-payload-debian-13-этап-114).
  Полную приёмку установленных маршрутов, физических факторов и
  изоляции Grace продолжить в 11.5. Полный lifecycle и восстановление
  прерванного provisioning остаются за 11.6.

## MFA v2 — экспериментальная квалификация 11.1

* База `main` — `8a8f9ad274ddc0077233a098f4ac08e314e1cf0e`.
  CI #454 на этой базе прошёл. [Матрица этапа 11](mfa-v2/production-stage11.md).
* Одноразовый Debian 13 KVM подтвердил совместную mixed-активацию
  TTY, SSH, LightDM/XFCE, Grace, sudo/su/polkit и XRDP.
  Управляемый TigerVNC прошёл проверку peer proof, drift, `PlainUsers`
  и release. Целевые регрессии 13/13.
* Нативная изоляция Grace двух сеансов одного UID остаётся открытой.
  Гость создал сеанс GDM, но не подтвердил второй greeter после запуска
  LightDM. Доступ к прежнему гипервизору G3 не подтвердился.
* Manifest исходников MFA v2 используется тестовым daemon и PAM runtime.
  Штатный daemon Debian 13 с `BUILD_TESTING=OFF` собран.

## MFA v2 — конкурентность SubjectStore перед этапом 11

* `main`, база `6a484e82`. Реализация `64fb2398` и `c5e0e01b`.
  Операции одного UID берут global SH, затем UID EX с общим бюджетом
  2 с. Inventory и revoke с survivor используют global EX.
  UID-файл публикуется атомарно с готовыми метаданными и хранится
  до завершения lifecycle каталога. Пара object/receipt, три Authority
  proof enrollment и durable publication сохранены.
* В Debian 13 прошли целевые CTest, SubjectStore под ASan/UBSan,
  PAM regressions и MutationJournal. Штатная и экспериментальная
  сборки проверены через DESTDIR. CI #452 относится к базе.
* Нативная mixed SSH матрица подтвердила реальное перекрытие enrollment
  с password/Ed25519 MFA и двух enrollment на обычном I/O и при
  150 IOPS / 16 МиБ/с. Из двух попыток с одним HOTP открылась одна
  сессия. LightDM и TTY одновременно создали отдельные сеансы.
  Проверены reapply, отзыв с survivor и DISABLE. Серия 100/100
  завершилась без отказов StoreLock. Максимальное ожидание UID lock
  обычной MFA — 109 мкс. Подробные результаты в
  [контракте конкурентности](mfa-v2/subject-store-concurrency.md).
* Предшествующее профилирование и исходные результаты сохранены в
  [отчёте Authority](mfa-v2/authority-performance.md).

## MFA v2 — этап 10, итоговое состояние

* База `main` — `b2691adc543f6df6c1dec5949df74ae4244bec3f`.
* Follow-up CI #449. Экспериментальные private PAM envelope и Grace
  используют `FicProductPaths::production().runtimeDir`. Сборка четырёх
  opt-in целей и 7/7 целевых CTest, включая `path_layout_static_checks`,
  прошли в Debian 13.
* System proof допускает штатный Debian 13 `pam_systemd` в конце
  `common-session`. Новый модуль входит в digest. Изменение нужно для
  System activation на стенде со штатным графическим стеком.
* Debian 13 QEMU подтвердил штатный парольный LightDM/XFCE и регрессию
  System/SSH HOTP с включённым `pam_systemd`, включая reapply, restart и
  release. Целевые CTest 25/25, ASan/UBSan 3/3, проверен DESTDIR.
* С `FIC_MFA_DM_TESTS=ON` LightDM публикуется через прежний System owner.
  Нативно прошли HOTP, TOTP и виртуальные CTAP2/U2F, отрицательные
  попытки и отозванная во время диалога authority. HOTP подтвердил
  сохранение generation после restart daemon и reboot, DISABLE и
  новый ENABLE с прежней регистрацией. Целевые регрессии System/DM/enrollment 6/6.
* SDDM использует разделение единого поля ввода перед primary и проверку
  фактора после primary. Нативно прошли ENABLE, отказ неверного кода,
  сеанс XFCE с HOTP, TOTP и виртуальными CTAP2/U2F и парольный вход
  после DISABLE. На dummy display тест переключился на уже созданный
  VT через logind. SDDM отказал владельцу неиспользованного HOTP Grant
  и сохранил Grant. Штатный TTY завершил регистрацию, новый HOTP
  открыл сеанс SDDM, DISABLE восстановил парольный вход.
* Для GDM/GNOME принята граница MFA v1, общая с KDE/XFCE. FIC
  защищает штатные PAM-маршруты. Контроль процессов с UID владельца
  собственного сеанса и административных операций DE/logind вне
  контракта. Экспериментальная публикация `gdm-password` использует
  прежний System owner. Proof проверяет PAM-граф, worker, отсутствие
  autologin, timed login и XDMCP, а также защищённые настройки dconf
  greeter и locker с включённым паролем и выключенными альтернативами.
  Debian 13 QEMU/KVM прошла HOTP в Wayland и Xorg, TOTP и
  виртуальный CTAP2 в Wayland. Проверены login/unlock, FULL refresh,
  PASSWORD без продления и DISABLE. Гостевой locker использует
  `dbus-user-session`. GDM сохраняет HOTP Grant, штатная TTY
  регистрация открыла следующий графический сеанс GDM. Mixed SSSD
  прошёл доменный login/unlock на выделенном GDM-стенде без XFCE locker.
  Неверный доменный пароль и недоступный LDAP оставили locker закрытым.
  Обе managed faillock strategies подтвердили первичный tally и retry.
  Для `preauth_required` достигнут порог, worker отказал, а
  `faillock --reset` и правильный HOTP разблокировали исходный сеанс.
  Restart daemon и GDM сохранил generation, повтор HOTP отклонён,
  свежий HOTP открыл новый графический сеанс. Реальный reboot сохранил
  generation без старого Grace trust. После побайтного DISABLE прошёл
  парольный GDM-вход. Новый ENABLE выдал новый generation и принял
  прежнюю регистрацию.
* LightDM и SDDM подтвердили доменный SSSD login и отказы неверного
  пароля и недоступного LDAP в отдельных гостях без XFCE locker.
  SDDM использовал штатный Breeze и ввод имени через Other….
  Для LightDM и SDDM с `preauth_requisite`
  нативно подтверждены отказ неверного фактора без изменения tally,
  однократный инкремент за неверный пароль и сброс после верной MFA.
  В анализаторе SDDM отказ сбора объединённого ввода теперь учитывается
  отдельно от ошибки primary, проверка обязательного `authfail` сохранена.
* Нативно проверены HOTP fallback LightDM через TTY и CTAP2
  self-enrollment через greeter. Флаг `FIC_MFA_UNLOCK_TESTS=ON`
  связывает частный PAM envelope KDE/XFCE с той же System authority,
  SubjectStore и kernel/logind session binding. XFCE с HOTP прошёл
  реальную разблокировку и отказы при неверном пароле и коде. TOTP
  также прошёл штатное разблокирование после DISABLE. XFCE с
  виртуальным CTAP2 разблокировал сеанс, отключение ключа оставило
  locker закрытым. Совместная сборка System/SSH/DM/unlock и целевые
  production bridge и PAM регрессии прошли. KDE Plasma X11/Wayland
  прошёл HOTP и отрицательные попытки, DISABLE удалил override и
  вернул парольное разблокирование.
  Экспериментальный Grace использует ту же applied
  activation generation/revision и штатный `UnlockGraceStore`.
  XFCE нативно подтвердил trust после входа LightDM, PASSWORD без
  продления, замену HOTP, истечение, FULL refresh, DISABLE и штатную
  очистку после завершения сеанса. KDE X11 и Wayland подтвердили
  доверие от входа LightDM и SDDM, PASSWORD без продления, FULL refresh
  и logout. Последний набор целевых регрессий прошёл 11/11.
* XRDP опубликован через прежний System owner для внутреннего Xorg.
  FreeRDP подтвердил HOTP/TOTP, отказы без регистрации, при неверном primary и коде,
  replay и reconnect в тот же сеанс с новым фактором. DISABLE
  восстановил PAM-файл и штатный парольный вход. При глобальном
  FIDO локальный RDP отклонён с подключённым виртуальным CTAP2,
  после DISABLE прошёл парольный вход. XRDP с реальным SSSD подтвердил
  доменный пароль и отказ неверного пароля на стенде без XFCE locker.
* С `FIC_MFA_VNC_TESTS=ON` штатный TigerVNC viewer открыл framebuffer
  с HOTP/TOTP для владельца и другой зарегистрированной identity.
  Неверный пароль, неверный фактор и replay отклонены, DISABLE вернул
  исходный PAM и парольный вход владельца. Глобальный FIDO отклонён
  при подключённом CTAP2. Root helper доказывает
  привязку к managed unit и отдельный `PlainUsers` subject. Без опции
  managed VNC блокирует admission System MFA.
* Совместный нативный `LOCK_JOINT_VNC` завершился с кодом 0.
  System/SSH/LightDM/XFCE/Grace/XRDP/TigerVNC использовали одну
  регистрацию HOTP и одну generation. XRDP отклонил код из SSH,
  TigerVNC отклонил код из XRDP и открыл настоящий framebuffer со
  свежим кодом для отдельного UID. Trust XFCE сохранился. DISABLE
  вернул штатный unlock, все шесть исходных PAM-файлов и освободил
  SSH owner.
* `LOCK_JOINT_VNC_PARTIAL` подтвердил реальный отказ записи TigerVNC PAM,
  восстановление с прежним generation, отказ release, повторный DISABLE
  и вход с той же регистрацией после нового ENABLE.
* Mixed privileged unlock использует раздельные private PAM primary
  projections и прежнюю System authority. Нативно XFCE с
  `preauth_requisite` и KDE X11 с `preauth_required` подтвердили
  FULL, Grace PASSWORD, учёт неверного primary, отсутствие инкремента
  за неверный HOTP, lockout/reset, domain unlock, отказ недоступного
  LDAP и release. KDE с `pam_sss` требует точного административного
  fail-closed `kde-smartcard`; FIC не владеет этим override.
  KDE X11 также прошёл CTAP2 FULL, PASSWORD с отсоединённым ключом,
  отказ FULL без ключа и свежий парольный unlock после DISABLE.
  На KDE X11 с TOTP подтверждены отказ неверного пароля и кода, FULL
  и штатный парольный unlock после DISABLE.
  XFCE прошёл CTAP1 FULL, отказ при отключении ключа и парольный
  unlock после DISABLE. Отмена парольного prompt и скачок гостевых
  часов на час сохранили Grace trust в отдельном XFCE-прогоне.
  Истечение внутри парольного запроса сохранило блокировку, свежий FULL
  вернул сеанс. Два реальных ACPI deep цикла подтвердили PASSWORD
  внутри окна и FULL после истечения во сне. Во втором цикле
  CLOCK_BOOTTIME и CLOCK_MONOTONIC оказались по разные стороны границы.
* GDM подтвердил прямой CTAP2 self-enrollment, сохраняющий Grant после
  Escape до передачи Enrollment Token, и последующий вход.
  CTAP1 прошёл login/unlock после исправления TCP framing/EOF у
  USB/IP эмулятора. Проверка FIDO в продукте для этого не менялась.
* Собраны раздельные native замеры PAM, authority и StoreLock для login,
  FULL/PASSWORD, XRDP, TigerVNC и графического enrollment. В Debian 13
  прошли opt-in CTest 16/16 и root storage 10/10 с проверкой состава
  JUnit, production MFA v1 5/5, ASan/UBSan 3/3, штатная сборка
  и DESTDIR. Ubuntu 26.04: сборка с warnings и три целевых теста в
  контейнере прошли.
* Финальные регрессии Debian 13 — 6/6 с точным составом JUnit.
  Пользовательская отмена после отправки запроса в SDDM Maui и Breeze — N/A
  по интерфейсу штатного greeter. В Debian Maui штатная остановка службы
  завершила ожидающий FIDO worker, а свежий вход и DISABLE прошли.
* Изоляция Grace двух сеансов одного UID подтверждена исходниками,
  детерминированными тестами и прежней нативной матрицей MFA v1.
  Нативный прогон MFA v2 ограничен стендом. GDM/LightDM остановился на
  запуске второго DM, а SDDM с `ReuseSession=false` сохранил старый
  greeter в logind даже после адресного `terminate-session`.
* Внешняя приёмка физического FIDO/QR и многоплатформенная CI остаются
  отдельными проверками. Превышение двухсекундного бюджета ожидания
  конкурирующего StoreLock при длительном удержании во время enrollment
  зафиксировано как отдельное исследование производительности.
  [Состояние этапа 10](mfa-v2/graphical-routes-stage10.md)

## MFA v2 — эксперимент SSH, этап 9

* Follow-up к `main` / `b33228bd`. [Реализация, нативные результаты и границы
  приёмки](mfa-v2/ssh-mfa-stage9.md). Экспериментальный SSH использует
  отдельный флаг `FIC_MFA_SSH_TESTS`.
* Mixed `files sss` ENABLE допускает один POSIX LDAP-домен с
  каноническими именами и непересекающимся диапазоном UID. Проверка
  загруженной ConfigDB выполняется при admission. Runtime сверяет
  текущую пару с NSS и защищёнными локальными данными. Joint authority
  связывает структурный профиль с SSH receipt и generation.
* В Debian 13 QEMU реальные password и Ed25519 сессии подтвердили
  локальные TOTP/HOTP и доменное делегирование. Обе mixed-цепочки
  зарегистрировали TOTP/HOTP через декодированный SSH QR и открыли
  сессию в той же попытке. Проверено обновление доменного UID.
  Виртуальный CTAP2 открыл TTY, запретил оба локальных SSH-маршрута
  и сохранил оба доменных. Сценарии и ранее принятые files-only
  проверки описаны отдельно в отчёте этапа 9.
* Обе локальные цепочки прошли при остановке и рестарте SSSD и при
  пустом identity cache. Проверены drift, рестарты sshd и
  административного daemon, reboot и reapply с прежним generation.
  При выключенном LDAP и испорченном профиле совместный DISABLE
  восстановил исходные байты SSH/PAM. Нативный Partial отказал во
  входе, recovery сохранил generation, новая активация после release
  получила другое generation и приняла существующую регистрацию.
* Policy writer смены password cache отказывает при действующем
  экспериментальном mixed SSH owner. Для изменения профиля требуется
  совместный release и новый ENABLE. Нативно прошли обе поддерживаемые
  стратегии managed faillock, локальный tally и numeric reapply.
* Follow-up подтвердил apply/refresh/release обеих SSSD expiration
  политик. Изменение drop-in переводит joint authority в RecoveryRequired.
  Штатный reapply сохраняет generation. Самостоятельные writers прошли
  в files-only, password cache прошёл apply/release после снятия mixed.
  Нативный writer I3 требует SSSD `2.10.1-2+b1` на Debian 13.
* Все семь jobs GitHub Actions CI #447 для `b33228bd` прошли. Follow-up
  повторил 14 целевых CTest без пропусков и 32 нативных сценария
  System PAM, включая E01–E30, CTAP1/CTAP2, privilege routes и SSSD с
  кэшем и без него. Package writer census нестабилен также на базе
  `fa76d455`. Диагностика показала консервативный отказ при проверке
  постороннего `udev-worker`.
* Нативные замеры mixed SSH разделяют System/SSH proof и время StoreLock.
  Медиана удержания составила 19 мс для OTP и около 7,1 с для расходования
  Grant и подтверждения фактора. Измерения сделаны в QEMU TCG.
* Доступная программная приёмка этапа 9 завершена. Физические QR/FIDO
  и CI follow-up остаются внешними проверками.

## MFA v2 — System PAM 8.3.1

* База `bb2cd96c`. System MFA остаётся экспериментальной. Один
  System owner связывает scope, файловые witnesses, generation,
  проверенный граф и глобальный профиль. Self-enrollment работает через
  локальный `login`. Штатные PAM writers остаются владельцами своих slots.
* Общие форматы managed faillock и C2 proof переиспользуют штатные
  проверки FIC. Debian 13.8 QEMU подтвердил все шесть сочетаний
  [нативной матрицы](mfa-v2/system-routes-stage83.md#нативные-сценарии).
  В совместной конфигурации проверены обязательная смена пароля,
  отклонение слабого и повторного паролей и снятие System MFA.
* Экспериментальный gate использует authority lease и существующий
  межполитический guard. Смена presence/strategy и структурные изменения
  History/Quality требуют Released. Все три обычных числовых параметра
  faillock проверены при той же активации. Новый ENABLE после release
  использует новое generation. Проверены Prepared и external drift.
* [Команды](../tests/integration/mfa-v2/system/README.md) и
  [внутренние замеры](mfa-v2/system-routes-stage83.md#внутренние-замеры)
  files-only и полной managed композиции. Обязательные CTest выборки
  дали 9/9 и 9/9. Повторены нативные регрессии 8.1–8.3, включая
  E01–E30 и Linux VT QR. В полном CTest остался отказ
  `package_writer_processes_tests` в rootless builder.
  GitHub Actions базы `49758430500` завершился success. Физический FIDO
  и мобильная приёмка открыты. SSH, графические маршруты, Grace B
  и production-публикация относятся к следующим этапам.

## MFA v2 — этап 7

* main, база `38ff9ee9`. [Клиенты и приёмка](mfa-v2/administrative-clients.md),
  [OTP и QR](mfa-v2/otp-provisioning.md), [API](mfa-v2/administrative-api.md).
  Только `-DFIC_MFA_CLIENT_TESTS=ON`, тестовый daemon, фиксированный сокет,
  без установки и fallback. Варианты fic-cli-v2 и fic-gui-v2 используют
  общий клиент. API добавляет resolve, editable, remove-key и параметры
  OTP из снимка begin. Lifecycle, CAS и хранение остаются у daemon.
* Debian 13.8, JUnit 5/5 и 7/7 root без SKIP, ASan/UBSan 5/5.
  Следующий код обоих OTP проверен MfaOtp. Переход через границу шага
  воспроизвёл отказ TOTP, в тесте оставлен запас 2 с. QEMU CTAP2 и CTAP1
  через CLI и Qt прошли. Синтетические QR обоих интерфейсов декодированы
  ZBar для 14 сочетаний параметров. Полный локальный CTest без новых
  библиотек дал 252 PASS, 15 SKIP и один отказ display_manager_transaction_tests
  из-за требования root. Отдельно в root-контейнере этот тест прошёл.
* Мобильное приложение, физический скан, время для
  человека, аппаратный FIDO, PAM/SSH, self-enrollment и публикация
  не проверены. A6, A7, A10 остаются открытыми. План в
  ~/fic-mfa-v2-research-followup/.

## fic-prelogin — ширина надписей в кнопках

* Debian 13, offscreen Windows, DejaVu Sans 18 px, ru, 800×600.
  Ряд требовал 694 px. Поля 68+40 увеличивали окно до 802 px, затем
  ограничение панели 744 px сжимало handoff до 290 вместо 308 px.
  Теперь боковые поля вычисляются по минимуму ряда до 34 px на сторону.
* prelogin_qt_view_tests прошёл на Debian 12/13 и Ubuntu 24.04/26.04,
  оба языка, Windows и Fusion, пять разрешений и диалоги. В Debian 13
  проверены также QT_FONT_DPI=120 и снимки offscreen.
* ALT p11 без fontconfig и шрифтов получил ширину 1042. С fonts-ttf-dejavu
  тест прошёл (сокращённая сборка Qt Base). В CI явно ставим DejaVu.

## Debian 13 — совместимость System MFA и запрета пустых паролей

* База `0f35e298`. При фактически действующей System MFA самостоятельная
  политика использует существующие проверки MFA, включая проверку DM
  envelope. Запрет доказывается отдельно в модели без блоков MFA, поэтому
  самостоятельный guard сохраняет владельца после отключения MFA.
* Digest Grace одинаков для двух канонических состояний самостоятельного
  slot. Старому доказательству, созданному с активным slot, нужен штатный
  повторный apply MFA. См. system-mfa-d13.md и mfa-unlock-grace.md.
* Ownership-тест до правки воспроизвёл unsupported pam_fic_unlock_totp.so,
  после правки прошёл. В изолированном Debian 13 driver и реальный libpam
  подтвердили 59/59 проверок, включая SDDM envelope, оба порядка и снятие
  политик. Сценарий полного apply через daemon и CLI не запускался.
* Полная сборка и 9/9 целевых тестов прошли. Полный CTest дал 250 PASS,
  14 SKIP, 1 FAIL. display_manager_transaction_tests прошёл отдельно с root.

## CLI — Bash completion

* База `fa1eda04`. Completion, справка и README сверены с обработчиками.
  Подсказки MFA фильтруют вывод mfa list по операции и состоянию
  регистрации. Completion запрашивает только module list, policy list
  и mfa list. При ошибке IPC статические варианты доступны.
* Регрессия cli_bash_completion_tests проверяет список команд по
  верхнеуровневым ветвям main.cpp и использует заглушку для IPC.
  CMake-установка компонента fic-cli в DESTDIR подтвердила путь
  /usr/share/bash-completion/completions/fic-cli и совпадение файла.
* Сборка fic-cli и 4/4 целевых тестов CLI прошли. Полный CTest дал
  250 PASS, 14 SKIP, 1 FAIL. Тест display_manager_transaction_tests
  прошёл отдельно с root в одноразовом контейнере.

## PAM — отключение disable_root_sddm_login

* База `a68959d6`. Автоматического rollback нет. При исправном журнале
  без активных записей политики отключение допускается, если в доверенном
  каталоге нет sddm либо проверенный файл содержит допустимую топологию
  без исключения root или с исходным required. Общий анализатор apply
  и disable находится в PamSddmRootInspection.h. Правило requisite без
  доказанного владения блокирует отключение. PAM при disable не меняется.
* build-check Debian 13, umask 0022. Сборка и оба целевых теста прошли.
  Полный CTest дал 249 PASS, 14 SKIP, 1 FAIL. Отдельно с root в контейнере
  display_manager_transaction_tests прошёл. Реальная PAM хоста не менялась.

## Debian 13 — определение версии sudo

* Только для sudo --version после очистки окружения задаётся PATH=/usr/bin.
  При отказе выводятся состояние запуска, код запущенного процесса, признаки
  тайм-аута и переполнения при наличии, уникальные сообщения до 512 байт каждое.
* Сборка build-check и 13/13 тестов Sudo, DAC и процессов прошли.
  В одноразовом Debian 13 с sudo 1.9.16p2-3+deb13u5 пустое окружение дало
  exit 139, один PATH дал 0. sudo_native_driver provider определил Classic
  1.9.16p2 через VerifiedProcessExecutor.

## Debian 13 MFA — F1–F4

* main, база `3630fe0f`. В `c35f1d14` учтены обычные оставшиеся файлы
  в состоянии config-files после remove OpenSSH. В `a454e31d` общий
  аудит различает действия TOTP и проверенную цель, включая отмену.
* [Проверки E1–E12 и F1–F4](native-mfa-d13/public-readiness/README.md),
  [инструкция администратора](mfa-administration.md). На Debian 13.8
  пройдены F1–F4, включая прямой IPC, LDAP-цель, GUI → su, SDDM и отказ
  System после успешного SSH. При release используйте независимую консоль.
  ВМ восстановлена, SSH/sudo и контрольные суммы проверены, снимок удалён.
* CTest Debian 13 дал 249 PASS, 14 SKIP, 1 FAIL (DM transaction прошёл
  отдельно с root, как и enrollment). ASan/UBSan 7/7 и два с root.
  Остальные профили по 6/6. CI базы не зелёный, ALT p11 сообщил
  step panel clipped в несвязанном prelogin_qt_view_tests.

## PolicyRegistry — назначение и UNINSTALLING

* База main `a0410c05115bd142e388b7efd78a9fb1694f28dd`. До изменений
  production-фабрика Debian 13 без AUDIT.conf принимала 121 политику,
  log_level переходил из ENABLE в DISABLE.
* Все девять модулей загружаются через Policy. Первый результат хранится
  у конкретного ModuleConfigFileHandler. Назначение сохраняется при rebuild.
  При prepare-uninstall реестр ограничивается до остановки writers.
  Для выдачи значений дополнительно проверяется актуальность файла.
* Собраны fic и целевые тесты. module_registry, policy_execution_planner,
  uninstall_release_order прошли. uninstall_lifecycle пропущен без root,
  прошёл в Podman Debian 13. Там же три запуска fic в UNINSTALLING
  (штатный AUDIT.conf, отсутствие, каталог) подтвердили ограничение IPC,
  отказ выдавать устаревшие значения и запрет apply_all. Без проверки
  удаления пакета.
* После `705643a8` допуск Operational проверяет каждый экземпляр до графа
  и swap. Сбой сохраняет старый реестр, останавливает проход и сохраняет
  признаки уже выполненной записи в IPC. Статический тест IDENTITY_ACCESS
  теперь проверяет вызов общего загрузчика.
* На временных копиях девяти файлов проверены отсутствие, каталог и пустой
  файл. Единичные EACCES и EIO после 8191 байта (strace, GLOBAL/lang)
  до правки давали 121 политику и ложный DISABLE, теперь 0 и ошибку.
  Временная линковка с ловушками на 9 вызовов подтвердила отсутствие
  зависимых операций при ошибках startup/periodic, manual apply, reload
  и mutation. После восстановления SYSCTL.conf ручной apply прошёл.
* Debian 13, полная сборка прошла, 13/13 целевых CTest. Первый полный
  CTest с umask 0022 дал 247 PASS / 2 FAIL / 14 SKIP (старое статическое
  ожидание и требующий root display_manager_transaction_tests).
  После исправления статической проверки полный прогон дал 248 PASS /
  1 FAIL / 14 SKIP. DM и 10 из пропущенных тестов прошли отдельно в
  одноразовых root-контейнерах (Debian 13, writer processes на Ubuntu 26.04).
* Podman Debian 13 с systemd, бинарники профиля с подготовленными библиотеками.
  Реальные IPC prepare_uninstall, рестарт без AUDIT.conf, отказы при неизвестном
  владельце и повреждённом журнале проверены. В отдельной проверке без
  IDENTITY_ACCESS.conf освобождён USER_CREATION, исходные байты useradd
  восстановлены. Прямой вызов проверки SSH MFA подтвердил отказ без NET
  или IDENTITY_ACCESS. Backend, CAS, журнал и порядок rollback не менялись.
  В прогоне после перехода освобождены 93/97 групп, три FIREWALL и PAM
  не прошли из-за отсутствующих nft и fic-password-quality. Полное удаление
  реального пакета не проверено. Один запуск прервался SIGSEGV во время
  повторного копирования библиотек стенда, на неизменяемом наборе повтор прошёл.

## FileHandler — ошибки чтения

* База `main`, `f8269d7f2544f773ef9a8f053d663db78a8fa646`.
  `fic-core` заменяет строки в `loadFile()` только при нормальном EOF.
  Ошибка чтения возвращает false и сохраняет прежние строки.
  При ошибке чтения en.lang менеджер снова выбирает ru.lang.
* Оба новых сценария в `file_handler_options_tests` и `prelogin_texts_tests`
  воспроизвели дефект до правки и прошли после. Отдельная инъекция EIO
  через strace после 8191 байта подтвердила сохранение предыдущих данных.
  Проверены восемь прямых потребителей, в том числе четыре обработчика
  модулей на временных файлах.
* Профиль Debian 13, полная сборка прошла. CTest вне песочницы с umask 0022
  дал 248 PASS, 14 SKIP, 1 FAIL из 263. Требующий root
  `display_manager_transaction_tests` отдельно прошёл в одноразовом
  rootless Podman Ubuntu 26.04. `git diff --check` прошёл.
* Девять конструкторов модулей игнорируют результат начального
  `moduleConf->loadConfig()`. Их поведение при отказе загрузки не менялось.

## Локализация fic-prelogin

* База `main`, `1b26f8d04f85d3ab2948263fc5a4866da0667d40`.
  В `ru.lang` и `en.lang` добавлено по 45 ключей (1083 с прежними).
* Broker однократно загружает `GLOBAL.lang` через `LocalizationManager`.
  Консоль и Qt получают тексты из одного снимка с русским резервом.
  В `envp` передаются только 33 строки окна до первого кадра.
  [Контракт](../fic-prelogin/README.md#язык-интерфейса).
* Профиль Debian 13, сборки с графикой и без неё прошли. Целевые CTest
  `prelogin_*` и `localization_multiline_tests` прошли 6/6, два теста
  Unix-сокетов запускались вне песочницы. При GRAPHICS=OFF отдельно прошёл
  `prelogin_texts_tests`. Проверены ELF, CMake staging и паритет словарей.
  40 offscreen-снимков ru/en в `/tmp/fic-pre-shots`. Проверена геометрия
  от 800×600 до 1920×1080.
* Нет подходящей disposable VM. Реальные EGLFS/KMS, VT, handoff и установка
  пакетов для этой правки не проверены. Контроллер и systemd unit не менялись.

## PCI/USB class catalogs consolidated

* Base `800750e3867f16b3aa02e4509112d665c0eb02b5`; previous consolidation
  commit `daec5852`.
* Human-readable PCI/USB class descriptions live only in
  `fic/src/resources/lang/{ru,en}.lang`. Legacy `PCI_CLASS_ru.txt` and
  `USB_CLASS_ru.txt` and their CMake install rule were removed. `/opt/fic/db`
  remains runtime-only and is created by the DEB/RPM postinst. Historical
  evidence under `docs/` and `tests/integration/*/evidence/` is not rewritten.
* Current class keys: 398 PCI + 78 USB = 476 per language (1038 keys before prelogin localization,
  ru/en sets equal). Follow-up restored USB `0B|00|01`, `0B|00|02` (USB-ICC
  ICCD Rev 1.0 §4.3 Table 4.3-1), `0A|00|01` (CDC NCM 1.1 §5.3 Table 5-3,
  NTB), `0A|00|02` (MBIM NTB, Linux `USB_CDC_MBIM_PROTO_NTB`), `0E|00|00`
  (`usb.ids` Video subclass 00 Undefined) and generic vendor-specific
  `FF|00|01..03`; `0B|00|00` now reads Bulk transfers. Invalid HID
  `03|00|01`/`03|00|02` were removed (HID 1.11 §4.3: protocol has meaning
  only for the boot subclass). PCI: `00|FF|00` marked reserved and
  `0C|03|80` described as no specific programming interface (PCI 2.2
  Appendix D).
* Sources: USB-IF ICCD Rev 1.0 §4.3 Table 4.3-1; HID 1.11 §4.3; CDC NCM 1.1
  §5.3/§6.3; Linux `include/uapi/linux/usb/cdc.h`; USB-IF Defined Class Codes
  (2023-09-22); `usb.ids` 2026-11-25; `pci.ids` 2026-12-11; PCI Local Bus
  Specification 2.2 Appendix D. PCI Code and ID Assignment rev 1.12 was not
  retrievable (live URL 404, archive snapshot HTTP 429).
* Validation: `MultilineConfigFileHandler` loads both files (1038 entries) and
  returns the restored values; `localization_multiline_tests` PASS;
  `git diff --check` clean. Production code and packaging were not changed.
* Remaining: PCI `0B|03|00` (Pentium Pro), `0B|80|00` (Other) and `01|07|01`
  (Serial storage bus) are retained; rev 1.12 could not be retrieved, so their
  revision status is unconfirmed (PCI 2.2 and `pci.ids` do not list 03/80).
  `05|01|00`/`05|02|00` and the other removed USB triples have no class-spec
  evidence of validity and remain removed.

## Verified Config Service Activator: публикация PAM-модулей

* Base `6827505b025861d116bc2084abf2fca6fcb371e4`. Debian 13 SSH MFA
  выставляет executable mappings только для канонических PAM module roots.
  Активатор применяет per-mount атрибуты к detached bind до публикации.
  Единый superblock остаётся read-only. Source `noexec` отклоняется.
* Debian 13 VM `192.168.1.134`, mixed LDAP/SSSD через StartTLS.
  ENABLE, reapply и DISABLE прошли, 2557 параллельных вызовов sudo,
  включая 167 целиком внутри publication, без отказов и loader errors.
  Local MFA и Domain password-only SSH прошли. Открытый SSH пережил
  reapply. После DISABLE прошли штатные входы Local и Domain.
* Целевые Debian 13 CTest 6/6 PASS. Activator unit PASS для Debian 12,
  Ubuntu 24.04/26.04 и ALT p11. Новые native cases загрузки PAM,
  нарушения mount flags и административного `noexec` прошли.
  Общие native Activator/OpenSSH suites остановились на снятии
  чужого mount в тестовых сценариях cleanup. Для Activator тот же
  отказ воспроизведён на исходном HEAD.
* Native baseline с прежними реализациями SSH adapter и Activator:
  98/98 sudo внутри `noexec` publication завершились `PAM_MODULE_UNKNOWN`;
  всего 100 отказов из 1124 вызовов. После baseline потребовался
  recovery из-за EBUSY и незавершённого release. VM восстановлена,
  исходные пакеты и PAM/NSS/SSH сверены, новый SSH/sudo и GDM прошли.
* [Контракт](verified-config-service-activator.md#атрибуты-публикации-pam-модулей).
  [Результаты и методика](native-mfa-d13/local-only/evidence/pam-module-publication/README.md).

## Debian 13 MFA local-only, follow-up F1–F4

* Base `fb21bc64ba755d472b16bf3b2d8e4a50c8ecda3c`, production
  snapshot `cbb4e86102d921aa91e67d5d545ea27d9195e7b5` сохраняется.
* F1. `testUnlockBridge()` выводит argc из массива и покрывает четыре
  поддерживаемые формы. Целевой ASan/UBSan и 14 обычных CTest прошли.
  Полный sanitizer CTest: 97 PASS, 6 FAIL, 2 SKIP. Пять SSSD evidence
  checks не нашли `git`; `pam_dependency_contract_tests` завершился
  с `fixture write failed`. Этот результат относится к прежнему snapshot.
* F2. Production System MFA и staged SSH разграничены с двумя прежними
  исследовательскими renderer APIs. Legacy API сохранены.
* F3. Чистая Debian 13.8 VM `192.168.1.134` прошла GNOME X11 baseline,
  повтор с установленным FIC при MFA OFF, Local MFA, Grace B, Domain
  LDAP/SSSD и штатный DISABLE. После release stock SSSD и обычная
  разблокировка Local/Domain подтверждены. Тестовые ресурсы удалены,
  GDM и GNOME оставлены на VM, новое SSH/sudo и dpkg audit прошли.
  Ошибка D-Bus на предыдущей VM `192.168.1.195` на новой не наблюдалась.
* F4. Для System MFA без SSSD нужны `passwd: files`, `shadow: files`.
  Для mixed route нужны `passwd: files sss`, `shadow: files` и прежние
  prerequisites. Native диагностика называет отклонённую базу; unified
  coordinator возвращает ошибку, сохраняя разрешённое SSH ownership.
* [Контракт, матрица и evidence](native-mfa-d13/local-only/README.md).

## Production Authentication Lockout local-only

* Base `30f2118ef468ceff090ee951fcf080ea6b1fdc51`, production snapshot
  `f89596b1066d9055dca070a643d85449abdd487e`.
* Debian/Ubuntu добавляют `local_users_only` к каждому active owned
  role. Foreign apply и параметры требуют доказанного scope при
  доменном auth provider. Scoped skip в анализаторе не является
  доказательством проверки блокировки или аутентификации. ALT p11
  сохраняет штатное local-only placement. Контракты MutationJournal
  и release сохранены.
* Все три стратегии прошли native Local/LDAP на Debian 12/13 и Ubuntu
  24.04/26.04. Debian 13 также прошла Foreign scope, Local/Domain system
  MFA и active remove/purge настоящих DEB. Staged SSH и privileged
  unlock прошли deterministic tests, native маршруты NOT_TESTED.
* Follow-up F1–F3 `f311e0aa75dac7573ae905295943ced3a876ba5c`.
  Только canonical `pam_localuser.so` без argv классифицирует subject
  по `PAM_SUCCESS` / `PAM_PERM_DENIED`. System MFA проверяет в
  effective account stack один canonical scoped вызов при preauth и
  отсутствие любых вызовов при Authsucc/neutral. Контроли на базовой
  логике воспроизвели ложные положительные результаты. Устаревшие
  ForeignHistory fixtures исправлены, `identity_policy_hierarchy_tests`
  проходит.
* Follow-up полный Debian 13 profile CTest с повторами 259 PASS, 0 FAIL,
  1 SKIP (`verified_config_service_native_tests`). Целевые проверки
  всех пяти профилей прошли. Native staged SSH, privileged unlock,
  ALT domain остаются NOT_TESTED.
* [Матрица, ограничения и evidence](native-pam-local-faillock/acceptance-matrix.md).

## Foreign Quality и Foreign History hardening

* Base `5baee10047c67c624e9ca01e9e4a5d6463093c81`.
  Production snapshot `14587bf60c08f3d38bb0adbcee4c3c564946b015`.
* Production проверяет auth graphs platform scope при обычном admission
  и apply параметров. Внешний Quality как токен для FIC History остаётся
  допустимым при выключенной FIC Quality.
* C2 признаёт внешний History Consumer с `requisite` за штатным Quality
  producer, в том числе в конфигурациях без доменного провайдера.
  При `required` стек может продолжиться после ошибки History, а Rule G
  не доказывает отсутствие физических изменений пароля на пути с
  итоговой ошибкой PAM. Обнаружение прямого правила не
  создаёт ownership или MutationJournal записи для профиля. Параметры
  чужих argv отклоняются.
* После ограничения control flag собран `fic` для профиля Debian 13,
  прошли 6 целевых CTest. Матрица `requisite`/`required`/`optional`
  проверена с доменным провайдером и без него.
* `sameState()` сравнивает всю password evidence. В отрицательном
  контрольном прогоне без восьми сравнений регрессионный тест падал.
  Debian 13 build и десять целевых CTest прошли. Native Debian 13
  Podman: две внешние топологии и пять LDAP-регрессий PASS.
* Debian 12 и Ubuntu 24.04/26.04: нативные сборки и по пять CTest PASS.
  ALT p11 target: daemon и четыре CTest PASS. Временные Podman-ресурсы
  удалены. Расширенный LDAP-прогон за пределами Debian 13 не выполнялся.
* [Аудит и приёмка](native-pam-local-password/foreign-hardening.md).

## Password History и Password Quality local-only

* Base `04e4847ee3d3715b2268ea7507366423633f2867`.
  Production snapshot `a04ec1d45884dd629a6f04e542372788261d2170`.
* Для Debian 12/13 и Ubuntu 24.04/26.04 FIC History и Quality применяются
  только к локальным пользователям. В HistoryInitial Local и NonLocal
  получают токен от разных producers. Rule I привязывает NonLocal
  producer к каноническому hook и существующему ownership. Production
  C2 применяет Rule G, сохраняет canonical History pair и MutationJournal.
* Debian 13: шесть Podman сценариев с настоящими passwd, LDAP/SSSD и
  StartTLS; семь DEB; install, enable, reapply, transitions, DISABLE и
  штатный active remove/purge через установленный daemon в Debian 13.8 VM.
* Debian 12 и Ubuntu 24.04/26.04: нативные daemon/CLI, шесть LDAP/C2
  сценариев и по пять целевых CTest PASS. ALT p11: три целевых CTest и
  stock probe PASS, domain NOT_TESTED, ALT architecture unchanged.
* Полная Debian 13-profile сборка PASS. Подтверждены 257 CTest в разных
  контекстах, три native-проверки остались SKIP. Тестовые ресурсы удалены.
  [Матрица](native-pam-local-password/acceptance-matrix.md) и
  [аудит](native-pam-local-password/audit.md).

## Предыдущая приёмка Grace B

* main. G3-A/B/C и дополнительные F1–F5 Grace B на Debian 13 завершены.
  Для G3 проверялся snapshot `c8ba197274a0c3fe56abc0bae840f922d491fa9c`.
  Локальные G3 commits содержат тестовую обвязку, evidence и документацию.

## Accepted architecture / invariants

* Grace trust привязан к UID/SID/incarnation/boot/generation. PASSWORD
  сохраняет timestamp. Revision проверяется на completion.
* GDM использует DirectOnly. KDE/XFCE допускают ограниченный existing-session
  fallback. Публичная регистрация открыта в текущем snapshot.
* Invalid desired Grace запрещает full/companion MFA apply, тогда как
  release и ordinary SSH сохраняют независимые ownership, phase и drain proof.

## Completed / validation

* Native KDE/GNOME Wayland, X11 smoke KDE/GNOME/XFCE, wall-clock, reboot,
  два guest s2idle, expiry во время PASSWORD, session/UID isolation и recreation.
* Native LDAP/SSSD online и provider outage, SSH password/key + OTP, sudo/su,
  pkexec. Штатный install/ENABLE/reapply/DISABLE/re-ENABLE/active remove/purge.
* Семь production DEB. Полный CTest: 255 PASS под root, MutationJournal
  отдельно PASS под nobody, четыре systemd SKIP в контейнере. Real PAM 74/74,
  SSSD topology/faillock 56/56.
* Follow-up: GDM X11 с реальным online-only LDAP/SSSD прошёл initial FULL,
  PASSWORD и FULL refresh. LDAP outage в действующем PASSWORD окне
  отклонён со статусом 9, normal unlock вернулся после запуска LDAP.
  После reboot новый FULL дал PASSWORD без продления и обычный logout.
  SSH password+OTP, publickey+OTP и неверный OTP сохранили trust побайтно.
* Артефакты сверены с предыдущим production snapshot. Новые production
  изменения не потребовались. Финальный active remove/purge PASS, 97 групп.
* Матрица и границы доказательства: [G3 audit](native-mfa-d13/grace-g3/audit.md).
  Предыдущее evidence для invalid Grace: [audit](native-mfa-d13/grace-invalid/audit.md).

## VM / remaining

* Debian 13.8 VM `192.168.1.195` восстановлена: 86 исходных файлов совпадают,
  GDM active/default, REMOVED, dpkg audit пуст, новые password SSH и sudo PASS.
  Fixture accounts, units и рабочий каталог удалены. Пакетные версии
  и исходные SSSD cache файлы совпали. Private baselines сохранены.
* RTC auto-resume на VM не сработал, обе границы проверены реальным
  s2idle с QMP Shift. На этой VM BOOTTIME и MONOTONIC почти совпали,
  поэтому native различимость часов не подтверждена. CLOCK_BOOTTIME
  установлен по production-коду. Границы SSSD и modeled binding в аудите.
  Публичный rollout, enrollment и расширение поддерживаемых layouts вне G3.
