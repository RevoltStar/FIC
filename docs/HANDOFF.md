# HANDOFF

## PCI/USB class catalogs consolidated

* Base `daec5852cd9b5b3269c8685a94ed13334fed5e48`.
* Human-readable PCI/USB class descriptions now live only in
  `fic/src/resources/lang/{ru,en}.lang`. Legacy `PCI_CLASS_ru.txt` and
  `USB_CLASS_ru.txt` were removed together with their CMake install rule;
  `/opt/fic/db` remains runtime-only and is still created by the DEB/RPM
  postinst. Historical build logs and evidence manifests under `docs/` and
  `tests/integration/*/evidence/` still mention the old filenames and are
  intentionally not rewritten.
* `[devices:class]` now has 398 PCI and 72 USB keys in both languages
  (1032 keys total, sets equal). USB was reduced from 125 triples: 82
  non-existent/undefined triples removed, 29 defined triples added, 39
  corrected. HID usage tables had been mixed with class/subclass/protocol
  codes; mass storage, CDC, hub, video, wireless, miscellaneous and
  application-specific mappings were corrected. PCI: 9 descriptions fixed
  (I2O, 802.11a/b, ATA ADMA, semi-transparent bridge, vendor-specific
  interface, unassigned class).
* Sources: USB-IF Defined Class Codes (2023-09-22), `usb.ids` 2026-12-11,
  PCI Local Bus Specification 2.2 Appendix D, `pci.ids` 2026-12-11 and Linux
  USB class/hub definitions. PCI Code and ID Assignment Specification was not
  retrievable (PCI-SIG access restriction).
* Validation: ubuntu-24.04 configure/build of fic, fic-gui, PAM and package
  helper with 0 warnings; CTest `localization_multiline_tests`,
  `device_tree_lazy_load_tests`, `device_control_static_checks`,
  `hardware_inventory_packaging_checks`, `pam_packaging_static_checks` and
  `packaging_build_resource_tests` PASS; `DESTDIR` install staging contains
  both lang files and no `*_CLASS_ru.txt`; native Ubuntu 26.04 DEB builds of
  `fic`, `fic-dick`, `fic-cli` and `fic-session-agent` contain no legacy
  files. `fic-gui` package build stopped only because `xvfb-run` is absent;
  the staged binary passes `--version` and `--gui-smoke-test` with
  `QT_QPA_PLATFORM=offscreen`. RPM/ALT packaging was not run (no `rpmbuild`
  or Docker).
* Remaining: PCI `00|FF|00`, `0B|03|00` and `0B|80|00` are retained but not
  confirmed by PCI 2.2/`pci.ids`; verify against the PCI Code and ID
  Assignment Specification. Native daemon/`fic-dick` inventory on an isolated
  host was not exercised (host policy/udev safety), and full CTest was not run.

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
  с `fixture write failed`. Полный sanitizer gate остаётся открытым.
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
  Production snapshot `c8ba197274a0c3fe56abc0bae840f922d491fa9c` неизменен.
  Локальные G3 commits содержат тестовую обвязку, evidence и документацию.

## Accepted architecture / invariants

* Grace trust привязан к UID/SID/incarnation/boot/generation. PASSWORD
  сохраняет timestamp. Revision проверяется на completion.
* GDM использует DirectOnly. KDE/XFCE допускают ограниченный existing-session
  fallback. Публичная регистрация скрыта.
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
