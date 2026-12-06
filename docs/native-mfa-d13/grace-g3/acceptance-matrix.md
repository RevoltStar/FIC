# Матрица G3

| ID | Компонент | Окружение | Контракт | Evidence | Статус |
|---|---|---|---|---|---|
| A0 | GUI transport | GDM Wayland greeter | Чтение DRM-кадра | environment.md | PASS |
| A1 | KDE | SDDM X11 | Initial FULL, unlock, отказ и logout | evidence/g3-a/kde-x11-smoke.json | PASS |
| A2 | KDE | SDDM Wayland | Полная матрица SingleInput, binding и trust | evidence/g3-a/kde-wayland-{core,negatives}.json, kde-otp-retry.json, disable-gui.json | PASS, включая correct FULL после wrong OTP и штатный unlock после DISABLE |
| A3 | XFCE | LightDM X11 | Initial FULL, unlock, отказ и logout | evidence/g3-a/xfce-x11-smoke.json | PASS |
| A4 | GNOME | GDM X11 | Initial FULL и reauthentication smoke | evidence/g3-a/gnome-x11-smoke.json | PASS |
| A5 | GNOME | GDM Wayland | Initial FULL, DirectOnly reauthentication, cancel и cleanup | evidence/g3-a/gnome-wayland-core.json | PASS, включая negative/cancel, correct FULL, logout и stock unlock после DISABLE |
| B1a | Временное окно | KDE и GNOME Wayland | Реальное истечение, FULL refresh, изменение длительности без подмены T | evidence/g3-a/*-wayland-core.json | PASS |
| B1b | Wall clock | KDE Wayland | +600 с и −600 с при сохранении BOOTTIME окна, затем restore | evidence/g3-b/wall-clock.json | PASS |
| B1c | Completion | KDE/XFCE и GDM | Истечение во время уже начатой PASSWORD операции | evidence/g3-b/gdm-expiry.json, kde-expiry.json | GDM и KDE PASS |
| B1d | Reboot | Debian 13 VM | Смена boot identity, новый initial FULL | evidence/g3-b/reboot.json | PASS с обычным DISABLE после reboot |
| B1e | Suspend | KDE Wayland | Реальный guest s2idle и обе границы Grace на этой VM | evidence/g3-b/suspend-observed.json, suspend-observer.json | PASS с QMP Shift. RTC auto-resume не сработал |
| B1f | Часы suspend | Production source и Debian 13 VM | CLOCK_BOOTTIME и различимость clock semantics | `PamUnlockGraceDecision.cpp`, evidence/g3-b/suspend-observed.json | CLOCK_BOOTTIME подтверждён кодом. Native различимость BOOTTIME/MONOTONIC не подтверждена |
| B2 | Изоляция | Несколько реальных сессий | UID, SID, incarnation, binding, recreation | evidence/g3-b/same-uid-{partial,reverse}.json, same-uid-coupled-logout.txt, different-uid.json | Same-UID initial FULL ×2 и separate trust PASS; GDM logout завершил обе same-UID DE сессии; обратный XFCE logout сохранил GDM trust PASS; different UID PASS |
| B3 | Activation | Native lifecycle | Generation/revision и trust | evidence/g3-a/disable-gui.json, evidence/g3-b/reboot-before.json, gnome-wayland-core.json | Re-enable generation, idempotency, Grace-only revision, no T extension, in-flight refusal PASS |
| C1 | LDAP/SSSD | Debian 13 VM | Domain initial login, unlock и faillock | evidence/g3-c/domain-gui.json, domain-outage.json | Native online-only GUI и provider outage PASS. Faillock regression в C6/C7 |
| C2 | Authentication | Debian 13 VM | SSH password/key, sudo, su, polkit | evidence/g3-c/ssh-factors.json, local-routes.json, polkit-route.json | PASS. SSH не создал запись. Sudo, su и pkexec сохранили существующую запись побайтно |
| C3 | Package lifecycle | Debian 13 VM | Install, apply, disable, active remove/purge | evidence/g3-c/clean-cycle2.json, transition-purge.json, package-log-manifest.json, post-purge-pam.json, final-cleanup.json | PASS в штатном цикле. Первый восстановленный цикл исключён |
| C4 | Production build | Debian 13 container | Семь production DEB | source-final.json | PASS |
| C5 | CTest | Debian 13 container | Full suite | evidence/g3-ctest.log, evidence/g3-journal.log | 256 PASS в подходящих контекстах, 4 SKIP без systemd |
| C6 | Real PAM | Debian 13 container | Legacy, private envelopes, publication and release, три faillock стратегии | evidence/real-pam/pam-results.json | 74 PASS |
| B4 | Recreation | KDE Wayland, один boot и одна generation | Logout, новый SID/incarnation, новый initial FULL | evidence/g3-b/session-recreation.json | Native PASS |
| B5 | Session binding | GDM, KDE/XFCE и Debian 13 CTest | Native worker и правила direct/fallback | evidence/g3-a/gnome-wayland-core.json, kde-wayland-core.json, xfce-x11-smoke.json, evidence/g3-ctest.log №168/169/171 | Native routes PASS. Выбор при искусственной неоднозначности и негодном direct проверен deterministic tests |
| C7 | SSSD/faillock | Debian 13 container, real libpam | Derivative topology и fail-fast control flow | evidence/g3-c/sssd-topology/result.json | 56 PASS |
| C8 | VM restore | Debian 13 VM | Исходный PAM/SSH/NSS/DM, доступ и отсутствие fixture | evidence/g3-c/final-cleanup.json | PASS |
| C9 | Публичная регистрация | Исходный production snapshot | Сохранена закрытая регистрация | source-final.json, G3 production diff | Сохранена |

## Дополнительная native-приёмка

Production snapshot для F1–F5 — `c8ba197274a0c3fe56abc0bae840f922d491fa9c`.
[Хеши проверенных DEB](evidence/follow-up/artifact-admission.json).

| ID | Проверка | Evidence | Результат |
|---|---|---|---|
| F1 | GDM с реальным LDAP/SSSD | evidence/follow-up/gdm-domain.json, gdm-logind-identity.txt | PASS. Initial FULL, два PASSWORD, отказ Primary, expiry, отказ OTP, FULL refresh и cleanup |
| F2 | LDAP outage в действующем положительном Grace | evidence/follow-up/gdm-domain.json | PASS. PAM status 9, сессия заблокирована, запись неизменна. После восстановления LDAP PASSWORD прошёл в том же окне |
| F3 | Reboot, новый initial FULL, PASSWORD, logout | evidence/follow-up/reboot-password.json | PASS. Новый boot и trust, PASSWORD побайтно сохранил запись, logout её удалил |
| F4 | SSH с существующим graphical trust | evidence/follow-up/ssh-existing-trust.json | PASS. Password+OTP, publickey+OTP и отказ с неверным OTP сохранили набор записей побайтно |
| F5 | Доказательная сила suspend | evidence/follow-up/suspend-interpretation.json | Native s2idle и обе границы Grace PASS. CLOCK_BOOTTIME подтверждён кодом. Различимость часов на стенде не подтверждена |
| Cleanup | Штатный active remove/purge и точное восстановление ВМ | evidence/follow-up/transition-purge.json, post-purge-pam.json, final-cleanup.json | PASS. Независимые password SSH и sudo подтверждены |
| Registration | Публичная регистрация MFA | Production diff от `c8ba1972` пуст | Скрыта |
