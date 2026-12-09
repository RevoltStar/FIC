# Debian 13 MFA local-only

Базовый snapshot `711cacd8ae8dace2478c11a1b21da5ffa780e4fe`.

| Маршрут | Local | Domain |
|---|---|---|
| System interactive | Unix primary, затем обязательный Google TOTP | Штатный пароль через Unix token acquisition и SSSD. Без обращения к Google или FIC unlock OTP |
| System single-input | Google `forward_pass` отделяет TOTP и передаёт пароль Unix primary | Unix `try_first_pass` получает полный пароль, SSSD `use_first_pass` проверяет его без второго запроса |
| Staged SSH | Обычная password/key цепочка с обязательным TOTP на PAM continuation | Те же OpenSSH chains. Continuation завершает проверку предшествующего метода без FIC TOTP |
| KDE и XFCE | Прежний FULL либо PASSWORD в разрешённом grace window | Тот же привилегированный PAM handle и проверки completion. Обычный password prompt и отдельный результат domain |
| GDM и другие допускаемые root DM | Прежние in-process TOTP и receipt | Same-handle subject marker без TOTP receipt, timestamp и публикации trust |

## Доказательство области действия

System profiles before/guard/after остаются одной единицей публикации.
До вызовов FIC second factor две соответствующие ветви используют
`pam_localuser.so` без аргументов. Только `PAM_PERM_DENIED` переводит
граф в NonLocal-ветвь. Ошибки classifier завершают стек отказом.
Отсутствие local match не даёт положительного результата аутентификации.
Для защищённого System graph требуется результат штатного credential
provider. Символический proof отдельно отслеживает присутствие
Unix token source и достижение фактора.

Для System MFA без SSSD необходимы `passwd: files` и `shadow: files`.
Это ограничение исключает ситуацию, когда дополнительный NSS provider
передаёт `pam_unix` credentials субъекта вне `/etc/passwd`. В смешанной
конфигурации продолжают действовать `passwd: files sss`, `shadow: files`,
qualified names, один password-only LDAP domain, StartTLS и отключённый
offline credential cache. Параметры group NSS не меняются. Топология с
`systemd` в credential search path не допускается для System MFA local-only.
Требования к standalone SSH без SSSD сохранены.

Для password-only SSSD-провайдера `pam_sss use_first_pass` не создаёт
пароль. Прогоны подтверждают, что обычный Unix primary с
`try_first_pass` получает ввод и оставляет целый token даже при
отрицательной проверке Unix credentials. Доменный пользователь
никогда не передаёт этот пароль в Google `forward_pass`.
[Linux-PAM pam_unix](https://github.com/linux-pam/linux-pam/blob/master/modules/pam_unix/pam_unix_auth.c),
[Google Authenticator](https://github.com/google/google-authenticator-libpam/blob/master/README.md),
[Debian 13 pam_sss](https://man.freebsd.org/cgi/man.cgi?apropos=0&manpath=Debian+13.6.0&query=pam_sss&sektion=8).

## SSH и unlock completion

SSH сохраняет `AuthenticationMethods` и обязательную проверку
`SSH_AUTH_INFO_0`. Domain continuation достижим лишь из ветви
подтверждённого предшествующего метода с canonical classifier.
Отказ, отсутствующий или неправильный stage evidence не получает
альтернативной SSH-цепочки. Protocol exchange для Domain не является
FIC second factor. Account/session и incident gates остаются на штатных
местах. [Debian OpenSSH](https://manpages.debian.org/trixie/openssh-server/sshd_config.5.en.html).

В unlock доменный результат допускается после успешного общего PAM
результата, проверки UID и повторной проверки контекста. Приватный
helper отправляет `v2 result domain` после password prompt. Adapter
принимает его при отсутствии OTP prompt и после штатного EOF/exit.
Обычный FULL result по-прежнему требует OTP. Для root DM
доменная ветвь не создаёт кандидата для session trust. Local FULL,
PASSWORD, revision и session binding остаются в существующем lifecycle.

Хранилище регистрации сохраняет root ownership и режимы 0700/0600,
формат и inventory checks. Секреты нужны только для Local TOTP.
Ранее созданные файлы Domain не используются на доменном auth route
и автоматически не удаляются. Нового enrollment интерфейса нет.

Lockout сохраняет `local_users_only`, neutral, PreauthRequisite и
PreauthRequired для объединённой политики. Нативный mixed прогон с
PreauthRequired подтвердил побайтовое сохранение заранее созданного
доменного tally на успешных и отклонённых interactive и single-input
маршрутах. [Preexisting tally](evidence/preexisting-tally.txt). System core сохраняет
существующий Authsucc proof. Ownership остаётся у двух private owners.

## Приёмка

Графические прогоны использовали Debian 13.8 VM и реальные locker
процессы KDE, XFCE и GNOME. Fixture сверял активный UID, seat и тип
сеанса через logind, проверял видимую форму и вводил данные через
виртуальную клавиатуру. LOCK/UNLOCK подтверждал штатный D-Bus
интерфейс locker. Тестовый доменный UID приходил из loopback LDAP
через SSSD с проверкой StartTLS и выключенным credential cache.
Для проверки отказа приостанавливался только тестовый LDAP.
В финальном прогоне повторный ввод выполнялся после интервала
восстановления SSSD. Grace проверялся с реальным истечением минуты.

Production snapshot `cbb4e86102d921aa91e67d5d545ea27d9195e7b5`.

| Проверка | Local | Domain |
|---|---|---|
| System interactive/single-input | PASS с обеими preauth стратегиями. Неверный OTP и отсутствие enrollment отклоняются. Ошибка primary попадает в tally | PASS без FIC-секрета с neutral, PreauthRequisite и PreauthRequired. Неверный пароль и остановленный LDAP отклоняются без OTP и локального tally |
| Реальный staged OpenSSH | PASS для password/key с PreauthRequired, включая lockout и отказ при ошибке фактора | PASS для password/key в трёх стратегиях. Неверные пароль/key и malformed stage отклоняются. Без FIC-секрета |
| KDE и XFCE SUID helper | Native PAM client PASS со штатными vendor PAM файлами в трёх стратегиях, без logind GUI session | Native PAM client PASS для верного/неверного пароля с PreauthRequired. Один password prompt, ни одного OTP prompt, Grace trust отсутствует |
| `sudo` и `su` | Native clients PASS с OTP | Native clients PASS без OTP |
| Реальные KDE X11, XFCE X11 и GNOME Wayland | PASS для FULL, ошибки OTP, повторной блокировки и одного пароля после DISABLE | PASS для правильного и неверного пароля, отказа при остановленном LDAP и входа после восстановления. GNOME Wayland прошёл восстановление при новом вводе после возврата к свежей PAM conversation |
| Реальный KDE Wayland | PASS для FULL, ошибки OTP, повторной блокировки и одного пароля после DISABLE | PASS для правильного и неверного пароля, отказа при остановленном LDAP и входа после восстановления |
| Реальный GNOME X11 | BLOCKED. Locker теряет D-Bus соединение | BLOCKED. Соединение теряется при вызове Lock до ввода пароля |
| GUI Grace | KDE X11/Wayland, XFCE X11 и GNOME Wayland PASS для FULL, PASSWORD в окне и FULL после истечения | PASS, доменный unlock без записи trust для доменного UID |
| polkit | Native pkexec PASS. Верный TOTP принят, неверный отклонён | Native pkexec PASS с одним паролем |

Материалы [Local System/SSH](evidence/native-local.txt),
[mixed neutral](evidence/mixed-none.txt),
[mixed PreauthRequired](evidence/mixed-preauth_required.txt),
[mixed PreauthRequisite](evidence/mixed-preauth_requisite.txt) и
[Local SUID helper](evidence/suid-unlock-local.json) и
[Local GUI](evidence/gui-local.txt), [KDE Wayland](evidence/gui-local-kde-wayland.txt), [KDE Grace](evidence/gui-grace-kde.txt) и
[XFCE/GNOME Grace](evidence/gui-grace-xfce-gnome.txt).
[KDE Wayland Grace](evidence/gui-grace-kde-wayland.txt).
[Доменный GUI](evidence/gui-domain.txt), [KDE Wayland и GNOME X11](evidence/gui-domain-more.txt),
[первый прогон SDDM](evidence/gui-domain-sddm.txt),
[повтор GNOME Wayland](evidence/gui-domain-gdm-retry.txt) и
[контроль GNOME X11 с выключенной MFA](evidence/gui-stock-gnome-x11.txt).
[Реальный pkexec](evidence/polkit.txt) использовал временный AUTH_SELF только
для тестовых субъектов и запуска `/usr/bin/true`.
После тестов восстановлены исходные common PAM, NSS и GDM, остановлены
тестовые SSSD/LDAP, удалены тестовые файлы, CA и pkexec.
[Восстановление GUI VM](evidence/gui-restoration.txt).
Файлы из пакетов
[libkscreenlocker6](https://packages.debian.org/trixie/amd64/libkscreenlocker6/filelist) и
[xfce4-screensaver](https://packages.debian.org/trixie/xfce/xfce4-screensaver)
использованы как исходные vendor routes для отдельной проверки SUID helper.

Пакеты Debian 13 `0.0.0~localmfa.3` прошли чистую установку,
внутренние ENABLE/reapply/DISABLE/ENABLE и active remove/purge
в одноразовой systemd VM без libpam-sss. Освобождены 97 групп,
четыре MFA journal records со статусом `rolled_back`; SSH, sudo и
`dpkg --audit` проверены после purge. Подтверждённое отсутствие
stock `sss` теперь допустимо при полном отсутствии SSSD route.
Выбранный stock/derivative по-прежнему требует проверки и
восстановления. [Lifecycle](evidence/package-lifecycle.txt),
[SHA-256 пакетов](evidence/deb-sha256.txt).

| Профиль | Сборка | CTest |
|---|---|---|
| Debian 13 | Полная профильная и native production DEB/driver | 259 PASS, 0 FAIL, 1 SKIP после повторов |
| Debian 12 | Целевые binaries | 2/2 |
| Ubuntu 24.04 | Целевые binaries | 2/2 |
| Ubuntu 26.04 | Целевые binaries | 2/2 |
| ALT p11 | Целевые binaries | 3/3 |

Полный непривилегированный CTest дал 245 PASS, 1 FAIL и 14 SKIP.
Тест Display Manager и 13 root-only пропусков закрыты повторами,
включая singleton и maintenance на финальном Debian ELF.
`verified_config_service_native_tests` остался SKIP из-за
отдельного systemd-контекста. По одному SSSD-сценарию в local-only
System fixture пропущено из-за отсутствия выбранного SSSD route.
Смешанные проверки проведены отдельно.
[Полный CTest и повторы](evidence/full-ctest.txt).

Отдельный прогон 14 целевых PAM, bridge и coordinator тестов
прошёл полностью в новом временном каталоге с umask 022
и доступными Unix sockets. Исходный запуск в sandbox дал
пять отказов fixture, включая небезопасные режимы временных
файлов и невозможность создать D-Bus socket.
[Целевой CTest](evidence/targeted-ctest.txt).
