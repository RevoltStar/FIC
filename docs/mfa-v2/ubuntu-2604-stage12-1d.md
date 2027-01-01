# MFA v2 на Ubuntu 26.04 — этап 12.1D

Исходный коммит `452db8d50e6243d2238238f5e6b17e16f97b3566`.
Mixed SSSD квалифицируется только в экспериментальной сборке
`FIC_EXPERIMENTAL_UBUNTU_SYSTEM_MFA=ON`.
Итог матрицы — **36/36 PASS** в согласованном объёме.

## Конфигурация и доказательство идентичности

На Ubuntu 26.04.1 проверены OpenSSH `1:10.2p1-2ubuntu3.8`, Linux-PAM
`1.7.0-5ubuntu3.2`, systemd `259.9-0ubuntu0.1`, SSSD LDAP
`2.12.0-1ubuntu5.8` и `ldb-tools`/`libldb2`
`2:2.11.0+samba4.23.6+dfsg-1ubuntu2.8`. Гость использовал штатный
`ssh.socket` и собственный loopback OpenLDAP `2.6.13+dfsg-0ubuntu0.26.04.1`.

- `passwd: files sss`, `shadow: files`, один POSIX LDAP-домен и непересекающиеся
  UID. Включены полные канонические имена, StartTLS с проверкой сертификата и
  явные `min_id` и `max_id`. Password cache выключен. Допускается обычный
  identity cache SSSD. Локальные профили `files` и `files systemd` сохранены.
- Debian 13 проверяет root-владельцев NSS responder и ConfigDB. В штатной
  Ubuntu unit SSSD запускается с UID/GID `sssd`, каталоги `pipes` и `db`
  доступны его группе, а `/etc/sssd/sssd.conf` остаётся у `root:sssd` с
  режимом `0640`. При admission проверяется точный системный владелец,
  защищённые каталоги без расширенных ACL, исполняемый NSS responder, его
  peer credentials и связь открытого FD с проверяемой ConfigDB. Копию
  ConfigDB читает проверенный `ldbsearch`. Проверена форма с явно
  сконфигурированными `services = nss,pam`, где сокетом владеет responder.
- На входе используются общая Authority, проверка области и канонической
  пары имя–UID. Аттестация загруженной ConfigDB выполняется на admission.
  OpenSSH 10.2 сохраняет подтверждение первичной парольной стадии в monitor
  соединения и потребляет его один раз. В mixed-профиле та же проверка
  связывает имя, UID, область, доказательство идентичности и generation.
  Ed25519 использует штатный ключ и проверяет область независимо.
- System PAM и SSH используют существующие локальную и SSSD-ветви. PAM
  account/session сохраняются. Ubuntu-хук `pam_cap` сохраняется после
  обеих успешных System-ветвей. FIC-owned Quality, History и faillock
  действуют локально. Штатный неограниченный foreign `pwquality` ожидаемо
  отклоняется при включении FIC Quality. Администратор тестового гостя
  выбрал FIC-owned профиль через `pam-auth-update` перед проверкой C2.
- SSH и System сохраняют общий MutationJournal, generation, runtime
  receipt и штатный порядок DISABLE. SSSD writers используют отдельный
  пакетный контракт I3. Он проверен на ранее квалифицированной ревизии
  SSSD `2.12.0-1ubuntu5.5` с `sssd-tools` из подписанного snapshot от
  9 октября 2026 и непропагируемыми точками публикации, как в Debian.
  Профиль Ubuntu I1 дополнен точным штатным manager PATH с `/snap/bin`.
  При shared mount отказ наступает до Prepared и записи конфигурации.

## Доступность каталога

| Условие | Локальные SSH/TTY | Доменный SSH password | Доменный SSH Ed25519 |
| --- | --- | --- | --- |
| LDAP и SSSD доступны | HOTP и TOTP | Штатный SSSD | Штатный ключ и SSSD account |
| LDAP остановлен, identity cache прогрет | SSH HOTP | Отказ | Успех со штатным cached identity и account |
| LDAP остановлен, запись удалена из cache | SSH HOTP | Требует доступного LDAP | Отказ ранее известному пользователю |
| SSSD остановлен | Пароль, Ed25519 и TTY с HOTP | Требует работающего SSSD | Отказ |

Restart SSSD с теми же входами сохранил `Applied` и generation. DISABLE
при остановленном LDAP восстановил штатный SSH и сохранил регистрацию.

## Матрица D01–D36

| ID | Проверка | Статус и доказательство |
| --- | --- | --- |
| D01 | Stock local/domain baseline | PASS. Реальные пароль и Ed25519 для обоих субъектов до MFA |
| D02 | Mixed admission | PASS. `Applied` с HOTP и TOTP |
| D03 | Локальный SSH password + TOTP | PASS |
| D04 | Локальный SSH password + HOTP | PASS |
| D05 | Локальный SSH Ed25519 + TOTP | PASS |
| D06 | Локальный SSH Ed25519 + HOTP | PASS |
| D07 | Доменный SSH password | PASS. Штатная парольная проверка SSSD |
| D08 | Доменный SSH Ed25519 | PASS. Ключ и штатные account/session |
| D09 | Domain без FIC MFA и enrollment | PASS. Нет регистрации и фактора, FIC отклонил создание регистрации и Grant для Domain |
| D10 | Классификация субъектов | PASS. Сеансы проверяют канонические имя и UID, только Local обращается к подтверждённому фактору |
| D11 | Неоднозначная или неподтверждённая идентичность | PASS. Пересечение локального UID с диапазоном отклонено до публикации, пользователь без доступной cached identity отклонён |
| D12 | Связь парольной и интерактивной стадий | PASS. Mixed password + HOTP/TOTP проходит через monitor binding из 12.1C. Неверный локальный пароль отклонён до второго фактора |
| D13 | SSH self-enrollment password | PASS. Отмена сохраняет Grant, успешный QR enrollment открывает сеанс в исходном соединении |
| D14 | SSH self-enrollment Ed25519 | PASS. Подтверждение и вход в исходном соединении |
| D15 | Локальный и доменный TTY | PASS. UID и пользовательский процесс на гостевом serial TTY |
| D16 | Privileged routes | PASS. `sudo`, `sudo-i`, `su`, `su-l` и `pkexec` с отдельным `pkttyagent` |
| D17 | LDAP недоступен при работающем SSSD | PASS. Локальный HOTP работает, доменный пароль отклонён |
| D18 | Прогретый identity cache | PASS. Доменный Ed25519 работает с действующим штатным SSSD account |
| D19 | Нет записи identity cache | PASS. Доменный Ed25519 отклонён после удаления кэша при остановленном LDAP |
| D20 | SSSD остановлен | PASS. Локальные SSH password/Ed25519 и TTY + HOTP прошли |
| D21 | Restart SSSD | PASS. Штатный restart сохраняет generation и `Applied` |
| D22 | Изменения SSSD writers | PASS. Apply/release `sssd_account_cache_expiration` на квалифицированном I3, штатный reapply сохраняет generation и восстанавливает SSH |
| D23 | Несовместимый профиль | PASS. Дополнительные NSS-источники и password cache отклонены до публикации. Смена диапазона UID требует DISABLE и нового ENABLE |
| D24 | PreauthRequired | PASS. Фактический tally, обе SSH-ветви, сброс и изменение `deny`, `fail_interval`, `unlock_time` |
| D25 | PreauthRequisite | PASS. Та же проверка, generation сохранена |
| D26 | Password Quality и History | PASS. Слабый пароль и повтор отклонены, штатная смена пароля работает с FIC-owned профилем |
| D27 | Локальная область PAM-политик | PASS. Доменная ошибка не меняет tally, доменные пароль и ключ сохраняют штатное поведение при действующих политиках |
| D28 | Штатная socket activation | PASS. `ssh.service` запустился от подключения через `ssh.socket`, сохранён verified SSH receipt |
| D29 | Reapply и generation | PASS. HOTP и TOTP с прежней generation |
| D30 | Restart и автоматическое восстановление после reboot | PASS. Новый boot ID, `Applied` без ручного reapply, прежние generation и запись, локальный HOTP и доменный SSH password |
| D31 | DISABLE с доступным LDAP | PASS. Байты исходных PAM и SSH, регистрации и обычные входы сохранены |
| D32 | DISABLE с недоступным LDAP | PASS. Возврат штатного SSH и сохранение регистрации |
| D33 | Глобальный FIDO | PASS. CTAP2 в TTY, отказ обоих локальных SSH-маршрутов, штатный доменный SSH password/Ed25519. С установленным polkit ожидаемый отказ ENABLE |
| D34 | Регрессии локального Ubuntu | PASS. `C-nss` с `files` и `files systemd`, отказ drift, SSH HOTP и DISABLE |
| D35 | Регрессия mixed Debian 13 | PASS. Нативный stage 9 `OPERATIONS` с opt-in workers, реальными PAM, SSSD и OpenSSH подтвердил оба Local и Domain SSH-маршрута, отказ replay, изменение UID, сбои каталога, reapply, restart и DISABLE |
| D36 | Сборки, упаковка и CI | PASS локально. Экспериментальная и обычная Ubuntu, штатные DEB Debian 13, проверки payload. [CI №489](https://github.com/RevoltStar/FIC/actions/runs/53101867273) прошёл на базе, локальный diff в GitHub Actions не запускался |

## Воспроизведение

Используется [runner Ubuntu](../../tests/integration/mfa-v2/system/ubuntu-2604/run.sh)
с read-only входами, отдельным QEMU overlay и `restrict=on`. Тестовый каталог
создаётся существующим [mixed fixture](../../tests/integration/mfa-v2/system/ssh-mixed/runner.py).
Собрать и разложить экспериментальные компоненты FIC с `umask 022`, подготовить
кэш Ubuntu DEB и минимальный cloud image `release-20261215`, затем вызвать
`bash tests/integration/mfa-v2/system/ubuntu-2604/run.sh IMAGE STAGE DEBS MODE LOG`.
Режимы `D-baseline`, `D-otp`, `D-enrollment`, `D-outages`, `D-pam`,
`D-privilege`, `D-reboot`, `D-fido`, `D-writers` и `D-boundary` проверяют независимые сценарии.
Для `D-fido` действуют переменные эмулятора и `usbip` из
[этапа 12.1C](ubuntu-2604-stage12-1c.md). Для `D-writers` используется
отдельный кэш с согласованным набором бинарных пакетов SSSD `2.12.0-1ubuntu5.5`.

Полные журналы и манифесты находятся в `/var/tmp/fic-121d/`. Для
`D-writers` в файлах `writer-package-uris` и `writer-tools-uris`
сохранены URI и SHA512 из подписанных индексов APT. Для cloud image,
экспериментального payload и семи штатных Debian DEB записаны SHA256.

| Нативный прогон | Журнал |
| --- | --- |
| Ubuntu baseline и OTP | `D-baseline-r4.log`, `D-otp-final.log` |
| Self-enrollment и несовместимый NSS | `D-enrollment-r2.log` |
| Недоступность каталога и изменение UID range | `D-outages-r2.log`, `D-boundary-r7.log` |
| Privileged routes, PAM-политики и reboot | `D-privilege-r4.log`, `D-pam-r3.log`, `D-reboot-r4.log` |
| Виртуальный FIDO и локальный NSS | `D-fido-r5.log`, `C-nss-final.log` |
| SSSD writers и refusal на shared publication parents | `D-writers-final.log`, `D-writers-r7.log` |
| Debian 13 stage 9 `OPERATIONS` | `debian-mixed-operations.log` |

Дополнительный прогон штатных Debian DEB в исходном XRDP-образе завершился
на `MfaDm`. В адаптированной headless-копии стенда штатные DEB подтвердили
четыре SSH-маршрута с доступным каталогом. При остановленном LDAP локальный
HOTP прошёл по паролю и ключу, доменный пароль отклонён, доменный ключ
прошёл с прогретым cache. После остановки SSSD прошёл локальный пароль с
HOTP. Внешний лимит QEMU TCG в 510 секунд прервал остальные пакетные
сценарии до DISABLE. Этот прогон сохраняется как частичное дополнительное
доказательство. Критерий D35 закрыт отдельным нативным `OPERATIONS`.
Журнал `debian-headless-final.log`, адаптация `debian-headless-fixture-final.diff`.

Целевые CTest дали 7 PASS на Ubuntu и 9 PASS на Debian 13. Проверены
PAM control-flow, lifecycle Authority, SSH dependency и verified activation,
SSH primary handoff, LoginEligibility, MutationJournal, SSSD input closure
и SSSD transaction. Два root-only
сценария PAM-топологии прошли в контейнере Debian. Проверки payload
пройдены для штатной Ubuntu и Debian 13. `path_layout_static_checks`,
`pam_packaging_static_checks` и запрет experimental MFA в release-сборке
прошли.

## Ограничения и следующий этап

Экспериментальный флаг остаётся OFF по умолчанию. Поддержаны только
квалифицированные NSS, POSIX LDAP, SSSD и Ubuntu SSH socket activation.
`authsucc` совместно с SSH MFA и FIDO совместно с установленным polkit
сохраняют существующие отказы. Физические ключи и графические маршруты
остаются за рамками этой приёмки. Для 12.1E следует брать эту матрицу
локальных и доменных входов как baseline и отдельно квалифицировать
графические маршруты по их штатным PAM-контрактам.
