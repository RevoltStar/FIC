# Этап 9: исходный UID в OpenSSH Ed25519 → PAM

> Историческое исследование штатного интерфейса. Последующий
> [архитектурный контракт](ssh-mixed-contract-review.md) исключил
> требование получать исходный UID и утвердил доказательство
> разделения локальной и доменной областей.

## Что проверено

На фактическом Debian 13 образе запрошены версии через `dpkg-query`:
`openssh-client` и `openssh-server` — `1:10.0p1-7+deb13u4`, `libpam0g`
— `1.7.0-5`. Исходник OpenSSH этой же версии получен через
`apt-get source openssh=1:10.0p1-7+deb13u4` с проверенной APT-метаинформацией
в отдельном Debian-контейнере. Смотрелся распакованный исходник с
применённой Debian quilt series, а не только upstream tag:
[Debian source](https://sources.debian.org/src/openssh/1:10.0p1-7%2Bdeb13u4/),
[downstream patches](https://sources.debian.org/patches/openssh/1:10.0p1-7%2Bdeb13u4/).
PAM-правка `pam avoid unknown host.patch` ограничивает установку
`PAM_RHOST`, но не добавляет item, переменную или вызов с исходным UID.
В других применённых изменениях такого handoff нет.

## Что существует в каждой фазе

| Момент | Доверенный факт и его область |
|---|---|
| Первый SSH userauth | `auth2.c` получает `authctxt->pw` через `mm_getpwnamallow`. Привилегированный монитор хранит результат в `monitor.c` (около 850) и передаёт `pw_uid`/GID по внутреннему monitor IPC (около 883). Это часть OpenSSH, не PAM. |
| Проверка Ed25519 | OpenSSH проверяет разрешённость ключа и подпись против своего auth context. При частичном успехе `auth2_update_session_info` сохраняет метод и ключ; удерживаемый UID в эту запись не входит. |
| `pam_start` / PAM auth | В `auth-pam.c` (около 710–794) стартовый пользователь — имя. Backend устанавливает PAM service, имя, RHOST/TTY и данные подключения; `SSH_AUTH_INFO_0` берётся из session_info. Там нет исходного UID. Для password FIC может связать первого PAM-провайдера, наблюдаемую пару UID/имя и authority со вторым PAM-проходом. Это не чтение скрытого `authctxt->pw`. У Ed25519 первой стадии PAM auth FIC нет. |
| PAM account, setcred и session | Штатные вызовы остаются на PAM handle приложения, нового UID item не появляется. `ExposeAuthInfo` / `SSH_USER_AUTH` относится к уже открытой сессии. В Linux audit число в записи открытия сессии (`audit-linux.c`, около 100) появляется после требуемого FIC gate и не решает привязку. |
| FIC selector / factor | Проверяется тип primary evidence и имя; UID selector получает отдельным NSS lookup уже во второй стадии. Двусторонняя проверка и повтор при решении защищают согласованность этой текущей записи, но не превращают её в UID из первого lookup OpenSSH. |

Источники: [OpenSSH auth-pam.c](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/auth-pam.c),
[auth2.c](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/auth2.c),
[monitor.c](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/monitor.c),
[audit-linux.c](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/audit-linux.c).

У стандартных Linux-PAM items нет исходного UID целевого passwd record.
`PAM_USER` и `PAM_RUSER` — имена; `PAM_AUTHTOK` — парольный токен,
не свидетельство Ed25519. `pam_set_data/get_data` хранят данные, которые
кто-то явно записал в конкретный handle; из внутреннего authctxt они
их не извлекают. PAM как механизм допускает договорённость с приложением,
но штатный backend OpenSSH такой договорённости не реализует. Лишь
изменением повторного NSS lookup в FIC этот разрыв не устранить.
См. [Linux-PAM items](https://github.com/linux-pam/linux-pam/blob/v1.7.0/libpam/pam_item.c)
и [module data](https://github.com/linux-pam/linux-pam/blob/v1.7.0/libpam/pam_data.c).

## SSSD: источник данных ≠ тождественность во времени

Проверенные один домен, FQ name, `min_id/max_id`, отсутствие пересечения
с локальными именами/UID, защищённый responder с его `config.ldb` и
сходящиеся lookup по имени и UID достаточны для доказательства области
*наблюдаемой пары*. Доверенный кэш не ухудшает это свойство.
Ни тот же процесс, ни тот же хеш конфигурации не фиксируют историческое
значение записи пользователя: refresh или административное изменение
может заменить mapping при неизменном namespace. Даже два последующих
совпадения не исключают промежуточное изменение. `NO_CACHE` не является
аттестацией обращения к LDAP; прямой живой LDAP ответ устанавливал бы
только текущую запись, не UID, который уже удерживает OpenSSH.

Диапазон из одного UID лишь ограничивает допустимые UID и основной GID.
Вывод о равенстве из одного элемента был бы допустим, если независимо
доказано, что оба lookup всегда находились в этом единственном
пространстве, отсекаются исторические кэш/override и задана единственная
каноническая цель на всю транзакцию. Штатный range сам не устанавливает
эти условия и не закрепляет соответствие имени. `sss_override` меняет
имя/UID в domain cache; это не транзакционная блокировка, и памяти
NSS может понадобиться обновление после удаления override.
См. [sssd.conf](https://manpages.debian.org/trixie/sssd-common/sssd.conf.5.en.html)
и [sss_override](https://manpages.debian.org/trixie/sssd-tools/sss_override.8.en.html).

## Альтернативы и решение

| Вариант | Чего не хватает / что меняет |
|---|---|
| Повторный NSS, SSSD, даже свежий LDAP | Снимок текущей записи, не предыдущий штатный UID. Не подходит. |
| `AuthorizedKeysCommand %U` | Действительно получает удерживаемый UID в lookup ключа. Команда не обязательна при совпадении `AuthorizedKeysFile`, может запускаться при неподписанной проверке допустимости, и её вывод не попадает в PAM как подтверждение завершённого primary. Привязка помощника к успешно подписанному обмену была бы новой подсистемой. |
| Исключительно root-controlled ключи в `AuthorizedKeysFile` с `%U` | Потенциально возможная новая модель key ownership без патча, если все пути, CA и команды исключены из обхода, ключи однозначно принадлежат UID, а PAM доверенно проверяет то же владение. Требует нового контракта provisioning и инвариантов; существующий mixed профиль так не устроен. |
| Аудит или проверка UID после открытия session | Может диагностировать, но не закрывает допуск/выдачу материала до сессии. |
| Аттестация `authctxt->pw->pw_uid` из OpenSSH | Прямая привязка возможна у приложения, но требует новой поддерживаемой интеграции/пакета; исключена текущим заданием. |
| Разрешить только mixed password или принять contemporaneous identity | Меняет согласованные доступные SSH маршруты либо ослабляет гарантию. Не применялось без отдельного решения. |

См. [Debian sshd_config](https://manpages.debian.org/trixie/openssh-server/sshd_config.5.en.html#AuthorizedKeysCommand)
и [OpenSSH auth2-pubkey.c](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/auth2-pubkey.c).

В пределах текущей задачи штатного механизма достаточной привязки не
найдено; поэтому не демонстрируем отдельный lookup как нативное
доказательство исходного UID. Заранее подтверждённое нативное доказательство
SSSD-области и работа штатного SSH не считаются приёмкой mixed MFA v2.
Early fail-closed до публикации и типизированный запрет mixed-владельца
в MutationJournal сохраняются. Рабочие локальные цепочки не изменены.
