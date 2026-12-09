# Authentication Lockout local-only

На Debian 12/13 и Ubuntu 24.04/26.04 область блокировки задаётся штатным
`local_users_only` в аргументах каждого действующего FIC-owned
`pam_faillock`. `PreauthRequisite` и `PreauthRequired` используют
preauth, authfail и account. `Authsucc` использует authfail и authsucc.
Тела нейтральных slots и границы MutationId не меняются.

Linux-PAM сначала разрешает пользователя через NSS, затем проверяет
имя в локальном `/etc/passwd`. Для известного NonLocal пользователя
успех вызова scoped faillock не свидетельствует об аутентификации,
проверке блокировки или изменении tally. FIC не очищает старые tally.
Это доказано для принятой маршрутизации `pam_unix` и SSSD LDAP.
ALT p11 сохраняет native local-only placement с `pam_tcb`.

Для Foreign faillock при apply и reapply проверяются effective auth
stacks служб платформы. Если обнаружены `pam_sss`, `pam_winbind`,
`pam_ldap` или `pam_krb5`, требуется доказать effective
`local_users_only` для каждого вызова. Допускается штатный файл или
argv. Существующий контракт `conf=` ограничивает путь конфигурации.
Ошибки разбора effective auth stack исключают положительный proof.
Проверка выполняется также перед записью параметров. Scope сторонних
профилей сохраняется, допуск не приобретает их ownership.

Вариант с argv выбран, чтобы изменение области действия не затрагивало
другие вызовы, читающие общий `faillock.conf`. Управление `deny` и
остальными параметрами использует существующий writer. System MFA,
staged SSH и privileged unlock сохраняют прежние правила факторов.
