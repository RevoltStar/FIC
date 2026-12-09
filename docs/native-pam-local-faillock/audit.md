# Аудит Authentication Lockout local-only

Production snapshot `f89596b1066d9055dca070a643d85449abdd487e`.
Исходный архив исследования сверялся по SHA-256
`188e6142b34824191580c814f06c6cefa688b51cd88c1fac20c00cb9553160a2`.
Принят вариант B из production ТЗ.

| Компонент | Проверка и граница |
|---|---|
| Renderer, parser и maintenance | Каноническое тело используется для публикации, проверки точного active тела и journal-bound освобождения. Для каждого активного role есть deterministic regression удаления флага. Neutral и marker v1 сохранены |
| Verifier | Existing inventory проверяет provider, полный набор ролей, trust и допустимый `conf=`. Внешний scope проверяется для всех invocation, параметры используют тот же gate. Сложные внешние local gates дополнительно не принимаются |
| Rule G / C2 | Password Quality и History сохраняют текущий контракт. Lockout proof использует отдельные признаки scoped skip, результата credential provider и accounting |
| Symbolic MFA | Известный NonLocal участвует в управлении стеком через return status. Scoped skip не считается локальной проверкой или tally mutation. `Unknown` сохраняет консервативную модель. Новые evidence bits участвуют в дедупликации |
| System MFA, SSH, Unlock | Dedicated SSH preauth сохраняет свой control, exact slot consumers проверяют scoped argv. Native system MFA проверен с local и LDAP. Staged SSH и privileged unlock оцениваются отдельно по целевым тестам |
| Journal и release | Формат и жизненный цикл сохранены. Production driver проверяет один MutationId через переключение стратегий и точный release. Foreign admission не привязывает чужой PAM profile к journal |
| ALT p11 | Сохраняются native control, TCB placement и две стратегии. Domain runtime за пределами данной проверки |

Debian 13 Podman использует штатные PAM-модули, OpenLDAP и SSSD
с StartTLS. Production integration осуществляется через
`fic-pam-c2-wiring-driver lockout-activate`,
`lockout-deny` и `rollback enable_authentication_lockout`.
Драйвер вызывает штатные classes и `pam-auth-update`. Test probe
фиксирует результат auth/account и число valid tally records. В
результатах сохраняются SHA-256 файлов tally для проверки
неизменности, без содержимого credentials. Пустой файл, который может
создать утилита наблюдения, не считается учтённой попыткой.

[Результаты и ограничения по платформам](acceptance-matrix.md).
