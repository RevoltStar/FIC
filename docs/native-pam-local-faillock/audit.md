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

## Follow-up F1–F3

База `a5f677f7c2ec3845817109c54d7123f29e96d3bc`, исправления и тесты
`f311e0aa75dac7573ae905295943ced3a876ba5c`.

- **F1.** В изученных Linux-PAM 1.5.2, 1.5.3 и 1.7.0 аргумент `file=`
  заменяет источник проверки `/etc/passwd`. Для вызова без аргументов
  `PAM_SUCCESS` подтверждает присутствие имени, а `PAM_PERM_DENIED`
  подтверждает его отсутствие. Ошибка чтения файла или недопустимое имя
  дают `PAM_SERVICE_ERR`. Ошибки получения имени и памяти не доказывают
  отсутствие имени. Теперь все группы используют только два
  доказательных результата от classifier без argv. Остальные результаты
  участвуют в PAM control flow и сохраняют ранее доказанный subject.
  `Unknown` остаётся релевантным для проверки Lockout.
  [Debian 12](https://manpages.debian.org/bookworm/libpam-modules/pam_localuser.8.en.html),
  [Debian 13](https://manpages.debian.org/trixie/libpam-runtime/pam_localuser.8.en.html),
  [Ubuntu 24.04](https://man.freebsd.org/cgi/man.cgi?manpath=Ubuntu+24.04+noble&query=pam_localuser&sektion=8),
  [Linux-PAM](https://man7.org/linux/man-pages/man8/pam_localuser.8.html).
- **F1, граница доказательства.** На детерминированной fixture с ALT-style local/SSSD
  routing базовый анализатор и полный `PamCapabilityVerifier` возвращали
  effective для classifier с альтернативным passwd. Контроль с
  analyzer из базового HEAD повторил этот ложный положительный результат.
  Исправленный verifier отклоняет изменения auth и account classifier,
  а штатная topology и неподтверждённый поздний classifier проходят.
  Runtime bypass на реальной системе не исследовался.
- **F2.** Самостоятельный System MFA verifier выводит стратегию из auth
  graph и сам строит account stack. Отсутствие вызовов в нейтральной
  и Authsucc topology ранее проверялось подсчётом только canonical
  rules. Совместный Lockout scope проверял reachability при preauth и
  верхний уровень account при Authsucc. Теперь оба entrypoint используют
  общий proof по effective graph. Для preauth нужны ровно один вызов и
  его точная canonical grammar, затем проверяется reachability. Для
  Authsucc и neutral число вызовов равно нулю. Сохранены существующие
  исключения standalone verifier для KDE/XFCE.
- **F2, контроль.** Возврат прежнего условия в копии production proof
  приводит к падению regression test для лишнего вызова при preauth.
  Отдельное возвращение прежнего подсчёта для Authsucc/neutral приводит к
  падению проверки отсутствия вызова. Это детерминированные проверки
  account graph без изменения живого PAM.
- **F3.** Managed History fixture использует `passwd` с include,
  `common-password` с Quality producer, `requisite pam_pwhistory
  use_authtok` и `pam_unix use_authtok`, а также локальный auth scope.
  Проверяются независимые journal IDs для `remember` и
  `enforce_for_root`. Для отрицательных проверок сохранено действующее
  policy value, а diagnostics подтверждают семантический конфликт
  `remember` и duplicate argv. Проверки неизменности конфигурации,
  отсутствия записей и существующие проверки rollback сохранены.

[Новые результаты](evidence/follow-up/).
