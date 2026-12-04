# SSH MFA release predecessor timestamp fix

### Current base

* branch `main`; исходный commit `43b985a96339ec81e794d14ac6403cef463ee0eb`.
* Отдельная локальная правка; push заданием запрещён.

### Current task / accepted contract

Исправлена зависимость `abortSshMfaReleaseNoEffect()` от смены секунды.
`beginSshMfaRelease()` через `persistRecordChange()` обновляет `updatedAtEpoch`,
а прежнее сравнение с реконструированным predecessor сохраняло старое время.
Production caller в `SshMfaPolicy.cpp` использует abort только после no-effect
proof неустановленной SSH-записи; ложный отказ оставлял PreparingRelease.

Перед прежним сравнением нормализуется только ожидаемый `updatedAtEpoch`.
ID, policy/resource/backend, immutable ownership, created timestamp, фаза,
ошибки и запрет abort после публикации проверяются прежними правилами.
Общая сериализация, schema, persistence/durability и MFA-архитектура не менялись.

### Completed / changed areas

* `fic/src/rollback/MutationJournal.cpp`: одна нормализация audit timestamp.
* `tests/fic/rollback/MutationJournalTests.cpp`: timestamps 1/1 и 1/2 через
  private durable fixture + reload; без sleep/clock seam. До fix случай 1/2
  детерминированно падал с исходной provenance error; 1/1 проходил.
* Негативные проверки 13 изменённых полей predecessor; документ после abort
  равен исходному во всех полях, кроме updated timestamp целевой записи.
  Reload сохраняет Applied ownership; последующий normal release/uninstall
  проходит. Проверены pre-install failure и post-rename durability poisoning.

### Validation

* Собраны `fic`, `mutation_journal_tests`, `rollback_executor_tests`,
  `ssh_apply_rollback_tests`, `ssh_mfa_dependency_tests`, `pam_mfa_coordinator_tests`
  в `build-check` (профиль debian-13), `-j2`.
* Полный `mutation_journal_tests` PASS; `--repeat until-fail:10` PASS 10 раз.
* Связанная CTest группа 5/5 PASS: SSH static, rollback executor, SSH apply/rollback,
  SSH MFA dependency, PAM MFA coordinator. Fixtures запускались с `umask 022`.
* `git diff --check` PASS. Sandbox не препятствовал этим целевым проверкам.
* GUI E2E, native PAM/SSH apply и матрица пяти платформ в этой задаче не запускались.
  PAM/SSH рабочей ОС и тестовой VM не менялись.

### Remaining

Текущий timestamp-дефект закрыт. Privileged unlock bridge не менялся; его
исторический отчёт/evidence: `docs/native-mfa-d13/privileged-unlock/README.md`.
`mfa_required` остаётся скрытой до Grace B и remaining alternative-route gates;
это отдельная работа. Старое упоминание journal failure в native отчёте —
результат предыдущего снимка, а не текущий результат `mutation_journal_tests`.
