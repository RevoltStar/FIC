# Приёмка local-only password policies

Матрица первоначальной реализации. Уточнения admission для внешних
провайдеров и последующий прогон описаны в [Foreign hardening](foreign-hardening.md).

| Платформа | Production build | Local History + Quality | Domain LDAP/SSSD | C2 transitions | Release |
|---|---|---|---|---|---|
| Debian 13 | PASS, семь production DEB | PASS, реальные passwd и PAM login | PASS, реальный SSSD и StartTLS bind | PASS, production coordinator | PASS, DISABLE и штатный DEB remove/purge в Debian 13 VM |
| Debian 12 | PASS, daemon/CLI и native driver | PASS, включая remember=7 и enforce_for_root | PASS, native passwd и StartTLS bind | PASS, оба варианта History | DISABLE PASS |
| Ubuntu 24.04 | PASS, daemon/CLI и native driver | PASS | PASS, native passwd и StartTLS bind | PASS, оба варианта History | DISABLE PASS |
| Ubuntu 26.04 | PASS, daemon/CLI и native driver | PASS | PASS, native passwd и StartTLS bind | PASS, оба варианта History | DISABLE PASS |
| ALT p11 | Target-profile regression 3/3 | Штатный local-only stack подтверждён в ALT p11 контейнере | NOT_TESTED | ALT topology прежняя | History regression PASS |

Debian 13 Podman проверен с production wiring driver, собранным на Ubuntu
для target profile Debian 13 и проверенным на ABI в контейнере. Реальные
PAM/SSSD пакеты, passwd и LDAP работали внутри изолированных контейнеров.
В сценарии transitions локальная и доменная смена пароля проверяются
в одном окружении после Initial → Consumer, Consumer → Initial и
перехода с History на Quality-only. Для каждого сценария отдельно
удалены контейнеры, network и volume.
Это не тест установки production DEB или systemd lifecycle.
[Debian 13 evidence](evidence/debian13/)

Debian 12 driver собран в Debian 12. Оба канонических History slot
прошли штатное переключение с `remember=7` и `enforce_for_root`.
[Debian 12 evidence](evidence/debian12/)

На ALT p11 подтверждено размещение `pam_passwdqc` и `pam_tcb`
в stock `system-auth-local-only` и наличие `control`. C2 hooks для
ALT не менялись. Domain password change на ALT этим прогоном не проверялась.
[ALT evidence](evidence/alt-p11/)

Ubuntu 24.04 wiring driver собран в Ubuntu 24.04. Пройдены все шесть
сценариев с реальными PAM, SSSD и LDAP. Штатный ForeignQuality stack
после DISABLE совпал с исходным. [Ubuntu 24.04 evidence](evidence/ubuntu2404/).

Ubuntu 26.04 wiring driver собран в Ubuntu 26.04. Пройдены все шесть
сценариев. SSSD 2.12 в контейнере без systemd требует каталога
`/run/sssd` для PID-файла. Оснастка создаёт каталог и запускает monitor
через detached exec. [Ubuntu 26.04 evidence](evidence/ubuntu2604/).

Пять целевых CTest прошли отдельно в каждом из Debian 12, Ubuntu 24.04
и Ubuntu 26.04. Каталоги evidence содержат их вывод и SHA256 daemon/CLI.

Отдельная одноразовая QEMU/KVM VM с Debian 13.8 подтвердила штатный
install, работу установленного daemon через `fic-cli`, enable, reapply,
disable, повторный enable и active remove/purge. После remove сохранены
journal и witness, после purge оба удалены. Stock Quality сохранён
побайтно. [Протокол VM](evidence/debian13/vm-package-lifecycle.txt)
и [cleanup](evidence/debian13/vm-cleanup.txt).
