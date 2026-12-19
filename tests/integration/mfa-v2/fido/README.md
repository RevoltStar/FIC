# Воспроизведение виртуальных испытаний

Используется одноразовая Debian 13 amd64 без сетевых адаптеров, общих
каталогов, проброса USB и данных пользователя. Собирать можно в отдельном
Debian 13 контейнере. Нужны штатные зависимости тестов, libfido2-dev, Go
и git. В госте нужны libfido2-1, libcrypto, usbip, fido2-tools, загруженные
vhci_hcd, hid_generic, usbhid и поднятый loopback. Воспроизводилось на QEMU
TCG с двумя vCPU, 1 GiB RAM и отдельным ext4-диском на /mnt.

Сборка из корня FIC в Bash на чистой копии. Драйвер не входит в CMake install.

```bash
set -e
cmake -S . -B build -DFIC_TARGET_PLATFORM=debian-13
cmake --build build -j4 --target fic-core
p=fic/src/modules/identity_access/pam
i=$PWD/tests/integration/mfa-v2/fido
out=$(mktemp -d)
g++ -std=c++17 -I fic/src -I fic-common/fic-core/include \
  "$i/fido_driver.cpp" "$p"/Mfa{Fido,SubjectStore,SubjectCodec}.cpp \
  build/fic-common/fic-core/libfic-core.a -lfido2 -lcrypto -lpthread -o "$out/probe"
git clone https://github.com/bulwarkid/virtual-fido "$out/vf"
cd "$out/vf"
git checkout --detach 512d8a3fef0e073171a7ef3261f300e8a5e48694
export CGO_ENABLED=0
git apply --unidiff-zero "$i/usbip-stream.patch"
go test ./ctap ./u2f ./ctap_hid ./usb
sed -i 's/data := crypto.Open(server.client.SealingEncryptionKey(), box)/data, err := crypto.Decrypt(server.client.SealingEncryptionKey(), box.Data, box.IV); if err != nil {return nil, err}/' u2f/u2f.go
go build -o "$out/dual" "$i/virtual.go"
sed -i 's/CapabilitiesFlags:  ctapHIDCapabilityCBOR/CapabilitiesFlags:  0/' ctap_hid/channel.go
sed -i 's/":3240"/":3241"/' usbip/usbip_server.go
go build -o "$out/legacy" "$i/virtual.go"
```

Патч транспорта читает USB/IP payload целиком из TCP-потока и возвращает
эмулятор в приём новых соединений после закрытия импорта. Одиночный
`Read` допускал короткое чтение и сдвиг границы следующего кадра, а EOF
мог оставлять эмулятор в цикле чтения завершённого соединения.

Правка U2F в локальной копии эмулятора возвращает ошибку расшифровки
чужого handle вместо panic. Для второго бинарника отключается объявление
CBOR и меняется порт. Алгоритмы и подписи остаются у эмулятора.
`virtual.go` даёт каждому тестовому устройству собственный случайный ключ
для U2F, сохраняет его отдельно от CTAP2 vault и задаёт ответ на запрос
касания. Тестовые файлы не обеспечивают аппаратной секретности.

Скопировать только `probe`, `dual`, `legacy` из $out и `guest.sh` в корень
образа. Внутри VM от root с пустым отдельным ext4 на /mnt выполнить
`sh /guest.sh seed`, штатно перезагрузить гостя, смонтировать тот же диск
на /mnt и выполнить `sh /guest.sh boot`. Хранилище, receipts, тестовый
passwd и lock отделены от vault и .seal. Не переносить файлы на другой
носитель между загрузками. Все процессы короткоживущие, последние
отключения прерывают обмен. После прогона уничтожить одноразовую VM.

Сценарий предполагает свободные порты vhci 0 и 1. Для команд usbip
нужна версия с --tcp-port. Устройства не должны быть видны вне гостя.
Во время отладки не публиковать FIDO_DEBUG и журналы эмулятора.
