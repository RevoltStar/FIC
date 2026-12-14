// Test harness only. Run inside a disposable guest with loopback only.
package main

import (
	"crypto/rand"
	"io"
	"os"
	"time"

	vf "github.com/bulwarkid/virtual-fido"
	fc "github.com/bulwarkid/virtual-fido/fido_client"
	"github.com/bulwarkid/virtual-fido/identities"
)

type vault string

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func (v vault) ApproveClientAction(fc.ClientAction, fc.ClientActionRequestParams) bool {
	if os.Args[2] == "delay" {
		time.Sleep(3 * time.Second)
		return true
	}
	return os.Args[2] == "y"
}
func (v vault) SaveData(data []byte) { check(os.WriteFile(string(v), data, 0600)) }
func (v vault) RetrieveData() []byte {
	data, err := os.ReadFile(string(v))
	if os.IsNotExist(err) {
		return nil
	}
	check(err)
	return data
}
func (v vault) Passphrase() string { return string(v) }

func main() {
	vf.SetLogOutput(io.Discard)
	v := vault(os.Args[1])
	// U2F registration alone does not cause DefaultFIDOClient to save its vault.
	var sealing [32]byte
	file := string(v) + ".seal"
	data, err := os.ReadFile(file)
	if os.IsNotExist(err) {
		_, err = rand.Read(sealing[:])
		check(err)
		check(os.WriteFile(file, sealing[:], 0600))
	} else {
		check(err)
		if len(data) != len(sealing) {
			panic("invalid test fixture")
		}
		copy(sealing[:], data)
	}
	key, err := identities.CreateCAPrivateKey()
	check(err)
	ca, err := identities.CreateSelfSignedCA(key)
	check(err)
	vf.Start(fc.NewDefaultClient(ca, key, sealing, false, v, v))
}
