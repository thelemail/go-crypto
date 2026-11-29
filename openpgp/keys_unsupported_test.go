package openpgp

import (
	"bytes"
	"io"
	"os"
	"testing"
	"time"

	"github.com/thelemail/go-crypto/openpgp/armor"
	"github.com/thelemail/go-crypto/openpgp/packet"
)

var unsupportedSubkeyCerts = []struct {
	name    string
	secret  bool
	subkeys int
	skipped packet.PublicKeyAlgorithm
}{
	{"v6-after", true, 3, packet.PubKeyAlgoMlkem1024X448},
	{"v6-first", true, 1, packet.PubKeyAlgoMlkem1024X448},
	{"v6-revoked", false, 3, packet.PubKeyAlgoMlkem1024X448},
	{"v4-after", true, 3, packet.PubKeyAlgoX448},
	{"v4-first", true, 1, packet.PubKeyAlgoX448},
}

func readUnsupportedFixture(t *testing.T, name string) EntityList {
	t.Helper()
	f, err := os.Open("test_data/unsupported/" + name + ".asc")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	el, err := ReadArmoredKeyRing(f)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return el
}

func TestReadKeyRingSkipsUnsupportedSubkey(t *testing.T) {
	for _, tc := range unsupportedSubkeyCerts {
		t.Run(tc.name, func(t *testing.T) {
			el := readUnsupportedFixture(t, tc.name+"-pub")
			if len(el) != 1 {
				t.Fatalf("entities = %d, want 1", len(el))
			}
			e := el[0]
			if len(e.Subkeys) != tc.subkeys {
				t.Fatalf("subkeys = %d, want %d", len(e.Subkeys), tc.subkeys)
			}
			for _, sub := range e.Subkeys {
				if sub.PublicKey.PubKeyAlgo == tc.skipped {
					t.Fatalf("unsupported subkey %x was kept", sub.PublicKey.Fingerprint)
				}
				if len(sub.Revocations) != 0 {
					t.Fatalf("subkey %x picked up a revocation", sub.PublicKey.Fingerprint)
				}
				if err := e.PrimaryKey.VerifyKeySignature(sub.PublicKey, sub.Sig); err != nil {
					t.Fatalf("binding of %x: %v", sub.PublicKey.Fingerprint, err)
				}
			}
			now := time.Now()
			enc, ok := e.EncryptionKey(now)
			if !ok {
				t.Fatal("no encryption key")
			}
			if a := enc.PublicKey.PubKeyAlgo; a != packet.PubKeyAlgoX25519 && a != packet.PubKeyAlgoECDH {
				t.Fatalf("encryption key algo %d", a)
			}
			if sign, ok := e.SigningKey(now); ok && sign.PublicKey.PubKeyAlgo == tc.skipped {
				t.Fatal("signing key is the unsupported subkey")
			}
		})
	}
}

func TestEncryptToCertWithUnsupportedSubkey(t *testing.T) {
	for _, tc := range unsupportedSubkeyCerts {
		if !tc.secret {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			pub := readUnsupportedFixture(t, tc.name+"-pub")
			sec := readUnsupportedFixture(t, tc.name+"-sec")
			if len(sec) != 1 || len(sec[0].Subkeys) != tc.subkeys || sec[0].PrivateKey == nil {
				t.Fatal("secret key did not parse to the supported subkeys")
			}
			var buf bytes.Buffer
			w, err := Encrypt(&buf, pub, nil, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write([]byte("hello")); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			md, err := ReadMessage(&buf, sec, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(md.UnverifiedBody)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != "hello" {
				t.Fatalf("got %q", got)
			}
		})
	}
}

func TestReadKeyRingSkipsUnsupportedPrimary(t *testing.T) {
	var ring bytes.Buffer
	for _, name := range []string{"v6-mldsa87-primary-pub", "v6-after-pub", "v6-mldsa87-primary-pub"} {
		f, err := os.Open("test_data/unsupported/" + name + ".asc")
		if err != nil {
			t.Fatal(err)
		}
		block, err := armor.Decode(f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(&ring, block.Body); err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	el, err := ReadKeyRing(bytes.NewReader(ring.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if len(el) != 1 || len(el[0].Subkeys) != 3 {
		t.Fatalf("entities = %d, want the one supported certificate", len(el))
	}

	f, err := os.Open("test_data/unsupported/v6-mldsa87-primary-pub.asc")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if el, err := ReadArmoredKeyRing(f); err == nil || len(el) != 0 {
		t.Fatalf("unsupported primary: got %d entities, err %v", len(el), err)
	}
}
