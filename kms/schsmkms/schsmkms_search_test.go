package schsmkms

import (
	"testing"

	openapi "github.com/CardContact/sc-hsm-cloud-service-go-client"
)

func TestParseKeyFilterEmpty(t *testing.T) {
	f, err := parseKeyFilter("")
	if err != nil {
		t.Fatal(err)
	}
	if f != nil {
		t.Fatalf("expected nil filter, got %v", f)
	}
}

func TestKeyMatches(t *testing.T) {
	domain := "0123456789012345678901234567890123456789012345678901234567890123"
	key := openapi.Key{
		Id:         "0102030405060708090102030405060708090102",
		Label:      "my-key",
		Type:       openapi.KEYTYPE_EC,
		Size:       256,
		KeyDomain:  &domain,
		Algorithms: []openapi.KeyAlgorithm{"ECDSA"},
		Hsms:       []string{"hsm-1"},
	}

	filter, err := parseKeyFilter("schsmkms:label=my-key;type=EC;size=256")
	if err != nil {
		t.Fatal(err)
	}
	if !keyMatches(key, filter) {
		t.Fatal("expected match")
	}

	filter, err = parseKeyFilter("id=other")
	if err != nil {
		t.Fatal(err)
	}
	if keyMatches(key, filter) {
		t.Fatal("expected miss on id")
	}

	filter, err = parseKeyFilter("algorithm=ECDSA;hsm=hsm-1;keyDomain=0123456789012345678901234567890123456789012345678901234567890123")
	if err != nil {
		t.Fatal(err)
	}
	if !keyMatches(key, filter) {
		t.Fatal("expected match on algorithm/hsm/domain")
	}
}
