package sqldb_test

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/broker/internal/sqldb"
)

func TestRDSRoots(t *testing.T) {
	raw := sqldb.RDSRoots
	count := 0
	for len(bytes.TrimSpace(raw)) != 0 {
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" {
			t.Fatal("invalid CA bundle")
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !c.IsCA || c.CheckSignatureFrom(c) != nil || !strings.HasPrefix(c.Subject.CommonName, "Amazon RDS ") {
			t.Fatal("unexpected certificate", err)
		}
		raw = rest
		count++
	}
	if count == 0 {
		t.Fatal("empty bundle")
	}
}
