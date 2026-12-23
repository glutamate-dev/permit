package sqldb_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/glutamate-dev/permit/internal/broker/internal/sqldb"
	"github.com/glutamate-dev/permit/internal/database"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

// Exercise the real driver and TLS over an in-memory pipe. This fixture
// accepts only the expected setup, a single simple query, and rollback.
type pipeDialer struct{ net.Conn }

func (d pipeDialer) Dial(string, string) (net.Conn, error) { return d.Conn, nil }

func (d pipeDialer) DialTimeout(string, string, time.Duration) (net.Conn, error) { return d.Conn, nil }

func warehouseFixture(conn net.Conn, cert tls.Certificate, count int, value string) error {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	read := func(tag byte) (string, error) {
		var n uint32
		if tag != 0 {
			var got [1]byte
			if _, err := io.ReadFull(conn, got[:]); err != nil || got[0] != tag {
				return "", fmt.Errorf("expected %c, got %q: %v", tag, got, err)
			}
		}
		if err := binary.Read(conn, binary.BigEndian, &n); err != nil || n < 4 || n > 8192 {
			return "", fmt.Errorf("invalid length %d: %v", n, err)
		}
		data := make([]byte, n-4)
		_, err := io.ReadFull(conn, data)
		return string(data), err
	}
	send := func(tag byte, data string) error {
		msg := binary.BigEndian.AppendUint32([]byte{tag}, uint32(len(data)+4))
		_, err := conn.Write(append(msg, data...))
		return err
	}
	if v, err := read(0); err != nil || v != "\x04\xd2\x16\x2f" {
		return errors.New("expected SSL negotiation")
	}
	if _, err := conn.Write([]byte("S")); err != nil {
		return err
	}
	conn = tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}})
	start, err := read(0)
	if err != nil || !strings.Contains(start, "database\x00analytics\x00") || !strings.Contains(start, "user\x00IAM:analyst\x00") {
		return fmt.Errorf("invalid startup: %v", err)
	}
	if err = send('R', "\x00\x00\x00\x03"); err != nil {
		return err
	}
	if pass, err := read('p'); err != nil || pass != "fixture\x00" {
		return errors.New("expected temporary credential")
	}
	if err = send('R', "\x00\x00\x00\x00"); err != nil {
		return err
	}
	if err = send('Z', "I"); err != nil {
		return err
	}
	for _, step := range [][3]string{
		{"SET statement_timeout TO 30000", "SET", "I"},
		{"SET search_path TO pg_catalog", "SET", "I"},
		{"BEGIN READ ONLY", "BEGIN", "T"},
		{`SELECT "amount" FROM "reports"."orders" LIMIT 101`, "SELECT", "T"},
		{"ROLLBACK", "ROLLBACK", "I"},
	} {
		q, err := read('Q')
		if err != nil || q != step[0]+"\x00" {
			return fmt.Errorf("expected %q, got %q: %v", step[0], q, err)
		}
		if step[1] == "SELECT" {
			if count < 0 {
				if err = send('E', "SERROR\x00C42501\x00Mprivate server detail\x00\x00"); err != nil {
					return err
				}
				if err = send('Z', "E"); err != nil {
					return err
				}
				continue
			}
			// One text column (OID 25), text format.
			desc := "\x00\x01amount\x00" + strings.Repeat("\x00", 9) + "\x19" + strings.Repeat("\xff", 6) + "\x00\x00"
			if err = send('T', desc); err != nil {
				return err
			}
			for i := 0; i < count; i++ {
				row := "\x00\x01" + string(binary.BigEndian.AppendUint32(nil, uint32(len(value)))) + value
				if i == 1 {
					row = "\x00\x01\xff\xff\xff\xff"
				}
				if err = send('D', row); err != nil {
					return err
				}
			}
		}
		if err = send('C', step[1]+"\x00"); err != nil {
			return err
		}
		if err = send('Z', step[2]); err != nil {
			return err
		}
	}
	_, err = read('X')
	return err
}

func fixtureCertificate(t *testing.T, host string) tls.Certificate {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestWarehouseTLS(t *testing.T) {
	host := "warehouse.abc123.eu-central-1.redshift.amazonaws.com"
	cert := fixtureCertificate(t, host)
	der := cert.Certificate[0]
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		count int
		value string
		want  error
	}{
		{"empty", 0, "", nil}, {"decimal", 2, "98765432109876543210.987654", nil}, {"partial", 101, "1", nil},
		{"oversize", 1, strings.Repeat("x", database.MaxResultBytes+1), sqldb.ErrResult}, {"failure", -1, "", sqldb.ErrDB}, {"hostname", 1, "", sqldb.ErrDB},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			cfg := pq.Config{Host: host, Port: 5439, Database: "analytics", User: "IAM:analyst", Password: "fixture", SSLMode: pq.SSLModeVerifyFull, SSLRootCert: ca, SSLSNI: true, ConnectTimeout: 3 * time.Second}
			if tc.name == "hostname" {
				cfg.Host = "other.example.org"
			}
			c, err := pq.NewConnectorConfig(cfg)
			if err != nil {
				t.Fatal(err)
			}
			client, server := net.Pipe()
			defer client.Close()
			c.Dialer(pipeDialer{client})
			done := make(chan error, 1)
			go func() { done <- warehouseFixture(server, cert, tc.count, tc.value) }()
			db := sql.OpenDB(c)
			query, err := testfixture.Redshift(t).Views.Compile("select amount from reports.orders")
			if err != nil {
				t.Fatal(err)
			}
			raw, err := sqldb.QueryWarehouse(context.Background(), db, query)
			db.Close()
			fixtureErr := <-done
			if tc.name != "hostname" && fixtureErr != nil {
				t.Fatal(fixtureErr)
			}
			if err != tc.want || err != nil && len(raw) > 0 {
				t.Fatal(string(raw), err)
			}
			if err != nil {
				return
			}
			var r struct {
				Rows    [][]*string
				Partial bool `json:"_permitTruncated"`
			}
			if json.Unmarshal(raw, &r) != nil || len(r.Rows) != min(tc.count, 100) || r.Partial != (tc.count > 100) ||
				tc.count > 1 && (r.Rows[1][0] != nil || !bytes.Contains(raw, []byte(tc.value))) {
				t.Fatal(string(raw))
			}
		})
	}
}
