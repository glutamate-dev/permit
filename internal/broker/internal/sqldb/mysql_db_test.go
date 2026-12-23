package sqldb_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/broker/internal/awscli"
	"github.com/glutamate-dev/permit/internal/broker/internal/sqldb"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

// Exercise the actual MySQL driver's TLS upgrade, IAM auth switch and
// transaction over a pipe. No network listener, real IAM token or DB needed.
func mysqlServer(conn net.Conn, cert tls.Certificate, mode, token string) error {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	send := func(seq byte, body string) error {
		n := len(body)
		_, err := conn.Write(append([]byte{byte(n), byte(n >> 8), byte(n >> 16), seq}, body...))
		return err
	}
	read := func(seq byte) (string, error) {
		var header [4]byte
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			return "", err
		}
		n := binary.LittleEndian.Uint32(header[:]) & 0xffffff
		if header[3] != seq || n > 65536 {
			return "", errors.New("unexpected MySQL packet")
		}
		buf := make([]byte, n)
		_, err := io.ReadFull(conn, buf)
		return string(buf), err
	}

	// Protocol 4.1 with TLS, secure connection and authentication plugins.
	low := uint16(0xaa0d)
	if mode == "plaintext" {
		low &^= 0x0800
	}
	greeting := "\x0a8.0.40\x00\x01\x00\x00\x0012345678\x00" + string(binary.LittleEndian.AppendUint16(nil, low)) +
		"\x2d\x02\x00\x28\x00\x15" + strings.Repeat("\x00", 10) + "abcdefghijkl\x00mysql_native_password\x00"
	if err := send(0, greeting); err != nil {
		return err
	}
	ssl, err := read(1)
	if mode == "plaintext" {
		if !errors.Is(err, io.EOF) {
			return errors.New("client did not reject plaintext")
		}
		return nil
	}
	if err != nil || len(ssl) != 32 || binary.LittleEndian.Uint32([]byte(ssl))&0x800 == 0 {
		return errors.New("expected TLS before authentication")
	}
	conn = tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}})
	login, err := read(2)
	if mode == "hostname" {
		if err == nil {
			return errors.New("client accepted wrong hostname")
		}
		return nil
	}
	if err != nil || !strings.Contains(login, "analyst\x00") || !strings.Contains(login, "app\x00") {
		return fmt.Errorf("unexpected login: %v", err)
	}
	if err = send(3, "\xfemysql_clear_password\x00\x00"); err != nil {
		return err
	}
	if pass, err := read(4); err != nil || pass != token+"\x00" {
		return errors.New("missing IAM token on TLS connection")
	}
	ok := "\x00\x00\x00\x02\x00\x00\x00"
	if err = send(5, ok); err != nil {
		return err
	}
	for _, want := range []string{"SET SESSION max_execution_time = 10000", "START TRANSACTION READ ONLY", "SELECT `status` FROM `app`.`orders` WHERE `id` = 42 LIMIT 101", "ROLLBACK"} {
		if q, err := read(0); err != nil || q != "\x03"+want {
			return fmt.Errorf("expected %q, got %q: %v", want, q, err)
		}
		if !strings.HasPrefix(want, "SELECT") {
			if err = send(1, ok); err != nil {
				return err
			}
			continue
		}
		if mode == "error" {
			if err = send(1, "\xff\x76\x04#42000private driver detail"); err != nil {
				return err
			}
			continue
		}
		field := "\x03def\x03app\x06orders\x06orders\x06status\x06status\x0c\x2d\x00\x40\x00\x00\x00\xfd\x00\x00\x00\x00\x00"
		eof := "\xfe\x00\x00\x02\x00"
		for i, packet := range []string{"\x01", field, eof, "\x04paid", "\xfb", eof} {
			if err = send(byte(i+1), packet); err != nil {
				return err
			}
		}
	}
	_, err = read(0)
	return err
}

func TestMySQLTLS(t *testing.T) {
	g := testfixture.MySQL(t, false)
	host := "shop.abc123.eu-central-1.rds.amazonaws.com"
	token := host + ":3306/?Action=connect&DBUser=analyst&X-Amz-Signature=" + strings.Repeat("x", 1300)
	b := awscli.Client{Scope: g.AWS, Call: func(a ...string) ([]byte, error) {
		if a[0] == "sts" {
			return []byte(testfixture.STS), nil
		}
		if a[1] == "generate-db-auth-token" {
			return []byte(token), nil
		}
		return []byte(testfixture.Instance), nil
	}}
	cert := fixtureCertificate(t, host)
	root, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"success", "error", "plaintext", "hostname"} {
		t.Run(mode, func(t *testing.T) {
			cfg, err := sqldb.MySQLConfig(g, b)
			if err != nil {
				t.Fatal(err)
			}
			cfg.TLS.RootCAs = x509.NewCertPool()
			cfg.TLS.RootCAs.AddCert(root)
			if mode == "hostname" {
				cfg.TLS.ServerName = "other.example.org"
			}
			client, server := net.Pipe()
			defer client.Close()
			cfg.DialFunc = func(context.Context, string, string) (net.Conn, error) { return client, nil }
			done := make(chan error, 1)
			go func() { done <- mysqlServer(server, cert, mode, token) }()
			q, err := g.Views.CompileSelect("SELECT status FROM orders WHERE id = 42", g.Database)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			raw, err := sqldb.ReadMySQL(ctx, cfg, q)
			if e := <-done; e != nil {
				t.Fatal(e)
			}
			if mode == "success" {
				if err != nil || !bytes.Equal(raw, []byte(`{"columns":["status"],"rows":[["paid"],[null]]}`)) {
					t.Fatal(string(raw), err)
				}
			} else if err != sqldb.ErrDB || len(raw) != 0 {
				t.Fatal("unexpected response", err)
			}
		})
	}
}
