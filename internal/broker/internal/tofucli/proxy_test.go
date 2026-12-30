package tofucli

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"testing"
)

func TestProxyReachesOnlyAWS(t *testing.T) {
	var dialed []string
	p, err := startProxy(func(_ context.Context, _, address string) (net.Conn, error) {
		dialed = append(dialed, address)
		near, far := net.Pipe()
		go func() { io.Copy(far, far); far.Close() }()
		return near, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	ask := func(request string) (*http.Response, net.Conn) {
		t.Helper()
		c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(p.port))
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(c, request)
		r, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "CONNECT"})
		if err != nil {
			t.Fatal(err)
		}
		return r, c
	}
	for _, host := range []string{"sts.eu-central-1.amazonaws.com:443", "bucket.s3.eu-central-1.amazonaws.com:443", "s3.dualstack.eu-central-1.amazonaws.com:443", "lambda.eu-central-1.api.aws:443"} {
		r, c := ask("CONNECT " + host + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
		if r.StatusCode != 200 {
			t.Fatal(host, r.Status)
		}
		io.WriteString(c, "ping")
		reply := make([]byte, 4)
		if _, err := io.ReadFull(c, reply); err != nil || string(reply) != "ping" {
			t.Error(host, string(reply), err)
		}
		c.Close()
	}
	if p.Refused() || len(dialed) != 4 {
		t.Fatal(dialed)
	}
	for _, host := range []string{"example.com:443", "amazonaws.com:443", "evilamazonaws.com:443", "sts.amazonaws.com.evil.example:443", "sts.amazonaws.com:80", "sts.amazonaws.com", "169.254.169.254:80", "localhost:443", "user@sts.amazonaws.com:443", "STS.AMAZONAWS.COM.:443"} {
		r, c := ask("CONNECT " + host + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
		if r.StatusCode == 200 {
			t.Error("allowed", host)
		}
		c.Close()
	}
	r, c := ask("GET http://sts.amazonaws.com/ HTTP/1.1\r\nHost: sts.amazonaws.com\r\n\r\n")
	c.Close()
	if r.StatusCode != 403 || !p.Refused() || len(dialed) != 4 {
		t.Error(r.Status, dialed)
	}
}
