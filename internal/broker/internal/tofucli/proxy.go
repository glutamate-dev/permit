package tofucli

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"sync"
	"time"
)

// awsHost matches the public endpoints of AWS. Anyone can own a bucket behind
// one, so this narrows where data can go and does not prevent every leak.
var awsHost = regexp.MustCompile(`^([a-z0-9_-]+\.)+(amazonaws\.com|api\.aws):443$`)

// proxy is the only network that a confined program can reach. It passes
// encrypted connections to AWS through and refuses everything else.
type proxy struct {
	server http.Server
	port   int
	dial   func(ctx context.Context, network, address string) (net.Conn, error)

	mu      sync.Mutex
	refused bool
}

func startProxy(dial func(context.Context, string, string) (net.Conn, error)) (*proxy, error) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &proxy{port: l.Addr().(*net.TCPAddr).Port, dial: dial}
	p.server = http.Server{Handler: p, ReadHeaderTimeout: 10 * time.Second}
	go p.server.Serve(l)
	return p, nil
}

func (p *proxy) close() { p.server.Close() }

// Refused reports whether a program asked for another host. The name can
// carry data, so only the fact is kept.
func (p *proxy) Refused() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.refused
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect || !awsHost.MatchString(r.Host) {
		p.mu.Lock()
		p.refused = true
		p.mu.Unlock()
		http.Error(w, "Permit allows connections to AWS only", http.StatusForbidden)
		return
	}
	upstream, err := p.dial(r.Context(), "tcp", r.Host)
	if err != nil {
		http.Error(w, "AWS cannot be reached", http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	client, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	done := make(chan error, 2)
	go func() { done <- forward(upstream, buffered) }()
	go func() { done <- forward(client, upstream) }()
	// Either side can finish first while the other still sends.
	if errors.Is(<-done, errClosed) {
		<-done
	}
}

var errClosed = errors.New("the sender finished")

func forward(to net.Conn, from io.Reader) error {
	if _, err := io.Copy(to, from); err != nil {
		return err
	}
	if c, ok := to.(interface{ CloseWrite() error }); ok && c.CloseWrite() == nil {
		return errClosed
	}
	return io.EOF
}
