package server

import (
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

func TestASlowUploadBodyIsCutOff(t *testing.T) {
	f := newUploadFixture(t)
	f.s.uploadTimeout = 300 * time.Millisecond
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.s.Serve(ctx, ln) }()
	t.Cleanup(func() { cancel(); <-done })

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// The headers and the start of a body that never finishes.
	fmt.Fprintf(conn, "POST /api/v1/products/thermostat/releases HTTP/1.1\r\nHost: updates.example.com\r\n"+
		"Authorization: Bearer %s\r\nContent-Type: multipart/form-data; boundary=b\r\nContent-Length: 100000\r\n\r\n"+
		"--b\r\nContent-Disposition: form-data; name=\"channel\"\r\n\r\nstable\r\n", f.key)
	start := time.Now()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	io.Copy(io.Discard, conn) // an answer, then the server closes the connection
	if waited := time.Since(start); waited > 3*time.Second {
		t.Errorf("the server waited %v for a stalled body", waited)
	}
}
