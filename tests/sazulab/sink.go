package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// runCerts writes a self-signed certificate (which is its own CA) and key.
func runCerts(args []string) error {
	fs := flag.NewFlagSet("certs", flag.ExitOnError)
	dir := fs.String("dir", ".", "where to write cert.pem and key.pem")
	names := fs.String("names", "", "comma-separated host names")
	_ = fs.Parse(args)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sazu lab"}, DNSNames: strings.Split(*names, ","),
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*dir, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(*dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
}

// runSink accepts mail and webhooks and appends them to a file.
func runSink(args []string) error {
	fs := flag.NewFlagSet("sink", flag.ExitOnError)
	dir := fs.String("dir", ".", "where cert.pem and key.pem are")
	out := fs.String("out", "alerts.log", "file to append to")
	_ = fs.Parse(args)
	f, err := os.OpenFile(*out, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	var mu sync.Mutex
	record := func(kind, text string) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprintf(f, "%s %s\n", kind, strings.ReplaceAll(strings.ReplaceAll(text, "\r", ""), "\n", " | "))
	}

	l, err := net.Listen("tcp", ":25")
	if err != nil {
		return err
	}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go receiveMail(conn, record)
		}
	}()
	http.HandleFunc("/", func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		record("WEBHOOK", string(body))
	})
	return http.ListenAndServeTLS(":443", filepath.Join(*dir, "cert.pem"), filepath.Join(*dir, "key.pem"), nil)
}

func receiveMail(conn net.Conn, record func(kind, text string)) {
	defer conn.Close()
	in := bufio.NewScanner(conn)
	reply := func(s string) { fmt.Fprint(conn, s+"\r\n") }
	reply("220 sink")
	var mail strings.Builder
	for data := false; in.Scan(); {
		line := in.Text()
		switch cmd := strings.ToUpper(line); {
		case data && line == ".":
			record("MAIL", mail.String())
			mail.Reset()
			data = false
			reply("250 ok")
		case data:
			mail.WriteString(line + "\n")
		case cmd == "DATA":
			data = true
			reply("354 go ahead")
		case cmd == "QUIT":
			reply("221 bye")
			return
		default:
			reply("250 ok")
		}
	}
}
