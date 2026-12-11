// Copyright 2026 The radiusward Authors
// SPDX-License-Identifier: Apache-2.0

// tacacs-tls: one TACACS+ request over TLS 1.3 (RFC 9887) or plain TACACS+, with gotacacs as an independent client
// of radiusward's tests (never for production). It prints the answer's status, then its arguments, one per line.
//
//	tacacs-tls --server host:300 --ca ca.pem --cert device.pem --key device.key pap alice secret
//	tacacs-tls --server host:49 --secret key author alice service=shell cmd=show
//	tacacs-tls --server host:300 --ca ... acct start alice task_id=1 service=shell
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/vitalvas/gotacacs"
)

func main() {
	server := flag.String("server", "", "host:port")
	secret := flag.String("secret", "", "the shared key of plain TACACS+")
	ca := flag.String("ca", "", "the CA of the server's certificate: TACACS+ over TLS")
	cert := flag.String("cert", "", "the device's certificate chain, PEM")
	key := flag.String("key", "", "the device's key, PEM")
	name := flag.String("server-name", "", "the name the server's certificate must carry")
	flag.Parse()
	args := flag.Args()
	if *server == "" || len(args) < 2 {
		fail("usage: tacacs-tls --server host:port (--secret k | --ca ca.pem --cert c.pem --key k.pem) pap|ascii|author|acct ...")
	}
	options := []gotacacs.ClientOption{gotacacs.WithAddress(*server), gotacacs.WithTimeout(10 * time.Second)}
	if *ca != "" {
		options = append(options, gotacacs.WithTLSConfig(tlsConfig(*ca, *cert, *key, *name)))
	} else {
		options = append(options, gotacacs.WithSecret(*secret))
	}
	client := gotacacs.NewClient(options...)
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	switch args[0] {
	case "pap":
		need(args, 3)
		r, err := client.Authenticate(ctx, args[1], args[2])
		check(err)
		fmt.Println(authen(r.Status))
		message(r.ServerMsg)
	case "ascii":
		need(args, 3)
		r, err := client.AuthenticateASCII(ctx, args[1], func(prompt string, noEcho bool) (string, error) {
			return args[2], nil // the user name went with the START: every prompt left asks for the password
		})
		check(err)
		fmt.Println(authen(r.Status))
	case "author":
		r, err := client.Authorize(ctx, args[1], args[2:])
		check(err)
		fmt.Println(author(r.Status))
		message(r.ServerMsg)
		for _, a := range r.RawArgs {
			fmt.Println(string(a))
		}
	case "acct":
		need(args, 3)
		flags := map[string]uint8{
			"start": gotacacs.AcctFlagStart, "stop": gotacacs.AcctFlagStop, "watchdog": gotacacs.AcctFlagWatchdog,
		}[args[1]]
		if flags == 0 {
			fail("acct: start, stop or watchdog")
		}
		r, err := client.Accounting(ctx, flags, args[2], args[3:])
		check(err)
		if r.IsSuccess() {
			fmt.Println("SUCCESS")
		} else {
			fmt.Println("ERROR")
		}
	default:
		fail("unknown action " + args[0])
	}
}

func tlsConfig(ca, cert, key, name string) *tls.Config {
	pem, err := os.ReadFile(ca)
	check(err)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		fail("no certificate in " + ca)
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	check(err)
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      roots,
		Certificates: []tls.Certificate{pair},
		ServerName:   name,
	}
}

func authen(status uint8) string {
	switch status {
	case gotacacs.AuthenStatusPass:
		return "PASS"
	case gotacacs.AuthenStatusFail:
		return "FAIL"
	case gotacacs.AuthenStatusError:
		return "ERROR"
	}
	return fmt.Sprintf("status %d", status)
}

func author(status uint8) string {
	switch status {
	case gotacacs.AuthorStatusPassAdd:
		return "PASS_ADD"
	case gotacacs.AuthorStatusPassRepl:
		return "PASS_REPL"
	case gotacacs.AuthorStatusFail:
		return "FAIL"
	case gotacacs.AuthorStatusError:
		return "ERROR"
	}
	return fmt.Sprintf("status %d", status)
}

// message writes the server's message to stderr, where the test shows it when an answer is not the expected one.
func message(m []byte) {
	if len(m) > 0 {
		fmt.Fprintln(os.Stderr, "server message: "+string(m))
	}
}

func need(args []string, n int) {
	if len(args) < n {
		fail("missing arguments for " + args[0])
	}
}

func check(err error) {
	if err != nil {
		fail(err.Error())
	}
}

func fail(message string) {
	fmt.Fprintln(os.Stderr, "tacacs-tls: "+message)
	os.Exit(2)
}
