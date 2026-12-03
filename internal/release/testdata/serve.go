//go:build ignore

// serve is a static file server for the install end-to-end check in
// scripts/install-e2e.sh. It listens on 127.0.0.1 only.
//
//	go build -o serve ./internal/release/testdata/serve.go
//	serve <dir> <port>
package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: serve <dir> <port>")
		os.Exit(2)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", os.Args[2]))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("serving", os.Args[1], "on", ln.Addr())
	err = http.Serve(ln, http.FileServer(http.Dir(os.Args[1])))
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
