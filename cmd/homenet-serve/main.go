// SPDX-License-Identifier: GPL-3.0-or-later

// Command homenet-serve is Route B: a standalone HTTP front end for the
// homenet-web console (REST + SSE + one in-memory Bearer token). It forwards
// every call to `homenet __rpcd call <method>`, so the router binary carries
// no HTTP code. It is not part of any router package.
package main

import (
	"context"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/serve"
)

// aclGroups is a copy of contracts/acl-groups.json (a test pins equality):
// only the contract's methods are forwarded.
//
//go:embed acl-groups.json
var aclGroups []byte

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	fs := flag.NewFlagSet("homenet-serve", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:8091", "listen address (loopback unless --allow-remote)")
	remote := fs.Bool("allow-remote", false, "allow a non-loopback listen address")
	www := fs.String("www", "", "console directory (default /www/homenet-web, else ./homenet-web/www)")
	bin := fs.String("homenet", "homenet", "router binary to run as `<bin> __rpcd call <method>`")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	dir := *www
	if dir == "" {
		dir = "/www/homenet-web"
		if _, err := os.Stat(dir); err != nil {
			dir = "homenet-web/www"
		}
	}
	token := os.Getenv("HOMENET_SERVE_TOKEN")
	generated := token == ""
	if generated {
		t, err := serve.NewToken()
		if err != nil {
			fmt.Fprintln(os.Stderr, "homenet-serve: cannot create a token:", err)
			return 1
		}
		token = t
	}
	methods, err := serve.MethodsFromACL(aclGroups)
	if err != nil {
		fmt.Fprintln(os.Stderr, "homenet-serve:", err)
		return 1
	}
	s, err := serve.New(serve.Config{Listen: *listen, AllowRemote: *remote, WWW: dir, Backend: strings.Fields(*bin),
		Token: token, Methods: methods})
	if err != nil {
		fmt.Fprintln(os.Stderr, "homenet-serve:", err)
		return 2
	}
	srv := &http.Server{Addr: *listen, Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10}
	fmt.Fprintf(os.Stderr, "homenet-serve: listening on http://%s/\n", *listen)
	if generated {
		// printed once, to stderr only; never written to a file or a log
		fmt.Fprintf(os.Stderr, "homenet-serve: access token (this run only): %s\n", token)
	}
	sig := make(chan os.Signal, 1)
	platform.NotifyTxSignals(sig) // SIGINT / SIGTERM
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintln(os.Stderr, "homenet-serve:", serve.Redact(err.Error(), token))
			return 1
		}
	case <-sig:
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		srv.Close()
	}
	return 0
}
