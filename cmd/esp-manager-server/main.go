// Command esp-manager-server is a ready-made Update Server for EspManager devices.
//
//	esp-manager-server [serve]        run the server, configured by environment variables
//	esp-manager-server hash-password  read a password and print its argon2id hash
//	esp-manager-server healthcheck    exit 0 when the running server answers /healthz
//	esp-manager-server version        print the version
//
// and commands that change the data in DATA_DIR, for setting a server up before its admin
// interface is used, or from scripts (docker exec … esp-manager-server add-product …):
//
//	add-product <name> [public-key.pem]   without a key, the product uses its group's
//	set-device-token <product>            the token on standard input; empty removes it
//	add-key <product> <name> [channel,…]  prints the new API key once
//	add-group-key <group> <name> [channel,…]  the same, for every product in the group
//	revoke-key <id>
//	add-group <name> [description]
//	set-group <product> <group|->
//	set-group-key <group> <public-key.pem|none>
//	set-public-key <product> <public-key.pem|none>
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/richarddeweerd/esp-manager-server/internal/config"
	"github.com/richarddeweerd/esp-manager-server/internal/images"
	"github.com/richarddeweerd/esp-manager-server/internal/password"
	"github.com/richarddeweerd/esp-manager-server/internal/server"
	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

// version is set at build time with -ldflags "-X main.version=…".
var version = "dev"

const usage = `usage: esp-manager-server [command]

commands:
  serve          run the server (the default), configured by environment variables
  hash-password  read a password from standard input and print its argon2id hash,
                 for ADMIN_PASSWORD_HASH
  healthcheck    exit 0 when the server on this machine answers /healthz
  version        print the version

  add-product <name> [public-key.pem]
                 add a product with the Public Key its Manifests are checked with;
                 without one it uses its group's
  set-device-token <product>
                 make devices send a token, read from standard input (empty removes it)
  add-key <product> <name> [channel,…]
                 make an upload API key for a product, optionally only some channels;
                 it's printed once
  add-group-key <group> <name> [channel,…]
                 the same for every product in a group, those added later included
  revoke-key <id>
                 stop an API key from working (the id is the part after espms_)
  add-group <name> [description]
                 add a product group
  set-group <product> <group|->
                 put a product in a group, or in none with -; a product that used its
                 old group's Public Key keeps it as its own
  set-group-key <group> <public-key.pem|none>
                 set, change or remove a group's Public Key, which its products without
                 their own use; prints the products it applies to
  set-public-key <product> <public-key.pem|none>
                 set, change or remove a product's own Public Key; without one it uses
                 its group's

  backup <file.tar.gz | ->
                 write the database and images to one file (or standard output)
  restore <file.tar.gz | ->
                 unpack a backup into an empty DATA_DIR, before the server starts on it

These use DATA_DIR (default /data) and SQLITE_JOURNAL_MODE; all but restore work while the
server runs.
`

// Exit codes.
const (
	exitOK     = 0
	exitFailed = 1
	exitUsage  = 2
	exitConfig = 3
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], env{
		stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr,
		getenv: os.LookupEnv, readFile: os.ReadFile,
	}))
}

// env is what a command may use from the outside world, so tests can replace it.
type env struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	getenv         config.Getenv
	readFile       config.ReadFile
	// ready, when set, gets the address the server listens on.
	ready func(addr net.Addr)
}

func run(ctx context.Context, args []string, e env) int {
	cmd := "serve"
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "add-product", "set-device-token", "add-key", "add-group-key", "revoke-key", "add-group", "set-group", "set-group-key", "set-public-key":
		return manage(ctx, cmd, args, e)
	case "backup", "restore":
		if len(args) != 1 {
			fmt.Fprint(e.stderr, usage)
			return exitUsage
		}
		if cmd == "backup" {
			return backupCmd(ctx, args[0], e)
		}
		return restoreCmd(ctx, args[0], e)
	}
	if len(args) > 0 {
		fmt.Fprint(e.stderr, usage)
		return exitUsage
	}
	switch cmd {
	case "serve":
		return serve(ctx, e)
	case "hash-password":
		return hashPassword(e)
	case "healthcheck":
		return healthcheck(ctx, e)
	case "version":
		fmt.Fprintln(e.stdout, "esp-manager-server", version)
		return exitOK
	case "help", "-h", "-help", "--help":
		fmt.Fprint(e.stdout, usage)
		return exitOK
	}
	fmt.Fprintf(e.stderr, "unknown command %q\n\n%s", cmd, usage)
	return exitUsage
}

func serve(ctx context.Context, e env) int {
	log := slog.New(slog.NewJSONHandler(e.stdout, nil))
	cfg, err := config.Load(e.getenv, e.readFile)
	if err != nil {
		fmt.Fprintf(e.stderr, "esp-manager-server: %v\n", err)
		return exitConfig
	}
	for _, dir := range []string{cfg.DataDir, filepath.Join(cfg.DataDir, "acme")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			fmt.Fprintf(e.stderr, "esp-manager-server: %v (is the volume at %s writable by user %d?)\n",
				err, cfg.DataDir, os.Getuid())
			return exitFailed
		}
	}
	// The images folder, without the uploads that were being received when the server last stopped.
	if err := images.New(cfg.DataDir).Prepare(); err != nil {
		fmt.Fprintf(e.stderr, "esp-manager-server: %v (is the volume at %s writable by user %d?)\n",
			err, cfg.DataDir, os.Getuid())
		return exitFailed
	}
	db, err := store.Open(ctx, filepath.Join(cfg.DataDir, "server.db"), cfg.JournalMode)
	if err != nil {
		fmt.Fprintf(e.stderr, "esp-manager-server: opening the database: %v\n", err)
		return exitFailed
	}
	defer db.Close()
	schema, _ := store.Version(ctx, db)

	log.Info("starting", "version", version, "public_url", cfg.PublicURL.String(),
		"tls_mode", string(cfg.TLSMode), "data_dir", cfg.DataDir, "journal_mode", cfg.JournalMode, "schema_version", schema,
		"local_login", cfg.LocalLogin(), "oidc_login", cfg.OIDC != nil)

	err = server.New(cfg, db, log).Run(ctx, e.ready)
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("stopped", "error", err.Error())
		return exitFailed
	}
	log.Info("stopped")
	return exitOK
}

const minPasswordLength = 12

func hashPassword(e env) int {
	var pw string
	if f, ok := e.stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(e.stderr, "Password: ")
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(e.stderr)
		if err != nil {
			fmt.Fprintf(e.stderr, "esp-manager-server: %v\n", err)
			return exitFailed
		}
		fmt.Fprint(e.stderr, "Again: ")
		again, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(e.stderr)
		if err != nil {
			fmt.Fprintf(e.stderr, "esp-manager-server: %v\n", err)
			return exitFailed
		}
		if string(again) != string(b) {
			fmt.Fprintln(e.stderr, "esp-manager-server: the passwords differ")
			return exitFailed
		}
		pw = string(b)
	} else {
		line, err := bufio.NewReader(e.stdin).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			fmt.Fprintf(e.stderr, "esp-manager-server: %v\n", err)
			return exitFailed
		}
		pw = strings.TrimRight(line, "\r\n")
	}
	if len(pw) < minPasswordLength {
		fmt.Fprintf(e.stderr, "esp-manager-server: the password must have at least %d characters\n",
			minPasswordLength)
		return exitFailed
	}
	h, err := password.New(pw)
	if err != nil {
		fmt.Fprintf(e.stderr, "esp-manager-server: %v\n", err)
		return exitFailed
	}
	fmt.Fprintln(e.stdout, h.String())
	return exitOK
}

// healthcheck asks the server on this machine for /healthz, for a container health check: the
// image has no shell or curl. In acme mode that's port 80, which answers /healthz without TLS.
func healthcheck(ctx context.Context, e env) int {
	lookup := func(name, def string) string {
		if v, ok := e.getenv(name); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
		return def
	}
	addr := ":80"
	if lookup("TLS_MODE", string(config.TLSACME)) == string(config.TLSProxy) {
		addr = lookup("HTTP_ADDR", config.DefaultHTTPAddr)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		fmt.Fprintf(e.stderr, "healthcheck: HTTP_ADDR %q: %v\n", addr, err)
		return exitFailed
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+net.JoinHostPort(host, port)+"/healthz", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Fprintf(e.stderr, "healthcheck: %v\n", err)
		return exitFailed
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(e.stderr, "healthcheck: %s\n", resp.Status)
		return exitFailed
	}
	return exitOK
}
