package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/richarddeweerd/esp-manager-server/internal/config"
	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

// The audit log's name for these commands.
const cliActor = "command line"

func manage(ctx context.Context, cmd string, args []string, e env) int {
	want := map[string][2]int{"add-product": {2, 2}, "set-device-token": {1, 1}, "add-key": {2, 3}, "revoke-key": {1, 1}}[cmd]
	if len(args) < want[0] || len(args) > want[1] {
		fmt.Fprint(e.stderr, usage)
		return exitUsage
	}
	dataDir := config.DefaultDataDir
	if v, ok := e.getenv("DATA_DIR"); ok && strings.TrimSpace(v) != "" {
		dataDir = strings.TrimSpace(v)
	}
	journalMode, err := config.JournalMode(e.getenv)
	if err != nil {
		fmt.Fprintf(e.stderr, "esp-manager-server: %v\n", err)
		return exitConfig
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		fmt.Fprintf(e.stderr, "esp-manager-server: %v\n", err)
		return exitFailed
	}
	db, err := store.Open(ctx, filepath.Join(dataDir, "server.db"), journalMode)
	if err != nil {
		fmt.Fprintf(e.stderr, "esp-manager-server: opening the database: %v\n", err)
		return exitFailed
	}
	defer db.Close()

	product := func(name string) (*store.Product, error) {
		p, err := store.ProductByName(ctx, db, name)
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("there's no product %q", name)
		}
		return p, err
	}

	err = func() error {
		switch cmd {
		case "add-product":
			key, err := e.readFile(args[1])
			if err != nil {
				return err
			}
			p, err := store.CreateProduct(ctx, db, args[0], string(key))
			if err != nil {
				return err
			}
			if err := store.Audit(ctx, db, cliActor, "create-product", p.Name, map[string]any{}); err != nil {
				return err
			}
			fmt.Fprintf(e.stdout, "added %s; devices use setServer(\"<PUBLIC_URL>/%s/\")\n", p.Name, p.Name)
		case "set-device-token":
			p, err := product(args[0])
			if err != nil {
				return err
			}
			line, err := bufio.NewReader(io.LimitReader(e.stdin, 4096)).ReadString('\n')
			if err != nil && !errors.Is(err, io.EOF) {
				return err
			}
			token := strings.TrimSpace(line)
			if token != "" && (len(token) < 16 || strings.ContainsAny(token, " \t")) {
				return errors.New("a device token needs at least 16 characters and no spaces")
			}
			if err := store.SetDeviceToken(ctx, db, p.ID, token); err != nil {
				return err
			}
			if err := store.Audit(ctx, db, cliActor, "set-device-token", p.Name, map[string]any{"required": token != ""}); err != nil {
				return err
			}
			if token == "" {
				fmt.Fprintf(e.stdout, "%s no longer needs a device token\n", p.Name)
			} else {
				fmt.Fprintf(e.stdout, "%s now needs the device token: addHeader(\"Authorization\", \"Bearer <token>\")\n", p.Name)
			}
		case "add-key":
			p, err := product(args[0])
			if err != nil {
				return err
			}
			var channels []string
			if len(args) == 3 {
				for _, c := range strings.Split(args[2], ",") {
					if c = strings.TrimSpace(c); c != "" {
						channels = append(channels, c)
					}
				}
			}
			key, _, err := store.CreateAPIKey(ctx, db, p, args[1], channels, cliActor)
			if err != nil {
				return err
			}
			fmt.Fprintln(e.stdout, key)
		case "revoke-key":
			id := strings.TrimPrefix(args[0], "espms_")
			id, _, _ = strings.Cut(id, "_")
			if err := store.RevokeAPIKey(ctx, db, id, cliActor); errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("there's no active key %q", id)
			} else if err != nil {
				return err
			}
			fmt.Fprintf(e.stdout, "revoked %s\n", id)
		}
		return nil
	}()
	if err != nil {
		fmt.Fprintf(e.stderr, "esp-manager-server: %s: %v\n", cmd, err)
		return exitFailed
	}
	return exitOK
}
