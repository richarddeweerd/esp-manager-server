package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

// The audit log's name for these commands.
const cliActor = "command line"

func manage(ctx context.Context, cmd string, args []string, e env) int {
	want := map[string][2]int{"add-product": {1, 2}, "set-group-key": {2, 2}, "set-public-key": {2, 2}, "set-device-token": {1, 1}, "add-key": {2, 3}, "add-group-key": {2, 3}, "revoke-key": {1, 1},
		"add-group": {1, 2}, "set-group": {2, 2}}[cmd]
	if len(args) < want[0] || len(args) > want[1] {
		fmt.Fprint(e.stderr, usage)
		return exitUsage
	}
	dataDir, journalMode, code := dataSettings(e)
	if code != exitOK {
		return code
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
			// Without a key the product uses its group's, once it's in one.
			var key []byte
			if len(args) == 2 {
				if key, err = e.readFile(args[1]); err != nil {
					return err
				}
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
			if err := store.SetDeviceToken(ctx, db, p, token, cliActor); err != nil {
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
			key, _, err := store.CreateAPIKey(ctx, db, p, args[1], channelArg(args), cliActor)
			if err != nil {
				return err
			}
			fmt.Fprintln(e.stdout, key)
		case "add-group":
			description := ""
			if len(args) == 2 {
				description = args[1]
			}
			g, err := store.CreateGroup(ctx, db, args[0], description, cliActor)
			if err != nil {
				return err
			}
			fmt.Fprintf(e.stdout, "added the group %s\n", g.Name)
		case "set-group":
			p, err := product(args[0])
			if err != nil {
				return err
			}
			var id int64
			if args[1] != "-" {
				g, err := store.GroupByName(ctx, db, args[1])
				if errors.Is(err, store.ErrNotFound) {
					return fmt.Errorf("there's no group %q", args[1])
				} else if err != nil {
					return err
				}
				id = g.ID
			}
			before := p.PublicKeyPEM
			if err := store.SetProductGroup(ctx, db, p, id, cliActor); err != nil {
				return err
			}
			if kept := p.PublicKeyPEM != "" && before == ""; kept {
				fmt.Fprintf(e.stdout, "%s keeps its old group's Public Key as its own\n", p.Name)
			}
			if id == 0 {
				fmt.Fprintf(e.stdout, "%s is in no group now\n", p.Name)
			} else {
				fmt.Fprintf(e.stdout, "%s is in %s now\n", p.Name, args[1])
			}
		case "add-group-key":
			g, err := store.GroupByName(ctx, db, args[0])
			if errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("there's no group %q", args[0])
			} else if err != nil {
				return err
			}
			key, _, err := store.CreateGroupAPIKey(ctx, db, g, args[1], channelArg(args), cliActor)
			if err != nil {
				return err
			}
			fmt.Fprintln(e.stdout, key)
		case "set-group-key":
			g, err := store.GroupByName(ctx, db, args[0])
			if errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("there's no group %q", args[0])
			} else if err != nil {
				return err
			}
			key, err := keyArg(e, args[1])
			if err != nil {
				return err
			}
			users, err := store.GroupKeyUsers(ctx, db, g.ID)
			if err != nil {
				return err
			}
			if err := store.SetGroupKey(ctx, db, g.ID, key, cliActor); err != nil {
				return err
			}
			if key == "" {
				fmt.Fprintf(e.stdout, "%s has no Public Key now\n", g.Name)
			} else {
				fmt.Fprintf(e.stdout, "%s's Public Key is %s now\n", g.Name, store.KeyFingerprint(key))
			}
			if len(users) > 0 {
				fmt.Fprintf(e.stdout, "it applies to: %s\n", strings.Join(users, ", "))
			}
		case "set-public-key":
			p, err := product(args[0])
			if err != nil {
				return err
			}
			key, err := keyArg(e, args[1])
			if err != nil {
				return err
			}
			if err := store.SetProductKey(ctx, db, p, key, cliActor); err != nil {
				return err
			}
			effect, err := p.KeyInEffect(ctx, db)
			if err != nil {
				return err
			}
			switch {
			case effect.PEM == "":
				fmt.Fprintf(e.stdout, "%s has no Public Key now: uploads are refused\n", p.Name)
			case effect.Group != "":
				fmt.Fprintf(e.stdout, "%s uses the Public Key of group %s now (%s)\n", p.Name, effect.Group, store.KeyFingerprint(effect.PEM))
			default:
				fmt.Fprintf(e.stdout, "%s's Public Key is %s now\n", p.Name, store.KeyFingerprint(effect.PEM))
			}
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

// keyArg reads a Public Key file, or "" for "none".
func keyArg(e env, arg string) (string, error) {
	if arg == "none" {
		return "", nil
	}
	key, err := e.readFile(arg)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(string(key)) == "" {
		return "", fmt.Errorf("%s is empty; use none to remove the key", arg)
	}
	return string(key), nil
}

// channelArg reads add-key's optional third argument, a comma-separated list of channels.
func channelArg(args []string) []string {
	var channels []string
	if len(args) == 3 {
		for _, c := range strings.Split(args[2], ",") {
			if c = strings.TrimSpace(c); c != "" {
				channels = append(channels, c)
			}
		}
	}
	return channels
}
