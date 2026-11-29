// Command buildimage builds the server's container image without a Docker daemon, and copies
// built images between registries.
//
//	go run ./tools/buildimage build [flags] <binary>   build the image around a linux/amd64 binary
//	go run ./tools/buildimage copy <source> <target>…  copy an image to one or more references
//	go run ./tools/buildimage login <registry> <user>  store a registry password read from stdin
//
// The image is the distroless static base with one layer on top: the binary at
// /usr/local/bin/esp-manager-server and an empty /data owned by the nonroot user the server runs
// as, so a volume mounted there starts out writable for it. Every file and the image itself get a
// fixed time (SOURCE_DATE_EPOCH, or the Unix epoch), so the same binary always gives the same
// image (and the same commit gives the same binary with the same Go version).
//
// Registry credentials come from the Docker config ($DOCKER_CONFIG/config.json, or
// ~/.docker/config.json), which login writes to.
package main

import (
	"archive/tar"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

// The base image, pinned by digest: change it deliberately, not by following a tag.
// gcr.io/distroless/static-debian13:nonroot on 2026-11-29.
const defaultBase = "gcr.io/distroless/static-debian13@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5"

const (
	binaryPath = "/usr/local/bin/esp-manager-server"
	nonroot    = 65532 // the nonroot user of the distroless images
	source     = "https://github.com/richarddeweerd/esp-manager-server"
)

var platform = v1.Platform{OS: "linux", Architecture: "amd64"}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "build":
		err = build(os.Args[2:])
	case "copy":
		err = copyImage(os.Args[2:])
	case "login":
		err = login(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "buildimage:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  buildimage build [-base REF] [-version V] [-tag REF]… [-tarball FILE] <binary>
  buildimage copy <source> <target>…
  buildimage login <registry> <user> < password`)
	os.Exit(2)
}

type tags []string

func (t *tags) String() string     { return strings.Join(*t, ",") }
func (t *tags) Set(s string) error { *t = append(*t, s); return nil }

func build(args []string) error {
	fs := flag.NewFlagSet("build", flag.ExitOnError)
	base := fs.String("base", defaultBase, "base image")
	version := fs.String("version", "dev", "version for the image's labels")
	tarFile := fs.String("tarball", "", "write the image to this file for docker load, instead of pushing")
	var targets tags
	fs.Var(&targets, "tag", "reference to push to (repeatable); with -tarball, the name it loads as")
	fs.Parse(args)
	if fs.NArg() != 1 || len(targets) == 0 {
		return errors.New("build needs a binary and at least one -tag")
	}
	mtime := modTime()

	baseRef, err := name.ParseReference(*base)
	if err != nil {
		return err
	}
	baseImg, err := remote.Image(baseRef, remote.WithPlatform(platform),
		remote.WithAuthFromKeychain(authn.DefaultKeychain))
	if err != nil {
		return fmt.Errorf("fetching the base image: %w", err)
	}

	layerData, err := layer(fs.Arg(0), mtime)
	if err != nil {
		return err
	}
	l, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(layerData)), nil
	})
	if err != nil {
		return err
	}
	img, err := mutate.Append(baseImg, mutate.Addendum{Layer: l, History: v1.History{
		Created: v1.Time{Time: mtime}, CreatedBy: "buildimage: " + binaryPath + " and /data",
	}})
	if err != nil {
		return err
	}

	cf, err := img.ConfigFile()
	if err != nil {
		return err
	}
	cfg := cf.Config.DeepCopy()
	cfg.Entrypoint = []string{binaryPath}
	cfg.Cmd = []string{"serve"}
	cfg.User = fmt.Sprintf("%d:%d", nonroot, nonroot)
	cfg.WorkingDir = "/"
	cfg.Env = append(cfg.Env, "DATA_DIR=/data")
	cfg.ExposedPorts = map[string]struct{}{"80/tcp": {}, "443/tcp": {}, "8080/tcp": {}}
	cfg.Volumes = map[string]struct{}{"/data": {}}
	if cfg.Labels == nil {
		cfg.Labels = map[string]string{}
	}
	for k, v := range map[string]string{
		"org.opencontainers.image.title":       "esp-manager-server",
		"org.opencontainers.image.description": "Update Server for EspManager devices",
		"org.opencontainers.image.source":      source,
		"org.opencontainers.image.licenses":    "MIT",
		"org.opencontainers.image.version":     *version,
		"org.opencontainers.image.created":     mtime.Format(time.RFC3339),
	} {
		cfg.Labels[k] = v
	}
	if img, err = mutate.Config(img, *cfg); err != nil {
		return err
	}
	if img, err = mutate.CreatedAt(img, v1.Time{Time: mtime}); err != nil {
		return err
	}

	digest, err := img.Digest()
	if err != nil {
		return err
	}
	if *tarFile != "" {
		ref, err := name.NewTag(targets[0])
		if err != nil {
			return err
		}
		if err := tarball.WriteToFile(*tarFile, ref, img); err != nil {
			return err
		}
		fmt.Printf("%s %s: wrote %s\n", ref, digest, *tarFile)
		return nil
	}
	for _, t := range targets {
		ref, err := name.ParseReference(t)
		if err != nil {
			return err
		}
		if err := remote.Write(ref, img, remote.WithAuthFromKeychain(authn.DefaultKeychain)); err != nil {
			return fmt.Errorf("pushing %s: %w", t, err)
		}
		fmt.Printf("pushed %s@%s\n", t, digest)
	}
	return nil
}

func copyImage(args []string) error {
	if len(args) < 2 {
		return errors.New("copy needs a source and at least one target")
	}
	auth := remote.WithAuthFromKeychain(authn.DefaultKeychain)
	src, err := name.ParseReference(args[0])
	if err != nil {
		return err
	}
	img, err := remote.Image(src, auth)
	if err != nil {
		return fmt.Errorf("fetching %s: %w", args[0], err)
	}
	digest, err := img.Digest()
	if err != nil {
		return err
	}
	for _, t := range args[1:] {
		ref, err := name.ParseReference(t)
		if err != nil {
			return err
		}
		if err := remote.Write(ref, img, auth); err != nil {
			return fmt.Errorf("pushing %s: %w", t, err)
		}
		fmt.Printf("copied %s to %s@%s\n", args[0], t, digest)
	}
	return nil
}

// login adds a registry's credentials to the Docker config, keeping what's there. The password is
// read from standard input, so it never appears in a command line.
func login(args []string) error {
	if len(args) != 2 {
		return errors.New("login needs a registry and a user, and the password on standard input")
	}
	registry, user := args[0], args[1]
	pw, err := io.ReadAll(io.LimitReader(os.Stdin, 64<<10))
	if err != nil {
		return err
	}
	password := strings.TrimRight(string(pw), "\r\n")
	if password == "" {
		return errors.New("no password on standard input")
	}

	dir := os.Getenv("DOCKER_CONFIG")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		dir = filepath.Join(home, ".docker")
	}
	file := filepath.Join(dir, "config.json")
	cfg := map[string]any{}
	if data, err := os.ReadFile(file); err == nil {
		if err := json.Unmarshal(data, &cfg); err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	auths, _ := cfg["auths"].(map[string]any)
	if auths == nil {
		auths = map[string]any{}
	}
	auths[registry] = map[string]any{
		"auth": base64.StdEncoding.EncodeToString([]byte(user + ":" + password)),
	}
	cfg["auths"] = auths
	data, err := json.MarshalIndent(cfg, "", "\t")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(file, append(data, '\n'), 0o600); err != nil {
		return err
	}
	fmt.Printf("stored credentials for %s in %s\n", registry, file)
	return nil
}

// modTime is SOURCE_DATE_EPOCH when set (https://reproducible-builds.org/specs/source-date-epoch/),
// otherwise the Unix epoch.
func modTime() time.Time {
	if s := os.Getenv("SOURCE_DATE_EPOCH"); s != "" {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return time.Unix(n, 0).UTC()
		}
	}
	return time.Unix(0, 0).UTC()
}

// layer returns the image's own layer as an uncompressed tar.
func layer(binary string, mtime time.Time) ([]byte, error) {
	bin, err := os.ReadFile(binary)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	dir := func(name string, mode int64, uid int) error {
		return tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: name, Mode: mode,
			Uid: uid, Gid: uid, ModTime: mtime, Format: tar.FormatPAX})
	}
	for _, d := range []string{"usr/", "usr/local/", "usr/local/bin/"} {
		if err := dir(d, 0o755, 0); err != nil {
			return nil, err
		}
	}
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: strings.TrimPrefix(binaryPath, "/"),
		Mode: 0o755, Size: int64(len(bin)), ModTime: mtime, Format: tar.FormatPAX}); err != nil {
		return nil, err
	}
	if _, err := tw.Write(bin); err != nil {
		return nil, err
	}
	if err := dir("data/", 0o700, nonroot); err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
