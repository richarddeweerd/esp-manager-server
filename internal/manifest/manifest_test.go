package manifest

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readVector(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The statements sign-firmware.py prints are the ones built here, and the signatures it makes
// verify over them.
func TestStatementsMatchTheSigningScript(t *testing.T) {
	block, _ := pem.Decode(readVector(t, "public.pem"))
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filepath.Join("testdata", "cases.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cases := 0
	for sc := bufio.NewScanner(f); sc.Scan(); {
		name, channel, _ := strings.Cut(sc.Text(), " ")
		cases++
		t.Run(name, func(t *testing.T) {
			raw := readVector(t, name+".json")
			m, err := Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			if err := m.Check(raw); err != nil {
				t.Fatalf("Check: %v", err)
			}
			want := readVector(t, name+".statement")
			if got := m.Statement(channel); string(got) != string(want) {
				t.Fatalf("statement\n%q\nwant\n%q", got, want)
			}
			image := readVector(t, name+".bin")
			sum := sha256.Sum256(image)
			if m.SHA256 != hex.EncodeToString(sum[:]) || m.Size != uint64(len(image)) {
				t.Error("the Manifest doesn't describe its image")
			}
			sig, _ := base64.StdEncoding.DecodeString(m.ManifestSignature)
			digest := sha256.Sum256(m.Statement(channel))
			if !ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), digest[:], sig) {
				t.Error("manifestSignature doesn't verify")
			}
			other := sha256.Sum256(m.Statement(channel + "x"))
			if ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), other[:], sig) {
				t.Error("the signature verifies for another channel")
			}
		})
	}
	if cases != 5 {
		t.Errorf("%d cases, want 5", cases)
	}
}

// The library's own vectors, from test/test_update_parts.
func TestTheLibrarysVectors(t *testing.T) {
	m, err := Parse([]byte(`{"version": "1.0.3", "url": "fw.bin", "size": 5000, "sha256": "ecfb179d8fea394c6dfb0dacad1ac4d74625de98c38fa9063f125183810a2145", "downgradeFrom": "1.1.0,1.1.1", "manifestSignature": "x"}`))
	if err != nil {
		t.Fatal(err)
	}
	want := "espmgr-manifest-v1\nversion:1.0.3\nsize:5000\nsha256:ecfb179d8fea394c6dfb0dacad1ac4d74625de98c38fa9063f125183810a2145\nchannel:beta\nminimumVersion:\ndowngradeFrom:1.1.0,1.1.1\nnotes:0\n\n"
	if got := string(m.Statement("beta")); got != want {
		t.Errorf("statement %q", got)
	}
}

const sha = "ECFB179D8FEA394C6DFB0DACAD1AC4D74625DE98C38FA9063F125183810A2145"

func manifestWith(extra string) []byte {
	return []byte(`{"version":"1.2.0","url":"fw.bin","size":5000,"sha256":"` + sha + `"` + extra + `}`)
}

func TestParseReadsLikeTheDevice(t *testing.T) {
	m, err := Parse([]byte(` { "unknown": {"a":[1,2,{"b":null}],"c":-1.5e3,"d":true}, "version":"1.2.0",
		"url":"fw.bin", "size": 5000 , "sha256":"` + sha + `", "notes":"caf\u00e9 \/ \t\"x\"" } `))
	if err != nil {
		t.Fatal(err)
	}
	if m.SHA256 != strings.ToLower(sha) {
		t.Errorf("sha256 %q isn't lower-cased", m.SHA256)
	}
	if m.Notes != "café / \t\"x\"" {
		t.Errorf("notes %q", m.Notes)
	}
	written, err := Parse(manifestWith(`,"notes":"café \/ \t\"x\""`))
	if err != nil {
		t.Fatal(err)
	}
	if string(m.Statement("s")) != string(written.Statement("s")) {
		t.Error("an escaped é signs differently from a written one")
	}
}

func TestParseRefuses(t *testing.T) {
	for name, text := range map[string]string{
		"not an object":    `[1]`,
		"trailing data":    string(manifestWith("")) + "x",
		"no version":       `{"url":"fw.bin","size":5,"sha256":"` + sha + `"}`,
		"no url":           `{"version":"1.0.0","size":5,"sha256":"` + sha + `"}`,
		"no size":          `{"version":"1.0.0","url":"fw.bin","sha256":"` + sha + `"}`,
		"size 0":           `{"version":"1.0.0","url":"fw.bin","size":0,"sha256":"` + sha + `"}`,
		"size as text":     `{"version":"1.0.0","url":"fw.bin","size":"5","sha256":"` + sha + `"}`,
		"negative size":    `{"version":"1.0.0","url":"fw.bin","size":-5,"sha256":"` + sha + `"}`,
		"16-digit size":    `{"version":"1.0.0","url":"fw.bin","size":1234567890123456,"sha256":"` + sha + `"}`,
		"short sha256":     `{"version":"1.0.0","url":"fw.bin","size":5,"sha256":"abc"}`,
		"version a number": `{"version":1,"url":"fw.bin","size":5,"sha256":"` + sha + `"}`,
		"control char":     "{\"version\":\"1.0.0\",\"url\":\"fw.bin\",\"size\":5,\"sha256\":\"" + sha + "\",\"notes\":\"a\nb\"}",
		"bad escape":       `{"version":"1.0.0","url":"fw.bin","size":5,"sha256":"` + sha + `","notes":"\x"}`,
		"too deep":         string(manifestWith(`,"x":[[[[[[[[[[1]]]]]]]]]]`)),
		"too big":          string(manifestWith(`,"x":"` + strings.Repeat("a", 4096) + `"`)),
	} {
		if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCheckRefusesWhatOnlyTheDeviceWouldRead(t *testing.T) {
	for name, extra := range map[string]string{
		"repeated key":     `,"version":"9.9.9"`,
		"surrogate pair":   `,"notes":"\ud83d\ude00"`,
		"long notes":       `,"notes":"` + strings.Repeat("é", 513) + `"`,
		"bad minimum":      `,"minimumVersion":"v1.0.0"`,
		"spaced downgrade": `,"downgradeFrom":"1.3.0, 1.4.0"`,
		"older downgrade":  `,"downgradeFrom":"1.1.0"`,
		"equal downgrade":  `,"downgradeFrom":"1.2.0"`,
		"nine downgrades":  `,"downgradeFrom":"2.0.1,2.0.2,2.0.3,2.0.4,2.0.5,2.0.6,2.0.7,2.0.8,2.0.9"`,
		"invalid json":     `,"x":1.2.3`,
	} {
		raw := manifestWith(extra)
		m, err := Parse(raw)
		if err != nil {
			t.Errorf("%s: Parse refused: %v", name, err)
			continue
		}
		if err := m.Check(raw); err == nil {
			t.Errorf("%s: Check accepted", name)
		}
	}
	raw := append(manifestWith(`,"notes":"`), []byte{0xff, '"', '}'}...)
	raw = append(raw[:len(raw)-4], raw[len(raw)-3:]...) // drop the first }, keeping one at the end
	if m, err := Parse(raw); err == nil && m.Check(raw) == nil {
		t.Error("invalid UTF-8 accepted")
	}
	raw = []byte(`{"version":"1.02.0","url":"fw.bin","size":5,"sha256":"` + sha + `"}`)
	if m, err := Parse(raw); err != nil || m.Check(raw) == nil {
		t.Error("a version with a leading zero accepted")
	}
	raw = manifestWith(`,"downgradeFrom":"1.3.0,2.0.0-rc.1","notes":"` + strings.Repeat("é", 512) + `"`)
	if m, err := Parse(raw); err != nil || m.Check(raw) != nil {
		t.Errorf("a valid Manifest refused: %v %v", err, m.Check(raw))
	}
}

func TestLongNotesAreCutLikeTheDevice(t *testing.T) {
	m, _ := Parse(manifestWith(`,"notes":"a` + strings.Repeat("é", 600) + `"`))
	if len(m.Notes) != 1023 || !strings.HasSuffix(m.Notes, "é") {
		t.Errorf("notes cut to %d bytes", len(m.Notes))
	}
}

func TestSemVer(t *testing.T) {
	for _, ok := range []string{"0.0.0", "1.2.3", "10.20.30", "1.0.0-alpha", "1.0.0-alpha.1",
		"1.0.0-0.3.7", "1.0.0-x.7.z.92", "1.0.0-x-y-z.--", "1.0.0+20130313144700",
		"1.0.0-beta+exp.sha.5114f85", "1.0.0+21AF26D3----117B344092BD", "9999999999999999999.0.0"} {
		if _, err := ParseSemVer(ok); err != nil {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", "1", "1.2", "1.2.3.4", "v1.2.3", "01.2.3", "1.02.3", "1.2.03",
		"1.2.3-", "1.2.3-01", "1.2.3-a..b", "1.2.3+", "1.2.3+a..b", "1.2.3-a_b", " 1.2.3", "1.2.3 ",
		"-1.2.3", "1.2.-3", "18446744073709551615.0.0"} {
		if _, err := ParseSemVer(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	order := []string{"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2",
		"1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.9.0", "1.10.0", "2.0.0"}
	for i := 0; i+1 < len(order); i++ {
		a, _ := ParseSemVer(order[i])
		b, _ := ParseSemVer(order[i+1])
		if Compare(a, b) >= 0 || Compare(b, a) <= 0 {
			t.Errorf("%s isn't older than %s", order[i], order[i+1])
		}
	}
	a, _ := ParseSemVer("1.0.0+build.1")
	b, _ := ParseSemVer("1.0.0+build.2")
	if Compare(a, b) != 0 {
		t.Error("build metadata counts")
	}
}
