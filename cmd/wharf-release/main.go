// wharf-release builds and publishes a signed Wharf release on GitHub.
//
//	wharf-release keygen  -out ~/.config/wharf/release-ed25519.key   # once; prints the public key
//	wharf-release corehash                                           # fingerprint of agent+panel+package sources
//	wharf-release publish -repo owner/name -version 0.17.0 -key KEYFILE [-notes notes.md] [-draft]
//	    (token from $GITHUB_TOKEN; expects dist/luci-app-wharf_<version>-1_<arch>.ipk and web/dist)
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/wangsirco/wharf/internal/release"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: wharf-release keygen|corehash|webhash|publish ...")
	}
	switch os.Args[1] {
	case "keygen":
		fs := flag.NewFlagSet("keygen", flag.ExitOnError)
		out := fs.String("out", "", "private key file")
		_ = fs.Parse(os.Args[2:])
		if *out == "" {
			log.Fatal("-out required")
		}
		if _, err := os.Stat(*out); err == nil {
			log.Fatalf("%s already exists; refusing to overwrite a signing key", *out)
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			log.Fatal(err)
		}
		_ = os.MkdirAll(filepath.Dir(*out), 0o700)
		if err := os.WriteFile(*out, []byte(base64.StdEncoding.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
			log.Fatal(err)
		}
		fmt.Println(base64.StdEncoding.EncodeToString(pub))
	case "corehash":
		h, err := release.CoreHash(".")
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(h)
	case "webhash":
		h, err := release.WebHash(os.DirFS("web/dist"))
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(h)
	case "publish":
		if err := publish(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
	default:
		log.Fatal("unknown command")
	}
}

var ipkRe = regexp.MustCompile(`^luci-app-wharf_(.+)-1_(.+)\.ipk$`)

func fileAsset(p string) (release.Asset, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return release.Asset{}, err
	}
	h := sha256.Sum256(b)
	return release.Asset{Name: filepath.Base(p), SHA256: hex.EncodeToString(h[:]), Size: int64(len(b))}, nil
}

func publish(args []string) error {
	fs := flag.NewFlagSet("publish", flag.ExitOnError)
	repo := fs.String("repo", "", "owner/name")
	ver := fs.String("version", "", "version without v")
	keyFile := fs.String("key", "", "ed25519 seed file")
	notes := fs.String("notes", "", "release notes (markdown file)")
	draft := fs.Bool("draft", false, "create as draft")
	pre := fs.Bool("prerelease", false, "mark as pre-release")
	_ = fs.Parse(args)
	token := os.Getenv("GITHUB_TOKEN")
	if *repo == "" || *ver == "" || *keyFile == "" || token == "" {
		return errors.New("-repo, -version, -key and $GITHUB_TOKEN are required")
	}
	key, err := os.ReadFile(*keyFile)
	if err != nil {
		return err
	}

	// assets
	var files []string
	var m release.Manifest
	m.Version, m.Released = *ver, time.Now().Unix()
	m.Core.Packages = map[string]release.Asset{}
	if m.Core.Hash, err = release.CoreHash("."); err != nil {
		return err
	}
	ipks, _ := filepath.Glob("dist/luci-app-wharf_" + *ver + "-1_*.ipk")
	if len(ipks) == 0 {
		return errors.New("no ipk built for this version in dist/")
	}
	for _, p := range ipks {
		mm := ipkRe.FindStringSubmatch(filepath.Base(p))
		a, err := fileAsset(p)
		if err != nil {
			return err
		}
		m.Core.Packages[mm[2]] = a
		files = append(files, p)
	}
	if m.Web.Hash, err = release.WebHash(os.DirFS("web/dist")); err != nil {
		return err
	}
	webPath := filepath.Join("dist", "wharf-web-"+*ver+".tar.gz")
	var buf bytes.Buffer
	if err := release.PackWeb("web/dist", &buf); err != nil {
		return err
	}
	if err := os.WriteFile(webPath, buf.Bytes(), 0o644); err != nil {
		return err
	}
	if m.Web.Asset, err = fileAsset(webPath); err != nil {
		return err
	}
	files = append(files, webPath)
	mb, _ := json.MarshalIndent(m, "", "  ")
	sig, err := release.Sign(mb, string(key))
	if err != nil {
		return err
	}
	mPath, sPath := filepath.Join("dist", release.ManifestName), filepath.Join("dist", release.SigName)
	_ = os.WriteFile(mPath, mb, 0o644)
	_ = os.WriteFile(sPath, []byte(sig+"\n"), 0o644)
	files = append(files, mPath, sPath)

	// release
	body := ""
	if *notes != "" {
		b, err := os.ReadFile(*notes)
		if err != nil {
			return err
		}
		body = string(b)
	}
	tag := "v" + *ver
	var rel struct {
		ID        int64  `json:"id"`
		UploadURL string `json:"upload_url"`
		HTMLURL   string `json:"html_url"`
		Assets    []struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		} `json:"assets"`
	}
	if err := gh(token, "GET", "https://api.github.com/repos/"+*repo+"/releases/tags/"+tag, nil, &rel); err != nil {
		req := map[string]any{"tag_name": tag, "name": "Wharf " + tag, "body": body, "draft": *draft, "prerelease": *pre}
		if err := gh(token, "POST", "https://api.github.com/repos/"+*repo+"/releases", req, &rel); err != nil {
			return fmt.Errorf("create release: %w", err)
		}
	} else if body != "" {
		_ = gh(token, "PATCH", fmt.Sprintf("https://api.github.com/repos/%s/releases/%d", *repo, rel.ID), map[string]any{"body": body}, nil)
	}
	up := strings.SplitN(rel.UploadURL, "{", 2)[0]
	for _, p := range files {
		name := filepath.Base(p)
		for _, a := range rel.Assets {
			if a.Name == name {
				_ = gh(token, "DELETE", fmt.Sprintf("https://api.github.com/repos/%s/releases/assets/%d", *repo, a.ID), nil, nil)
			}
		}
		b, _ := os.ReadFile(p)
		ct := "application/octet-stream"
		if strings.HasSuffix(name, ".json") {
			ct = "application/json"
		}
		req, _ := http.NewRequest("POST", up+"?name="+url.QueryEscape(name), bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", ct)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return err
		}
		rb, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			return fmt.Errorf("upload %s: %s %s", name, resp.Status, rb)
		}
		fmt.Printf("uploaded %-48s %8d KB\n", name, len(b)/1024)
	}
	fmt.Println(rel.HTMLURL)
	return nil
}

func gh(token, method, u string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, u, body)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s: %s %s", method, u, resp.Status, rb)
	}
	if out != nil {
		return json.Unmarshal(rb, out)
	}
	return nil
}
