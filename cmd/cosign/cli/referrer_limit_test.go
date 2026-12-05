// Copyright 2026 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/sigstore/cosign/v4/cmd/cosign/cli/options"
	"github.com/sigstore/cosign/v4/pkg/oci"
	ociremote "github.com/sigstore/cosign/v4/pkg/oci/remote"
)

// referrerCap matches pkg/oci/remote/signatures.go maxLayers. save, clean, and
// tree walk every referrer the registry lists; they must refuse before fetching
// any of those manifests once the index is longer than this cap, and clean must
// not delete anything first.
const referrerCap = 1000

type digestManifestGets struct {
	next http.Handler
	n    atomic.Int64
	on   atomic.Bool
}

func (c *digestManifestGets) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if c.on.Load() && r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/manifests/sha256:") {
		c.n.Add(1)
	}
	c.next.ServeHTTP(w, r)
}

func (c *digestManifestGets) enable() {
	c.n.Store(0)
	c.on.Store(true)
}

func TestSaveCleanTreeRejectReferrersOverTheLayerCap(t *testing.T) {
	counter := &digestManifestGets{next: registry.New(registry.WithReferrersSupport(true))}
	server := httptest.NewServer(counter)
	t.Cleanup(server.Close)

	u, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("parse server url: %v", err)
	}
	ref, err := name.ParseReference(fmt.Sprintf("%s/repo:tag", u.Host))
	if err != nil {
		t.Fatalf("parse reference: %v", err)
	}
	if err := remote.Write(ref, empty.Image); err != nil {
		t.Fatalf("write subject image: %v", err)
	}
	desc, err := remote.Head(ref)
	if err != nil {
		t.Fatalf("head subject image: %v", err)
	}
	digest := ref.Context().Digest(desc.Digest.String())
	repoV2 := server.URL + "/v2/repo"
	seedValidBundleReferrers(t, digest, repoV2, referrerCap+1)

	imageRef := ref.Name()

	t.Run("tree", func(t *testing.T) {
		counter.enable()
		var out bytes.Buffer
		err := TreeCmd(context.Background(), options.RegistryOptions{}, options.RegistryExperimentalOptions{}, true, imageRef, &out)
		requireReferrerCap(t, err, counter.n.Load())
	})

	t.Run("save", func(t *testing.T) {
		dir := t.TempDir()
		counter.enable()
		err := SaveCmd(context.Background(), options.SaveOptions{Directory: dir}, imageRef)
		requireReferrerCap(t, err, counter.n.Load())
		if files := regularFiles(t, dir); files != 0 {
			t.Fatalf("save wrote %d files before refusing the referrer list", files)
		}
	})

	t.Run("clean", func(t *testing.T) {
		counter.enable()
		err := CleanCmd(context.Background(), options.RegistryOptions{}, options.CleanTypeReferrer, imageRef, true)
		requireReferrerCap(t, err, counter.n.Load())
		if got := referrerCount(t, repoV2, digest.DigestStr()); got != referrerCap+1 {
			t.Fatalf("clean left %d referrers, want all %d still present", got, referrerCap+1)
		}
	})
}

func requireReferrerCap(t *testing.T, err error, fetches int64) {
	t.Helper()
	var exceeded *oci.MaxLayersExceeded
	if !errors.As(err, &exceeded) {
		t.Fatalf("error = %v, want *oci.MaxLayersExceeded (referrer manifest GETs = %d)", err, fetches)
	}
	if !strings.Contains(err.Error(), "exceeded the limit (1000)") {
		t.Fatalf("error = %v, want the signature-layer cap of %d", err, referrerCap)
	}
	if fetches != 0 {
		t.Fatalf("fetched %d referrer manifests after the index listed more than %d", fetches, referrerCap)
	}
}

func regularFiles(t *testing.T, dir string) int {
	t.Helper()
	n := 0
	err := filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			n++
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", dir, err)
	}
	return n
}

func referrerCount(t *testing.T, repoV2, digest string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, repoV2+"/referrers/"+digest, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Accept", string(types.OCIImageIndex))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("list referrers: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read referrers: %v", err)
	}
	var index v1.IndexManifest
	if err := json.Unmarshal(body, &index); err != nil {
		t.Fatalf("parse referrers: %v", err)
	}
	return len(index.Manifests)
}

func seedValidBundleReferrers(t *testing.T, digest name.Digest, repoV2 string, n int) {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	bundlePath := filepath.Join(filepath.Dir(thisFile), "../../../pkg/cosign/testdata/oci-attestation.sigstore.json")
	bundleBytes, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatalf("read test bundle: %v", err)
	}
	if err := ociremote.WriteAttestationNewBundleFormat(digest, bundleBytes, "https://cosign.sigstore.dev/attestation/v1"); err != nil {
		t.Fatalf("write bundle referrer: %v", err)
	}
	listed := referrerDigests(t, repoV2, digest.DigestStr())
	if len(listed) != 1 {
		t.Fatalf("expected 1 bundle referrer, got %d", len(listed))
	}
	req, err := http.NewRequest(http.MethodGet, repoV2+"/manifests/"+listed[0], nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Accept", string(types.OCIManifestSchema1))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("get bundle manifest: %v", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read bundle manifest: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get bundle manifest: status %d: %s", resp.StatusCode, raw)
	}
	var manifest v1.Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("parse bundle manifest: %v", err)
	}
	if manifest.Annotations == nil {
		manifest.Annotations = map[string]string{}
	}
	for i := 1; i < n; i++ {
		manifest.Annotations["org.example.dup"] = strconv.Itoa(i)
		body, err := json.Marshal(manifest)
		if err != nil {
			t.Fatalf("marshal bundle manifest: %v", err)
		}
		putManifest(t, repoV2, body)
	}
	if got := referrerCount(t, repoV2, digest.DigestStr()); got != n {
		t.Fatalf("registry listed %d referrers, seeded %d", got, n)
	}
}

func referrerDigests(t *testing.T, repoV2, digest string) []string {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, repoV2+"/referrers/"+digest, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Accept", string(types.OCIImageIndex))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("list referrers: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read referrers: %v", err)
	}
	var index v1.IndexManifest
	if err := json.Unmarshal(body, &index); err != nil {
		t.Fatalf("parse referrers: %v", err)
	}
	out := make([]string, 0, len(index.Manifests))
	for _, m := range index.Manifests {
		out = append(out, m.Digest.String())
	}
	return out
}

func putManifest(t *testing.T, repoV2 string, body []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, repoV2+"/manifests/referrer", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", string(types.OCIManifestSchema1))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("put manifest: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("put manifest: status %d: %s", resp.StatusCode, b)
	}
}
