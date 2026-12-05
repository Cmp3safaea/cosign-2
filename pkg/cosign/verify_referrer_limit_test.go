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

package cosign

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	ggcrlayout "github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/sigstore/cosign/v4/pkg/oci"
	"github.com/sigstore/cosign/v4/pkg/oci/layout"
	ociremote "github.com/sigstore/cosign/v4/pkg/oci/remote"
	"github.com/sigstore/cosign/v4/pkg/oci/signed"
)

// referrerCap matches the signature-layer cap in pkg/oci/remote/signatures.go
// (maxLayers) and pkg/oci/layout/signatures.go. Referrers must be capped the
// same way: one registry fetch per listed manifest, stopped with
// *oci.MaxLayersExceeded before any manifest past the cap is fetched.
const referrerCap = 1000

// digestManifestGets counts GET requests for manifests addressed by digest.
// Those are the per-referrer fetches. The subject tag lookup and the
// referrers index itself are not digest-addressed manifest GETs.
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

type referrerFixture struct {
	server  *httptest.Server
	counter *digestManifestGets
	ref     name.Reference
	digest  name.Digest
	repoV2  string
}

func newReferrerFixture(t *testing.T) *referrerFixture {
	t.Helper()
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
	return &referrerFixture{
		server:  server,
		counter: counter,
		ref:     ref,
		digest:  ref.Context().Digest(desc.Digest.String()),
		repoV2:  server.URL + "/v2/repo",
	}
}

func (f *referrerFixture) putManifest(t *testing.T, body []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, f.repoV2+"/manifests/referrer", bytes.NewReader(body))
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

func (f *referrerFixture) referrerCount(t *testing.T) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, f.repoV2+"/referrers/"+f.digest.DigestStr(), nil)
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
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list referrers: status %d: %s", resp.StatusCode, body)
	}
	var index v1.IndexManifest
	if err := json.Unmarshal(body, &index); err != nil {
		t.Fatalf("parse referrers: %v", err)
	}
	return len(index.Manifests)
}

// seedJunkReferrers publishes manifests that name the subject image but are
// not sigstore bundles. The registry lists every one of them; nothing in the
// manifest body is a bundle layer.
func (f *referrerFixture) seedJunkReferrers(t *testing.T, n int) {
	t.Helper()
	desc, err := remote.Head(f.ref)
	if err != nil {
		t.Fatalf("head subject: %v", err)
	}
	subject := v1.Descriptor{
		MediaType: desc.MediaType,
		Digest:    desc.Digest,
		Size:      desc.Size,
	}
	for i := 0; i < n; i++ {
		manifest := v1.Manifest{
			SchemaVersion: 2,
			MediaType:     types.OCIManifestSchema1,
			ArtifactType:  "application/vnd.example.not-a-bundle",
			Config: v1.Descriptor{
				MediaType: "application/vnd.oci.empty.v1+json",
				Digest:    v1.Hash{Algorithm: "sha256", Hex: "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"},
				Size:      2,
			},
			Layers: []v1.Descriptor{{
				MediaType: "application/octet-stream",
				Digest:    v1.Hash{Algorithm: "sha256", Hex: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
				Size:      0,
			}},
			Subject:     &subject,
			Annotations: map[string]string{"org.example.dup": strconv.Itoa(i)},
		}
		body, err := json.Marshal(manifest)
		if err != nil {
			t.Fatalf("marshal manifest: %v", err)
		}
		f.putManifest(t, body)
	}
	if got := f.referrerCount(t); got != n {
		t.Fatalf("registry listed %d referrers, seeded %d", got, n)
	}
}

// seedValidBundles publishes n referrers whose layers are the shared test
// bundle. Each manifest is distinct, and each one parses as a sigstore bundle.
func (f *referrerFixture) seedValidBundles(t *testing.T, n int) {
	t.Helper()
	if n < 1 {
		t.Fatalf("n = %d", n)
	}
	if err := ociremote.WriteAttestationNewBundleFormat(f.digest, testAttestation, "https://cosign.sigstore.dev/attestation/v1"); err != nil {
		t.Fatalf("write bundle referrer: %v", err)
	}
	listed := f.referrerDigestList(t)
	if len(listed) != 1 {
		t.Fatalf("expected 1 bundle referrer, got %d", len(listed))
	}
	req, err := http.NewRequest(http.MethodGet, f.repoV2+"/manifests/"+listed[0], nil)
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
		f.putManifest(t, body)
	}
	if got := f.referrerCount(t); got != n {
		t.Fatalf("registry listed %d referrers, seeded %d", got, n)
	}
}

func (f *referrerFixture) referrerDigestList(t *testing.T) []string {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, f.repoV2+"/referrers/"+f.digest.DigestStr(), nil)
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

func requireReferrerCap(t *testing.T, err error, fetches int64) {
	t.Helper()
	var exceeded *oci.MaxLayersExceeded
	if !errors.As(err, &exceeded) {
		t.Fatalf("error = %v, want *oci.MaxLayersExceeded (referrer manifest GETs = %d)", err, fetches)
	}
	if !strings.Contains(err.Error(), "exceeded the limit (1000)") {
		t.Fatalf("error = %v, want the signature-layer cap of %d", err, referrerCap)
	}
	// The referrers index already carries the count, the same way a signature
	// manifest carries its layer count. Signature lookup refuses before it
	// reads any layer; referrer lookup must refuse before it fetches any
	// manifest past that index.
	if fetches != 0 {
		t.Fatalf("fetched %d referrer manifests after the index listed more than %d", fetches, referrerCap)
	}
}

func TestGetBundlesAllowsReferrersAtTheLayerCap(t *testing.T) {
	f := newReferrerFixture(t)
	f.seedJunkReferrers(t, referrerCap)

	f.counter.enable()
	_, _, err := GetBundles(context.Background(), f.ref, nil)
	var noMatch *ErrNoMatchingAttestations
	if !errors.As(err, &noMatch) {
		t.Fatalf("GetBundles() = %v, want ErrNoMatchingAttestations for %d non-bundle referrers", err, referrerCap)
	}
	var exceeded *oci.MaxLayersExceeded
	if errors.As(err, &exceeded) {
		t.Fatalf("GetBundles() rejected %d referrers, which is the signature-layer cap", referrerCap)
	}
	if got := f.counter.n.Load(); got != referrerCap {
		t.Fatalf("fetched %d referrer manifests at the cap, want %d", got, referrerCap)
	}
}

func TestGetBundlesRejectsJunkReferrersOverTheLayerCap(t *testing.T) {
	f := newReferrerFixture(t)
	f.seedJunkReferrers(t, referrerCap+1)

	f.counter.enable()
	bundles, _, err := GetBundles(context.Background(), f.ref, nil)
	requireReferrerCap(t, err, f.counter.n.Load())
	if len(bundles) > referrerCap {
		t.Fatalf("GetBundles returned %d bundles", len(bundles))
	}

	f.counter.enable()
	verified, _, err := VerifyImageAttestations(context.Background(), f.ref, &CheckOpts{})
	requireReferrerCap(t, err, f.counter.n.Load())
	if len(verified) != 0 {
		t.Fatalf("VerifyImageAttestations returned %d attestations after the referrer cap", len(verified))
	}
}

func TestGetBundlesRejectsValidBundlesOverTheLayerCap(t *testing.T) {
	f := newReferrerFixture(t)
	f.seedValidBundles(t, referrerCap+1)

	f.counter.enable()
	bundles, _, err := GetBundles(context.Background(), f.ref, nil)
	if err == nil || len(bundles) > referrerCap {
		t.Fatalf("GetBundles() err=%v bundles=%d manifestGETs=%d", err, len(bundles), f.counter.n.Load())
	}
	requireReferrerCap(t, err, f.counter.n.Load())

	f.counter.enable()
	_, _, err = VerifyImageAttestations(context.Background(), f.ref, &CheckOpts{})
	requireReferrerCap(t, err, f.counter.n.Load())
}

func TestGetLocalBundlesRejectsReferrersOverTheLayerCap(t *testing.T) {
	under := writeLocalBundleReferrers(t, referrerCap)
	bundles, _, err := GetLocalBundles(under)
	if err != nil {
		t.Fatalf("GetLocalBundles() at the cap: %v", err)
	}
	if len(bundles) != referrerCap {
		t.Fatalf("GetLocalBundles() = %d bundles, want %d", len(bundles), referrerCap)
	}

	over := writeLocalBundleReferrers(t, referrerCap+1)
	bundles, _, err = GetLocalBundles(over)
	requireReferrerCap(t, err, 0)
	if len(bundles) > referrerCap {
		t.Fatalf("GetLocalBundles kept %d bundles", len(bundles))
	}

	_, _, err = VerifyLocalImageAttestations(context.Background(), over, &CheckOpts{})
	requireReferrerCap(t, err, 0)
}

// writeLocalBundleReferrers builds an OCI layout whose blob directory contains
// n referrer manifests for one image, each pointing at the same bundle layer.
func writeLocalBundleReferrers(t *testing.T, n int) string {
	t.Helper()
	dir := t.TempDir()
	img := signed.Image(empty.Image)
	if err := layout.WriteSignedImage(dir, img); err != nil {
		t.Fatalf("WriteSignedImage: %v", err)
	}
	p, err := ggcrlayout.FromPath(dir)
	if err != nil {
		t.Fatalf("FromPath: %v", err)
	}
	index, err := p.ImageIndex()
	if err != nil {
		t.Fatalf("ImageIndex: %v", err)
	}
	indexManifest, err := index.IndexManifest()
	if err != nil {
		t.Fatalf("IndexManifest: %v", err)
	}
	var target v1.Hash
	var targetSize int64
	var targetMedia types.MediaType
	for _, m := range indexManifest.Manifests {
		if m.Annotations["kind"] == "dev.cosignproject.cosign/image" {
			target = m.Digest
			targetSize = m.Size
			targetMedia = m.MediaType
			break
		}
	}
	if target.String() == "" {
		t.Fatal("layout has no image manifest")
	}

	bundleDigest, _, err := v1.SHA256(bytes.NewReader(testAttestation))
	if err != nil {
		t.Fatalf("hash bundle: %v", err)
	}
	blobsDir := filepath.Join(dir, "blobs", "sha256")
	if err := os.WriteFile(filepath.Join(blobsDir, bundleDigest.Hex), testAttestation, 0o644); err != nil {
		t.Fatalf("write bundle blob: %v", err)
	}

	for i := 0; i < n; i++ {
		manifest := v1.Manifest{
			SchemaVersion: 2,
			MediaType:     types.OCIManifestSchema1,
			ArtifactType:  "application/vnd.dev.sigstore.bundle.v0.3+json",
			Config: v1.Descriptor{
				MediaType: "application/vnd.oci.empty.v1+json",
				Digest:    v1.Hash{Algorithm: "sha256", Hex: "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"},
				Size:      2,
			},
			Layers: []v1.Descriptor{{
				MediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
				Digest:    bundleDigest,
				Size:      int64(len(testAttestation)),
			}},
			Subject: &v1.Descriptor{
				MediaType: targetMedia,
				Digest:    target,
				Size:      targetSize,
			},
			Annotations: map[string]string{"org.example.dup": strconv.Itoa(i)},
		}
		body, err := json.Marshal(manifest)
		if err != nil {
			t.Fatalf("marshal referrer: %v", err)
		}
		sum := sha256.Sum256(body)
		if err := os.WriteFile(filepath.Join(blobsDir, fmt.Sprintf("%x", sum)), body, 0o644); err != nil {
			t.Fatalf("write referrer manifest: %v", err)
		}
	}
	return dir
}
