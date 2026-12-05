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

package verify

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	ggcrlayout "github.com/google/go-containerregistry/pkg/v1/layout"
	gcrMutate "github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	v1static "github.com/google/go-containerregistry/pkg/v1/static"
	v1types "github.com/google/go-containerregistry/pkg/v1/types"
	ssldsse "github.com/secure-systems-lab/go-securesystemslib/dsse"
	"github.com/sigstore/cosign/v4/pkg/oci/layout"
	ociremote "github.com/sigstore/cosign/v4/pkg/oci/remote"
	"github.com/sigstore/cosign/v4/pkg/oci/signed"
	"github.com/sigstore/cosign/v4/pkg/types"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	"github.com/sigstore/sigstore/pkg/signature/payload"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
)

// TestVerifyPrintsVerifiedImageDigest checks that cosign verify reports the
// digest of the image that was verified. A statement may list other subjects
// and other digest algorithms; those values must not become
// critical.image.docker-manifest-digest.
func TestVerifyPrintsVerifiedImageDigest(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	keyPath := writePublicKey(t, key)

	verifiedImg, err := random.Image(128, 2)
	require.NoError(t, err)
	verifiedDigest, err := verifiedImg.Digest()
	require.NoError(t, err)
	otherImg, err := random.Image(256, 3)
	require.NoError(t, err)
	otherDigest, err := otherImg.Digest()
	require.NoError(t, err)
	require.NotEqual(t, verifiedDigest.String(), otherDigest.String())

	otherAlg := sha512.Sum512([]byte("other-algorithm"))
	statement := statementWithSubjects(t, []subjectDigest{
		{
			name: "other",
			digest: map[string]string{
				otherDigest.Algorithm: otherDigest.Hex,
				"sha512":              hexEncode(otherAlg[:]),
			},
		},
		{
			name:   "verified",
			digest: map[string]string{verifiedDigest.Algorithm: verifiedDigest.Hex},
		},
	})
	bundle := signStatement(t, key, statement)

	t.Run("registry referrer", func(t *testing.T) {
		s := httptest.NewServer(registry.New(registry.WithReferrersSupport(true)))
		t.Cleanup(s.Close)
		host := strings.TrimPrefix(s.URL, "http://")

		verifiedRef, err := name.ParseReference(host + "/app:v1")
		require.NoError(t, err)
		require.NoError(t, remote.Write(verifiedRef, verifiedImg))
		otherRef, err := name.ParseReference(host + "/other:v1")
		require.NoError(t, err)
		require.NoError(t, remote.Write(otherRef, otherImg))

		pushed, err := remote.Image(verifiedRef)
		require.NoError(t, err)
		pushedDigest, err := pushed.Digest()
		require.NoError(t, err)
		require.Equal(t, verifiedDigest, pushedDigest)

		attachBundleReferrer(t, verifiedRef.Context().Digest(verifiedDigest.String()), bundle)
		stdout := runVerify(t, VerifyCommand{
			KeyRef:      keyPath,
			IgnoreTlog:  true,
			CheckClaims: true,
			Output:      "json",
		}, verifiedRef.String())
		requirePrintedDigest(t, stdout, verifiedDigest)
	})

	t.Run("local image", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, layout.WriteSignedImage(dir, signed.Image(verifiedImg)))
		layoutDigest := layoutImageDigest(t, dir)
		require.Equal(t, verifiedDigest, layoutDigest)
		attachLocalBundleReferrer(t, dir, layoutDigest, bundle)
		stdout := runVerify(t, VerifyCommand{
			KeyRef:      keyPath,
			IgnoreTlog:  true,
			CheckClaims: true,
			Output:      "json",
			LocalImage:  true,
		}, dir)
		requirePrintedDigest(t, stdout, verifiedDigest)
	})
}

type subjectDigest struct {
	name   string
	digest map[string]string
}

func statementWithSubjects(t *testing.T, subjects []subjectDigest) []byte {
	t.Helper()
	encoded := make([]map[string]any, 0, len(subjects))
	for _, subject := range subjects {
		encoded = append(encoded, map[string]any{
			"name":        subject.name,
			"digest":      subject.digest,
			"annotations": map[string]any{},
		})
	}
	raw, err := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v0.1",
		"subject":       encoded,
		"predicateType": types.CosignSignPredicateType,
		"predicate":     map[string]any{},
	})
	require.NoError(t, err)
	return raw
}

func signStatement(t *testing.T, key *ecdsa.PrivateKey, statement []byte) *protobundle.Bundle {
	t.Helper()
	paeDigest := sha256.Sum256(ssldsse.PAE(types.IntotoPayloadType, statement))
	sig, err := ecdsa.SignASN1(rand.Reader, key, paeDigest[:])
	require.NoError(t, err)
	return &protobundle.Bundle{
		MediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
		VerificationMaterial: &protobundle.VerificationMaterial{
			Content: &protobundle.VerificationMaterial_PublicKey{
				PublicKey: &protocommon.PublicKeyIdentifier{Hint: "test"},
			},
		},
		Content: &protobundle.Bundle_DsseEnvelope{
			DsseEnvelope: &protodsse.Envelope{
				PayloadType: types.IntotoPayloadType,
				Payload:     statement,
				Signatures:  []*protodsse.Signature{{Sig: sig}},
			},
		},
	}
}

func writePublicKey(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	publicKey, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "cosign.pub")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicKey}), 0o600))
	return path
}

func attachBundleReferrer(t *testing.T, digest name.Digest, bundle *protobundle.Bundle) {
	t.Helper()
	bundleBytes, err := protojson.Marshal(bundle)
	require.NoError(t, err)
	layer := v1static.NewLayer(bundleBytes, v1types.MediaType(bundle.MediaType))
	require.NoError(t, ociremote.WriteReferrer(digest, bundle.MediaType, []v1.Layer{layer}, nil))
}

func runVerify(t *testing.T, cmd VerifyCommand, image string) string {
	t.Helper()
	stdout := captureStdout(t, func() {
		err := cmd.Exec(t.Context(), []string{image})
		require.NoError(t, err)
	})
	return stdout
}

func requirePrintedDigest(t *testing.T, stdout string, verified v1.Hash) {
	t.Helper()
	start := strings.Index(stdout, "[")
	end := strings.LastIndex(stdout, "]")
	require.GreaterOrEqual(t, start, 0, "verification produced no JSON array: %s", stdout)
	require.Greater(t, end, start, "verification produced no JSON array: %s", stdout)

	var got []payload.SimpleContainerImage
	require.NoError(t, json.Unmarshal([]byte(stdout[start:end+1]), &got), "stdout: %s", stdout)
	require.NotEmpty(t, got)
	for i, image := range got {
		require.Equal(t, verified.String(), image.Critical.Image.DockerManifestDigest,
			"result %d reports a digest other than the image that was verified; stdout: %s", i, stdout)
	}
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	reader, writer, err := os.Pipe()
	require.NoError(t, err)
	orig := os.Stdout
	os.Stdout = writer
	defer func() { os.Stdout = orig }()

	out := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, reader)
		out <- buf.String()
	}()
	fn()
	require.NoError(t, writer.Close())
	os.Stdout = orig
	return <-out
}

func layoutImageDigest(t *testing.T, dir string) v1.Hash {
	t.Helper()
	p, err := ggcrlayout.FromPath(dir)
	require.NoError(t, err)
	index, err := p.ImageIndex()
	require.NoError(t, err)
	manifest, err := index.IndexManifest()
	require.NoError(t, err)
	for _, desc := range manifest.Manifests {
		if desc.Annotations["kind"] == "dev.cosignproject.cosign/image" {
			return desc.Digest
		}
	}
	t.Fatal("local layout has no image")
	return v1.Hash{}
}

func attachLocalBundleReferrer(t *testing.T, dir string, target v1.Hash, bundle *protobundle.Bundle) {
	t.Helper()
	p, err := ggcrlayout.FromPath(dir)
	require.NoError(t, err)
	bundleBytes, err := protojson.Marshal(bundle)
	require.NoError(t, err)
	layer := v1static.NewLayer(bundleBytes, v1types.MediaType(bundle.MediaType))
	referrer, err := gcrMutate.AppendLayers(empty.Image, layer)
	require.NoError(t, err)
	require.NoError(t, p.AppendImage(referrer))

	referrerManifest, err := referrer.Manifest()
	require.NoError(t, err)
	referrerManifest.Subject = &v1.Descriptor{
		MediaType: "application/vnd.oci.image.manifest.v1+json",
		Digest:    target,
		Size:      targetSize(t, dir, target),
	}
	manifestBytes, err := json.Marshal(referrerManifest)
	require.NoError(t, err)
	sum := sha256.Sum256(manifestBytes)
	blobPath := filepath.Join(dir, "blobs", "sha256", hexEncode(sum[:]))
	require.NoError(t, os.WriteFile(blobPath, manifestBytes, 0o644))
}

func targetSize(t *testing.T, dir string, target v1.Hash) int64 {
	t.Helper()
	info, err := os.Stat(filepath.Join(dir, "blobs", target.Algorithm, target.Hex))
	require.NoError(t, err)
	return info.Size()
}

func hexEncode(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = digits[v>>4]
		out[i*2+1] = digits[v&0x0f]
	}
	return string(out)
}
