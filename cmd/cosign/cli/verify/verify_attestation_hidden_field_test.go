//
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
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/partial"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/in-toto/in-toto-golang/in_toto"
	slsa02 "github.com/in-toto/in-toto-golang/in_toto/slsa_provenance/v0.2"
	ssldsse "github.com/secure-systems-lab/go-securesystemslib/dsse"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
	sigdsse "github.com/sigstore/sigstore/pkg/signature/dsse"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/sigstore/cosign/v4/pkg/cosign/attestation"
)

const hiddenClaimValue = "smuggled"

const regoRejectHiddenClaim = `package signature

default allow = false

allow {
	not input.predicate.hiddenClaim
}
`

const regoRejectSubjectURI = `package signature

default allow = false

allow {
	not input.subject[0].uri
}
`

// TestVerifyAttestationRejectsClaimsDroppedBeforePolicy runs verify-attestation
// on a locally signed image. The Rego policy rejects predicate.hiddenClaim.
// The command must fail while that claim is in the signed statement, and the
// success path must not print the attestation. The same command must succeed
// for an otherwise identical statement that does not carry the claim.
func TestVerifyAttestationRejectsClaimsDroppedBeforePolicy(t *testing.T) {
	cases := []struct {
		name          string
		predicateType string
		predicateURI  string
		policy        string
		predicate     func(hidden bool) map[string]any
		subjectExtra  func(hidden bool) map[string]any
	}{
		{
			name:          "slsaprovenance",
			predicateType: "slsaprovenance",
			predicateURI:  slsa02.PredicateSLSAProvenance,
			policy:        regoRejectHiddenClaim,
			predicate: func(hidden bool) map[string]any {
				p := map[string]any{
					"builder":   map[string]any{"id": "https://trusted.example/builder"},
					"buildType": "https://example.com/build",
				}
				if hidden {
					p["hiddenClaim"] = hiddenClaimValue
				}
				return p
			},
		},
		{
			name:          "link",
			predicateType: "link",
			predicateURI:  in_toto.PredicateLinkV1,
			policy:        regoRejectHiddenClaim,
			predicate: func(hidden bool) map[string]any {
				p := map[string]any{
					"_type":     "link",
					"name":      "build",
					"materials": map[string]any{},
					"products":  map[string]any{},
					"command":   []any{},
				}
				if hidden {
					p["hiddenClaim"] = hiddenClaimValue
				}
				return p
			},
		},
		{
			name:          "vuln",
			predicateType: "vuln",
			predicateURI:  attestation.CosignVulnProvenanceV01,
			policy:        regoRejectHiddenClaim,
			predicate: func(hidden bool) map[string]any {
				p := map[string]any{
					"invocation": map[string]any{"parameters": nil, "uri": "https://scanner.example", "event_id": "1", "builder.id": "scanner"},
					"scanner": map[string]any{
						"uri": "https://scanner.example", "version": "1",
						"db":     map[string]any{"uri": "https://db.example", "version": "1"},
						"result": map[string]any{},
					},
					"metadata": map[string]any{
						"scanStartedOn":  "2024-01-01T00:00:00Z",
						"scanFinishedOn": "2024-01-01T00:01:00Z",
					},
				}
				if hidden {
					p["hiddenClaim"] = hiddenClaimValue
				}
				return p
			},
		},
		{
			name:          "spdx subject uri",
			predicateType: "spdx",
			predicateURI:  in_toto.PredicateSPDX,
			policy:        regoRejectSubjectURI,
			predicate: func(bool) map[string]any {
				return map[string]any{"spdxVersion": "SPDX-2.3"}
			},
			subjectExtra: subjectURI,
		},
		{
			name:          "cyclonedx subject uri",
			predicateType: "cyclonedx",
			predicateURI:  in_toto.PredicateCycloneDX,
			policy:        regoRejectSubjectURI,
			predicate: func(bool) map[string]any {
				return map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.5"}
			},
			subjectExtra: subjectURI,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			policyPath := writeRejectPolicy(t, tc.policy)
			pub, signer := newSigner(t)

			t.Run("no hidden claim", func(t *testing.T) {
				dir := signedLocalImage(t, signer, tc.predicateURI, tc.predicate(false), nil)
				stdout, stderr, err := execVerifyAttestation(t, dir, pub, tc.predicateType, policyPath)
				if err != nil {
					t.Fatalf("statement without the hidden claim was rejected: %v\nstderr: %s\nstdout: %s", err, stderr, stdout)
				}
				if !strings.Contains(stdout, "payloadType") {
					t.Fatalf("successful verification did not print the signed attestation\nstdout: %s", stdout)
				}
			})

			t.Run("hidden claim", func(t *testing.T) {
				var extra map[string]any
				if tc.subjectExtra != nil {
					extra = tc.subjectExtra(true)
				}
				dir := signedLocalImage(t, signer, tc.predicateURI, tc.predicate(true), extra)
				stdout, stderr, err := execVerifyAttestation(t, dir, pub, tc.predicateType, policyPath)
				if err == nil || strings.Contains(stdout, "payloadType") || strings.Contains(stderr, "Verification for") {
					t.Fatalf("verify-attestation accepted a signed statement whose predicate.hiddenClaim the policy rejects\nerr: %v\nstderr: %s\nstdout: %s", err, stderr, stdout)
				}
			})
		})
	}
}

func execVerifyAttestation(t *testing.T, imageDir, pubKey, predicateType, policyPath string) (stdout, stderr string, err error) {
	t.Helper()
	stdout, stderr, err = captureOutput(func() error {
		cmd := VerifyAttestationCommand{
			KeyRef:        pubKey,
			IgnoreTlog:    true,
			CheckClaims:   true,
			PredicateType: predicateType,
			Policies:      []string{policyPath},
			LocalImage:    true,
			MaxWorkers:    1,
		}
		return cmd.Exec(context.Background(), []string{imageDir})
	})
	return stdout, stderr, err
}

func captureOutput(fn func() error) (stdout, stderr string, err error) {
	outR, outW, pipeErr := os.Pipe()
	if pipeErr != nil {
		return "", "", pipeErr
	}
	errR, errW, pipeErr := os.Pipe()
	if pipeErr != nil {
		return "", "", pipeErr
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = outW, errW
	err = fn()
	outW.Close()
	errW.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	outBytes, _ := io.ReadAll(outR)
	errBytes, _ := io.ReadAll(errR)
	return string(outBytes), string(errBytes), err
}

func subjectURI(hidden bool) map[string]any {
	if !hidden {
		return nil
	}
	return map[string]any{"uri": "https://attacker.example/other"}
}

func signedLocalImage(t *testing.T, signer signature.Signer, predicateURI string, predicate, extraSubject map[string]any) string {
	t.Helper()
	dir := t.TempDir()
	img, err := random.Image(1024, 1)
	if err != nil {
		t.Fatal(err)
	}
	lp, err := layout.Write(dir, empty.Index)
	if err != nil {
		t.Fatal(err)
	}
	if err := lp.WriteImage(img); err != nil {
		t.Fatal(err)
	}
	desc, err := partial.Descriptor(img)
	if err != nil {
		t.Fatal(err)
	}
	desc.Annotations = map[string]string{"kind": "dev.cosignproject.cosign/image"}
	if err := lp.AppendDescriptor(*desc); err != nil {
		t.Fatal(err)
	}
	digest, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}

	subject := map[string]any{
		"name":   "registry.example/app",
		"digest": map[string]string{"sha256": digest.Hex},
	}
	for k, v := range extraSubject {
		subject[k] = v
	}
	stmt := map[string]any{
		"_type":         in_toto.StatementInTotoV01,
		"predicateType": predicateURI,
		"subject":       []any{subject},
		"predicate":     predicate,
	}
	statement, err := json.Marshal(stmt)
	if err != nil {
		t.Fatal(err)
	}
	bundle := signStatementBundle(t, signer, statement)
	bundleHash := writeBlob(t, dir, bundle)

	referrer := map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"subject": map[string]any{
			"mediaType": string(desc.MediaType),
			"digest":    digest.String(),
			"size":      desc.Size,
		},
		"config": map[string]any{
			"mediaType": "application/vnd.oci.empty.v1+json",
			"digest":    "sha256:" + strings.Repeat("0", 64),
			"size":      2,
		},
		"layers": []any{map[string]any{
			"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
			"digest":    bundleHash.String(),
			"size":      len(bundle),
		}},
	}
	referrerBytes, err := json.Marshal(referrer)
	if err != nil {
		t.Fatal(err)
	}
	writeBlob(t, dir, referrerBytes)
	return dir
}

func signStatementBundle(t *testing.T, signer signature.Signer, statement []byte) []byte {
	t.Helper()
	wrapped := sigdsse.WrapSigner(signer, "application/vnd.in-toto+json")
	envBytes, err := wrapped.SignMessage(bytes.NewReader(statement))
	if err != nil {
		t.Fatal(err)
	}
	var env ssldsse.Envelope
	if err := json.Unmarshal(envBytes, &env); err != nil {
		t.Fatal(err)
	}
	if len(env.Signatures) != 1 {
		t.Fatalf("expected one DSSE signature, got %d", len(env.Signatures))
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	if err != nil {
		t.Fatal(err)
	}
	b := &protobundle.Bundle{
		MediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
		VerificationMaterial: &protobundle.VerificationMaterial{
			Content: &protobundle.VerificationMaterial_PublicKey{
				PublicKey: &protocommon.PublicKeyIdentifier{Hint: "test"},
			},
		},
		Content: &protobundle.Bundle_DsseEnvelope{
			DsseEnvelope: &protodsse.Envelope{
				Payload:     payload,
				PayloadType: env.PayloadType,
				Signatures: []*protodsse.Signature{{
					Sig: sig,
				}},
			},
		},
	}
	contents, err := protojson.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return contents
}

func writeBlob(t *testing.T, dir string, data []byte) v1.Hash {
	t.Helper()
	hash, _, err := v1.SHA256(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "blobs", hash.Algorithm, hash.Hex)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return hash
}

func newSigner(t *testing.T) (pubPath string, signer signature.Signer) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sv, err := signature.LoadECDSASignerVerifier(priv, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	signer = sv
	pubKey, err := sv.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := cryptoutils.MarshalPublicKeyToPEM(pubKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	pubPath = filepath.Join(dir, "cosign.pub")
	if err := os.WriteFile(pubPath, pub, 0o644); err != nil {
		t.Fatal(err)
	}
	return pubPath, signer
}

func writeRejectPolicy(t *testing.T, src string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.rego")
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}
