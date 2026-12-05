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
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/stretchr/testify/require"

	"github.com/sigstore/cosign/v4/cmd/cosign/cli/options"
	"github.com/sigstore/cosign/v4/cmd/cosign/cli/sign"
	"github.com/sigstore/cosign/v4/cmd/cosign/cli/verify"
	"github.com/sigstore/cosign/v4/pkg/cosign"
)

// TestDockerfileVerifyBaseImageOnlyUsesLastFrom checks that
// `cosign dockerfile verify --base-image-only` verifies the last FROM image.
// COPY --from images are not the base image of the final stage, so they must
// not be the image that satisfies the check.
func TestDockerfileVerifyBaseImageOnlyUsesLastFrom(t *testing.T) {
	s := httptest.NewServer(registry.New(registry.WithReferrersSupport(true)))
	t.Cleanup(s.Close)

	host := strings.TrimPrefix(s.URL, "http://")
	signed := host + "/signed:latest"
	unsigned := host + "/unsigned:latest"
	for _, image := range []string{signed, unsigned} {
		ref, err := name.ParseReference(image)
		require.NoError(t, err)
		require.NoError(t, remote.Write(ref, empty.Image))
	}

	keys, err := cosign.GenerateKeyPair(func(bool) ([]byte, error) { return nil, nil })
	require.NoError(t, err)
	dir := t.TempDir()
	privateKey := filepath.Join(dir, "cosign.key")
	publicKey := filepath.Join(dir, "cosign.pub")
	require.NoError(t, os.WriteFile(privateKey, keys.PrivateBytes, 0o600))
	require.NoError(t, os.WriteFile(publicKey, keys.PublicBytes, 0o600))

	ko := options.KeyOpts{
		KeyRef:           privateKey,
		PassFunc:         func(bool) ([]byte, error) { return nil, nil },
		SkipConfirmation: true,
	}
	require.NoError(t, sign.SignCmd(t.Context(), &options.RootOptions{Timeout: options.DefaultTimeout}, ko, options.SignOptions{Upload: true}, []string{signed}))

	// The signed image must verify and the unsigned image must not. The
	// Dockerfile cases below use that difference to see which reference
	// --base-image-only actually checked.
	direct := &verify.VerifyCommand{KeyRef: publicKey, IgnoreTlog: true, CheckClaims: true}
	require.NoError(t, direct.Exec(t.Context(), []string{signed}))
	unsignedErr := direct.Exec(t.Context(), []string{unsigned})
	require.ErrorContains(t, unsignedErr, "no valid bundles exist in registry")

	t.Run("unsigned final FROM followed by signed COPY --from", func(t *testing.T) {
		// Final stage base is unsigned. A later COPY --from names the signed image.
		contents := fmt.Sprintf("FROM %s AS build\nFROM %s\nCOPY --from=%s /src /dest\n", signed, unsigned, signed)
		dockerfile := writeDockerfile(t, contents)
		err, logs := runDockerfileBaseImageVerify(t, publicKey, dockerfile)
		if err == nil {
			t.Fatalf("base-image-only succeeded for a final FROM that is unsigned (%s); command output:\n%s", unsigned, logs)
		}
		extracted := "Extracted image(s): " + unsigned
		if !strings.Contains(logs, extracted) {
			t.Fatalf("base-image-only did not verify the final FROM %s (missing %q); err=%v output:\n%s", unsigned, extracted, err, logs)
		}
		require.ErrorContains(t, err, "no valid bundles exist in registry")
	})

	t.Run("signed final FROM followed by unsigned COPY --from", func(t *testing.T) {
		// Final stage base is signed. An earlier unsigned FROM and a later
		// unsigned COPY --from must not be selected.
		contents := fmt.Sprintf("FROM %s AS build\nFROM %s\nCOPY --from=%s /src /dest\n", unsigned, signed, unsigned)
		dockerfile := writeDockerfile(t, contents)
		err, logs := runDockerfileBaseImageVerify(t, publicKey, dockerfile)
		if err != nil {
			t.Fatalf("base-image-only rejected a signed final FROM (%s); err=%v output:\n%s", signed, err, logs)
		}
		extracted := "Extracted image(s): " + signed
		if !strings.Contains(logs, extracted) {
			t.Fatalf("base-image-only did not verify the final FROM %s (missing %q); output:\n%s", signed, extracted, logs)
		}
	})
}

func writeDockerfile(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "Dockerfile")
	require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))
	return path
}

func runDockerfileBaseImageVerify(t *testing.T, publicKey, dockerfile string) (error, string) {
	t.Helper()
	reader, writer, err := os.Pipe()
	require.NoError(t, err)
	origStderr := os.Stderr
	os.Stderr = writer
	defer func() { os.Stderr = origStderr }()

	cmd := Dockerfile()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{
		"verify",
		"--base-image-only",
		"--key", publicKey,
		"--rekor-threshold", "0",
		dockerfile,
	})
	execErr := cmd.ExecuteContext(t.Context())

	require.NoError(t, writer.Close())
	os.Stderr = origStderr
	var logs bytes.Buffer
	_, copyErr := io.Copy(&logs, reader)
	require.NoError(t, copyErr)
	require.NoError(t, reader.Close())
	if out.Len() > 0 {
		logs.WriteString(out.String())
	}
	return execErr, logs.String()
}
