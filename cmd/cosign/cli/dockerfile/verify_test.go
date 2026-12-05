// Copyright 2021 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package dockerfile

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/sigstore/cosign/v4/cmd/cosign/cli/options"
	"github.com/sigstore/cosign/v4/cmd/cosign/cli/sign"
	cliverify "github.com/sigstore/cosign/v4/cmd/cosign/cli/verify"
	"github.com/sigstore/cosign/v4/pkg/cosign"
)

func TestGetImagesFromDockerfile(t *testing.T) {
	testCases := []struct {
		name         string
		fileContents string
		env          map[string]string
		expected     []string
	}{
		{
			name:         "plain",
			fileContents: `FROM gcr.io/test/image`,
			expected:     []string{"gcr.io/test/image"},
		},
		{
			name:         "tag",
			fileContents: `FROM gcr.io/test/image:latest`,
			expected:     []string{"gcr.io/test/image:latest"},
		},
		{
			name:         "tag with as",
			fileContents: `FROM gcr.io/test/image:1.16.5 as build`,
			expected:     []string{"gcr.io/test/image:1.16.5"},
		},
		{
			name:         "digest",
			fileContents: `FROM gcr.io/test/image@sha256:d131624e6f5d8695e9aea7a0439f7bac0fcc50051282e0c3d4d627cab8845ba5`,
			expected:     []string{"gcr.io/test/image@sha256:d131624e6f5d8695e9aea7a0439f7bac0fcc50051282e0c3d4d627cab8845ba5"},
		},
		{
			name:         "fancy-from",
			fileContents: `FROM --platform=linux/arm64 gcr.io/fancy/test/image AS fancy`,
			expected:     []string{"gcr.io/fancy/test/image"},
		},
		{
			name: "multistage",
			fileContents: `FROM build_image_1
			RUN script1
			FROM build_image_2
			RUN script2
			FROM runtime_image
			CMD bin`,
			expected: []string{"build_image_1", "build_image_2", "runtime_image"},
		},
		{
			name:         "with-arg",
			fileContents: `FROM gcr.io/${TEST_IMAGE_REPO_PATH}`,
			env: map[string]string{
				"TEST_IMAGE_REPO_PATH": "env/var/test/repo",
			},
			expected: []string{"gcr.io/env/var/test/repo"},
		},
		{
			name: "with-value-from-arg",
			fileContents: `ARG IMAGE=gcr.io/someorg/someimage
FROM ${IMAGE}`,
			expected: []string{"gcr.io/someorg/someimage"},
		},
		{
			name: "with-value-from-env",
			fileContents: `ENV IMAGE=gcr.io/someorg/someimage
FROM ${IMAGE}`,
			expected: []string{"gcr.io/someorg/someimage"},
		},
		{
			name: "with-multiple-values-from-env",
			fileContents: `ENV IMAGE_ONE=gcr.io/someorg/someimage IMAGE_TWO=gcr.io/someorg/coolimage
FROM ${IMAGE_ONE}
FROM ${IMAGE_TWO}`,
			expected: []string{"gcr.io/someorg/someimage", "gcr.io/someorg/coolimage"},
		},
		{
			name: "with-value-from-arg-from-env",
			fileContents: `ARG IMAGE=${THING}
FROM ${IMAGE}`,
			expected: []string{"gcr.io/someorg/coolimage"},
			env: map[string]string{
				"THING": "gcr.io/someorg/coolimage",
			},
		},
		{
			name:         "image-in-copy",
			fileContents: `COPY --from=gcr.io/someorg/someimage /var/www/html /app`,
			expected:     []string{"gcr.io/someorg/someimage"},
		},
		{
			name: "image-in-copy-with-env",
			fileContents: `ENV IMAGE_HERE=gcr.io/someorg/someimage
COPY --from=${IMAGE_HERE} /var/www/html /app`,
			expected: []string{"gcr.io/someorg/someimage"},
		},
		{
			name: "copy-dont-include-prepare-stage-as-images",
			fileContents: `FROM gcr.io/someorg/coolimage AS prepare
FROM gcr.io/someorg/someimage AS final
COPY --from=prepare /app /app`,
			expected: []string{"gcr.io/someorg/coolimage", "gcr.io/someorg/someimage"},
		},
		{
			name: "from-references-previous-stage",
			fileContents: `FROM gcr.io/someorg/baseimage AS base_image
			RUN customize
			FROM base_image`,
			expected: []string{"gcr.io/someorg/baseimage"},
		},
		{
			name: "gauntlet",
			fileContents: `FROM gcr.io/${TEST_IMAGE_REPO_PATH}/one AS one
RUN script1
FROM gcr.io/$TEST_IMAGE_REPO_PATH/${TEST_SUBREPO}:latest
RUN script2
FROM --platform=linux/amd64 gcr.io/${TEST_IMAGE_REPO_PATH}/$TEST_RUNTIME_SUBREPO
COPY --from=gcr.io/someorg/someimage /etc/config /app/etc/config
CMD bin`,
			env: map[string]string{
				"TEST_IMAGE_REPO_PATH": "gauntlet/test",
				"TEST_SUBREPO":         "two",
				"TEST_RUNTIME_SUBREPO": "runtime",
				"SOMETHING_ELSE":       "something/else",
			},
			expected: []string{"gcr.io/gauntlet/test/one", "gcr.io/gauntlet/test/two:latest", "gcr.io/gauntlet/test/runtime", "gcr.io/someorg/someimage"},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				os.Setenv(k, v)
				defer os.Unsetenv(k)
			}
			fc := newFinderCache()
			ctx := context.Background()
			got, err := fc.getImagesFromDockerfile(ctx, strings.NewReader(tc.fileContents))
			if err != nil {
				t.Fatalf("getImagesFromDockerfile returned error: %v", err)
			}
			if !reflect.DeepEqual(tc.expected, got) {
				t.Errorf("getImagesFromDockerfile returned %v, wanted %v", got, tc.expected)
			}
		})
	}
}

func TestGetImagesFromDockerfileInvalidFromLines(t *testing.T) {
	testCases := []struct {
		name         string
		fileContents string
	}{
		{
			name: "unresolvable-build-arg",
			fileContents: `ARG BASE_IMAGE
FROM ${BASE_IMAGE}`,
		},
		{
			name:         "missing-stage-name-after-as",
			fileContents: `FROM gcr.io/test/image AS`,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			fc := newFinderCache()
			ctx := context.Background()
			got, err := fc.getImagesFromDockerfile(ctx, strings.NewReader(tc.fileContents))
			if err == nil {
				t.Errorf("getImagesFromDockerfile returned %v, wanted an error", got)
			}
		})
	}
}

// TestVerifyDockerfileContinuedImages signs one image and leaves another unsigned,
// then runs dockerfile verification on Dockerfiles BuildKit joins before COPY and
// FROM parsing. Verification must fail when a continued line names the unsigned
// image, and succeed when every continued image is the signed one. A stage name
// reached only through a continued COPY --from is not an image and must not be
// verified.
func TestVerifyDockerfileContinuedImages(t *testing.T) {
	server := httptest.NewServer(registry.New(registry.WithReferrersSupport(true)))
	t.Cleanup(server.Close)
	host := strings.TrimPrefix(server.URL, "http://")
	signed := host + "/signed:latest"
	unsigned := host + "/unsigned:latest"
	for _, image := range []string{signed, unsigned} {
		ref, err := name.ParseReference(image)
		if err != nil {
			t.Fatal(err)
		}
		if err := remote.Write(ref, empty.Image); err != nil {
			t.Fatal(err)
		}
	}

	keys, err := cosign.GenerateKeyPair(func(bool) ([]byte, error) { return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	privateKey := filepath.Join(dir, "cosign.key")
	publicKey := filepath.Join(dir, "cosign.pub")
	if err := os.WriteFile(privateKey, keys.PrivateBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(publicKey, keys.PublicBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := sign.SignCmd(t.Context(), &options.RootOptions{Timeout: options.DefaultTimeout}, options.KeyOpts{
		KeyRef:           privateKey,
		PassFunc:         func(bool) ([]byte, error) { return nil, nil },
		SkipConfirmation: true,
	}, options.SignOptions{Upload: true}, []string{signed}); err != nil {
		t.Fatal(err)
	}

	newCmd := func() *VerifyDockerfileCommand {
		return &VerifyDockerfileCommand{
			VerifyCommand: cliverify.VerifyCommand{
				KeyRef:      publicKey,
				IgnoreTlog:  true,
				CheckClaims: true,
			},
		}
	}
	unsignedHead := strings.TrimSuffix(unsigned, "d:latest")

	cases := []struct {
		name          string
		dockerfile    string
		wantErr       bool
		wantExtracted []string
		rejectExtract []string
	}{
		{
			name: "same line copy from unsigned is rejected",
			dockerfile: fmtDockerfile(`
FROM %s
COPY --from=%s /src /dest
`, signed, unsigned),
			wantErr:       true,
			wantExtracted: []string{signed, unsigned},
		},
		{
			name: "continued copy from unsigned is rejected",
			dockerfile: fmtDockerfile(`
FROM %s
COPY \
  --from=%s /src /dest
`, signed, unsigned),
			wantErr:       true,
			wantExtracted: []string{signed, unsigned},
		},
		{
			name: "lowercase continued copy from unsigned is rejected",
			dockerfile: fmtDockerfile(`
FROM %s
copy \
	--from=%s /src /dest
`, signed, unsigned),
			wantErr:       true,
			wantExtracted: []string{signed, unsigned},
		},
		{
			name: "copy flag then continued from unsigned is rejected",
			dockerfile: fmtDockerfile(`
FROM %s
COPY --chown=root:root \
  --from=%s /src /dest
`, signed, unsigned),
			wantErr:       true,
			wantExtracted: []string{signed, unsigned},
		},
		{
			name: "comment and blank line inside continued copy are joined",
			dockerfile: fmtDockerfile(`
FROM %s
COPY \
  # not an instruction
  \

  --from=%s /src /dest
`, signed, unsigned),
			wantErr:       true,
			wantExtracted: []string{signed, unsigned},
		},
		{
			name:          "image name split by continuation is joined before verification",
			dockerfile:    "FROM " + signed + "\nCOPY --from=" + unsignedHead + "\\\nd:latest /src /dest\n",
			wantErr:       true,
			wantExtracted: []string{signed, unsigned},
		},
		{
			name:          "escape directive continuation still names the unsigned image",
			dockerfile:    "# escape=" + "`\nFROM " + signed + "\nCOPY " + "`\n  --from=" + unsigned + " /src /dest\n",
			wantErr:       true,
			wantExtracted: []string{signed, unsigned},
		},
		{
			name: "continued copy of the signed image is verified",
			dockerfile: fmtDockerfile(`
FROM scratch
COPY \
  --from=%s /src /dest
`, signed),
			wantErr:       false,
			wantExtracted: []string{signed},
		},
		{
			name: "continued from of the signed image is verified",
			dockerfile: fmtDockerfile(`
FROM \
  %s
`, signed),
			wantErr:       false,
			wantExtracted: []string{signed},
		},
		{
			name: "continued from of the unsigned image is rejected",
			dockerfile: fmtDockerfile(`
FROM \
  %s
`, unsigned),
			wantErr:       true,
			wantExtracted: []string{unsigned},
		},
		{
			name: "continued arg value is expanded before verification",
			dockerfile: fmtDockerfile(`
ARG \
  IMAGE=%s
FROM ${IMAGE}
`, unsigned),
			wantErr:       true,
			wantExtracted: []string{unsigned},
		},
		{
			name: "continued env value used by copy from is verified",
			dockerfile: fmtDockerfile(`
FROM %s
ENV \
  IMAGE=%s
COPY \
  --from=${IMAGE} /src /dest
`, signed, unsigned),
			wantErr:       true,
			wantExtracted: []string{signed, unsigned},
		},
		{
			name: "continued copy from a stage name is not an image",
			dockerfile: fmtDockerfile(`
FROM %s AS builder
COPY \
  --from=builder /src /dest
`, signed),
			wantErr:       false,
			wantExtracted: []string{signed},
			rejectExtract: []string{"builder"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "Dockerfile")
			if err := os.WriteFile(path, []byte(tc.dockerfile), 0o644); err != nil {
				t.Fatal(err)
			}
			stderr, err := execDockerfileVerify(t, newCmd(), path)
			extracted := extractedImageLine(stderr)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("verification succeeded for %q; extracted %q\nstderr:\n%s", tc.name, extracted, stderr)
				}
			} else if err != nil {
				t.Fatalf("verification failed for %q: %v\nextracted %q\nstderr:\n%s", tc.name, err, extracted, stderr)
			}
			for _, image := range tc.wantExtracted {
				if !strings.Contains(extracted, image) {
					t.Fatalf("extracted images %q, wanted %q in them\nstderr:\n%s\nerr: %v", extracted, image, stderr, err)
				}
			}
			for _, image := range tc.rejectExtract {
				if strings.Contains(extracted, image) {
					t.Fatalf("extracted images %q, which includes %q\nstderr:\n%s", extracted, image, stderr)
				}
			}
		})
	}
}

func execDockerfileVerify(t *testing.T, cmd *VerifyDockerfileCommand, dockerfile string) (string, error) {
	t.Helper()
	orig := os.Stderr
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	os.Stderr = writer
	defer func() { os.Stderr = orig }()
	execErr := cmd.Exec(context.Background(), []string{dockerfile})
	writer.Close()
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, reader); err != nil {
		t.Fatal(err)
	}
	return buf.String(), execErr
}

func extractedImageLine(stderr string) string {
	for _, line := range strings.Split(stderr, "\n") {
		if strings.HasPrefix(line, "Extracted image(s):") {
			return strings.TrimPrefix(line, "Extracted image(s): ")
		}
	}
	return ""
}

func fmtDockerfile(format string, args ...any) string {
	return strings.TrimLeft(fmt.Sprintf(format, args...), "\n")
}
