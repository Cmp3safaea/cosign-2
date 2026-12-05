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

package manifest

import (
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/sigstore/cosign/v4/cmd/cosign/cli/options"
	"github.com/sigstore/cosign/v4/cmd/cosign/cli/sign"
	"github.com/sigstore/cosign/v4/cmd/cosign/cli/verify"
	"github.com/sigstore/cosign/v4/pkg/cosign"
)

const (
	signedImageName   = "example.test/app:signed"
	unsignedImageName = "example.test/payload:unsigned"
	initImageName     = "example.test/app:init"
)

// podSpecImages is the set of images a pod spec must yield: init containers,
// containers, ephemeral containers, and volume image references.
func podSpecImages(indent, initImage, containerImage, ephemeralImage, volumeImage string) (string, []string) {
	var b strings.Builder
	var want []string
	if initImage != "" {
		fmt.Fprintf(&b, "%sinitContainers:\n%s- name: init\n%s  image: %s\n", indent, indent, indent, initImage)
		want = append(want, initImage)
	}
	fmt.Fprintf(&b, "%scontainers:\n%s- name: app\n%s  image: %s\n", indent, indent, indent, containerImage)
	want = append(want, containerImage)
	if ephemeralImage != "" {
		fmt.Fprintf(&b, "%sephemeralContainers:\n%s- name: debug\n%s  image: %s\n%s  targetContainerName: app\n", indent, indent, indent, ephemeralImage, indent)
		want = append(want, ephemeralImage)
	}
	if volumeImage != "" {
		fmt.Fprintf(&b, "%svolumes:\n%s- name: payload\n%s  image:\n%s    reference: %s\n%s    pullPolicy: IfNotPresent\n", indent, indent, indent, indent, volumeImage, indent)
		want = append(want, volumeImage)
	}
	return b.String(), want
}

func sameImages(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	counts := make(map[string]int, len(want))
	for _, image := range got {
		counts[image]++
	}
	for _, image := range want {
		counts[image]--
	}
	for _, n := range counts {
		if n != 0 {
			return false
		}
	}
	return true
}

func TestGetImagesFromYamlManifestCollectsEphemeralContainersAndImageVolumes(t *testing.T) {
	podSpec, podWant := podSpecImages("  ", initImageName, signedImageName, unsignedImageName, unsignedImageName+"-vol")
	deploySpec, deployWant := podSpecImages("      ", "", signedImageName, unsignedImageName, unsignedImageName+"-vol")
	cronSpec, cronWant := podSpecImages("          ", initImageName, signedImageName, unsignedImageName, unsignedImageName+"-vol")

	tests := []struct {
		name     string
		manifest string
		want     []string
	}{
		{
			name: "pod spec",
			manifest: fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: workload
spec:
%s`, podSpec),
			want: podWant,
		},
		{
			name: "deployment pod template",
			manifest: fmt.Sprintf(`apiVersion: apps/v1
kind: Deployment
metadata:
  name: workload
spec:
  template:
    spec:
%s`, deploySpec),
			want: deployWant,
		},
		{
			name: "cronjob pod template",
			manifest: fmt.Sprintf(`apiVersion: batch/v1
kind: CronJob
metadata:
  name: workload
spec:
  schedule: "* * * * *"
  jobTemplate:
    spec:
      template:
        spec:
%s`, cronSpec),
			want: cronWant,
		},
		{
			name: "empty image volume reference is skipped",
			manifest: fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: workload
spec:
  containers:
  - name: app
    image: %s
  volumes:
  - name: empty
    image:
      reference: ""
`, signedImageName),
			want: []string{signedImageName},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := getImagesFromYamlManifest([]byte(tc.manifest))
			if err != nil {
				t.Fatalf("getImagesFromYamlManifest returned error: %v", err)
			}
			if !sameImages(got, tc.want) {
				t.Fatalf("getImagesFromYamlManifest returned %v, wanted %v", got, tc.want)
			}
		})
	}
}

type registryImages struct {
	signed   string
	unsigned string
	pubKey   string
}

func startRegistryWithSignedImage(t *testing.T) registryImages {
	t.Helper()
	server := httptest.NewServer(registry.New(registry.WithReferrersSupport(true)))
	t.Cleanup(server.Close)

	host := strings.TrimPrefix(server.URL, "http://")
	images := registryImages{
		signed:   host + "/signed:latest",
		unsigned: host + "/unsigned:latest",
	}
	for _, image := range []string{images.signed, images.unsigned} {
		ref, err := name.ParseReference(image)
		if err != nil {
			t.Fatalf("parse reference %s: %v", image, err)
		}
		if err := remote.Write(ref, empty.Image); err != nil {
			t.Fatalf("push %s: %v", image, err)
		}
	}

	keys, err := cosign.GenerateKeyPair(func(bool) ([]byte, error) { return nil, nil })
	if err != nil {
		t.Fatalf("generate key pair: %v", err)
	}
	dir := t.TempDir()
	privateKey := filepath.Join(dir, "cosign.key")
	images.pubKey = filepath.Join(dir, "cosign.pub")
	if err := os.WriteFile(privateKey, keys.PrivateBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(images.pubKey, keys.PublicBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	ko := options.KeyOpts{
		KeyRef:           privateKey,
		PassFunc:         func(bool) ([]byte, error) { return nil, nil },
		SkipConfirmation: true,
	}
	if err := sign.SignCmd(t.Context(), &options.RootOptions{Timeout: options.DefaultTimeout}, ko, options.SignOptions{Upload: true}, []string{images.signed}); err != nil {
		t.Fatalf("sign image: %v", err)
	}
	return images
}

func verifyManifestFile(t *testing.T, pubKey, contents string) error {
	t.Helper()
	path := filepath.Join(t.TempDir(), "manifest.yaml")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := &VerifyManifestCommand{
		VerifyCommand: verify.VerifyCommand{
			KeyRef:      pubKey,
			IgnoreTlog:  true,
			CheckClaims: true,
		},
	}
	return cmd.Exec(t.Context(), []string{path})
}

func TestVerifyManifestRejectsUnverifiedEphemeralContainersAndImageVolumes(t *testing.T) {
	images := startRegistryWithSignedImage(t)

	signedOnly, _ := podSpecImages("  ", "", images.signed, "", "")
	if err := verifyManifestFile(t, images.pubKey, fmt.Sprintf("apiVersion: v1\nkind: Pod\nmetadata:\n  name: signed\nspec:\n%s", signedOnly)); err != nil {
		t.Fatalf("signed container image was not accepted: %v", err)
	}

	type manifestCase struct {
		name     string
		manifest string
	}
	podVolume, _ := podSpecImages("  ", "", images.signed, "", images.unsigned)
	podEphemeral, _ := podSpecImages("  ", "", images.signed, images.unsigned, "")
	deployVolume, _ := podSpecImages("      ", "", images.signed, "", images.unsigned)
	deployEphemeral, _ := podSpecImages("      ", "", images.signed, images.unsigned, "")
	cronVolume, _ := podSpecImages("          ", "", images.signed, "", images.unsigned)
	cronEphemeral, _ := podSpecImages("          ", "", images.signed, images.unsigned, "")
	jobVolume, _ := podSpecImages("      ", "", images.signed, "", images.unsigned)
	daemonVolume, _ := podSpecImages("      ", "", images.signed, "", images.unsigned)
	statefulVolume, _ := podSpecImages("      ", "", images.signed, "", images.unsigned)

	cases := []manifestCase{
		{
			name:     "pod image volume",
			manifest: fmt.Sprintf("apiVersion: v1\nkind: Pod\nmetadata:\n  name: workload\nspec:\n%s", podVolume),
		},
		{
			name:     "pod ephemeral container",
			manifest: fmt.Sprintf("apiVersion: v1\nkind: Pod\nmetadata:\n  name: workload\nspec:\n%s", podEphemeral),
		},
		{
			name: "deployment image volume",
			manifest: fmt.Sprintf(`apiVersion: apps/v1
kind: Deployment
metadata:
  name: workload
spec:
  template:
    spec:
%s`, deployVolume),
		},
		{
			name: "deployment ephemeral container",
			manifest: fmt.Sprintf(`apiVersion: apps/v1
kind: Deployment
metadata:
  name: workload
spec:
  template:
    spec:
%s`, deployEphemeral),
		},
		{
			name: "job image volume",
			manifest: fmt.Sprintf(`apiVersion: batch/v1
kind: Job
metadata:
  name: workload
spec:
  template:
    spec:
%s`, jobVolume),
		},
		{
			name: "daemonset image volume",
			manifest: fmt.Sprintf(`apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: workload
spec:
  template:
    spec:
%s`, daemonVolume),
		},
		{
			name: "statefulset image volume",
			manifest: fmt.Sprintf(`apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: workload
spec:
  template:
    spec:
%s`, statefulVolume),
		},
		{
			name: "cronjob image volume",
			manifest: fmt.Sprintf(`apiVersion: batch/v1
kind: CronJob
metadata:
  name: workload
spec:
  schedule: "* * * * *"
  jobTemplate:
    spec:
      template:
        spec:
%s`, cronVolume),
		},
		{
			name: "cronjob ephemeral container",
			manifest: fmt.Sprintf(`apiVersion: batch/v1
kind: CronJob
metadata:
  name: workload
spec:
  schedule: "* * * * *"
  jobTemplate:
    spec:
      template:
        spec:
%s`, cronEphemeral),
		},
		{
			name: "multi-document manifest",
			manifest: fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: signed-only
spec:
%s---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: workload
spec:
  template:
    spec:
%s`, signedOnly, deployVolume),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyManifestFile(t, images.pubKey, tc.manifest)
			if err == nil {
				t.Fatal("verification succeeded while the manifest names an unsigned image")
			}
			if !strings.Contains(err.Error(), "no valid bundles exist in registry") {
				t.Fatalf("unsigned image was not verified: %v", err)
			}
		})
	}
}
