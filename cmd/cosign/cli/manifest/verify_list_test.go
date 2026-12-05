// Copyright 2021 The Sigstore Authors.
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
	"reflect"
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
	listSignedImage   = "registry.example/signed:1"
	listUnsignedImage = "registry.example/unsigned:1"
	listInitImage     = "registry.example/unsigned-init:1"
	listSecondImage   = "registry.example/unsigned-b:1"
)

func TestGetImagesFromYamlManifestIncludesListItems(t *testing.T) {
	signedPod := fmt.Sprintf(`
apiVersion: v1
kind: Pod
metadata:
  name: signed
spec:
  containers:
  - name: app
    image: %s
`, listSignedImage)

	testCases := []struct {
		name     string
		manifest string
		want     []string
	}{{
		name: "signed pod and list pod",
		manifest: signedPod + "---\n" + fmt.Sprintf(`
apiVersion: v1
kind: List
items:
- apiVersion: v1
  kind: Pod
  metadata:
    name: hidden
  spec:
    initContainers:
    - name: init
      image: %s
    containers:
    - name: hidden
      image: %s
    - name: sidecar
      image: %s
`, listInitImage, listUnsignedImage, listSecondImage),
		want: []string{listSignedImage, listInitImage, listUnsignedImage, listSecondImage},
	}, {
		name: "deployment list item",
		manifest: fmt.Sprintf(`
apiVersion: v1
kind: List
items:
- apiVersion: apps/v1
  kind: Deployment
  metadata:
    name: hidden
  spec:
    template:
      spec:
        containers:
        - name: hidden
          image: %s
`, listUnsignedImage),
		want: []string{listUnsignedImage},
	}, {
		name: "cronjob list item",
		manifest: fmt.Sprintf(`
apiVersion: v1
kind: List
items:
- apiVersion: batch/v1
  kind: CronJob
  metadata:
    name: hidden
  spec:
    schedule: "* * * * *"
    jobTemplate:
      spec:
        template:
          spec:
            initContainers:
            - name: init
              image: %s
            containers:
            - name: job
              image: %s
`, listInitImage, listUnsignedImage),
		want: []string{listInitImage, listUnsignedImage},
	}, {
		name: "job and daemonset list items",
		manifest: fmt.Sprintf(`
apiVersion: v1
kind: List
items:
- apiVersion: batch/v1
  kind: Job
  metadata:
    name: job
  spec:
    template:
      spec:
        containers:
        - name: job
          image: %s
- apiVersion: apps/v1
  kind: DaemonSet
  metadata:
    name: ds
  spec:
    template:
      spec:
        containers:
        - name: ds
          image: %s
`, listUnsignedImage, listSecondImage),
		want: []string{listUnsignedImage, listSecondImage},
	}, {
		name: "nested list",
		manifest: fmt.Sprintf(`
apiVersion: v1
kind: List
items:
- apiVersion: v1
  kind: List
  items:
  - apiVersion: v1
    kind: Pod
    metadata:
      name: nested
    spec:
      containers:
      - name: nested
        image: %s
`, listUnsignedImage),
		want: []string{listUnsignedImage},
	}, {
		name: "podlist and deploymentlist",
		manifest: fmt.Sprintf(`
apiVersion: v1
kind: PodList
items:
- apiVersion: v1
  kind: Pod
  metadata:
    name: from-pod-list
  spec:
    containers:
    - name: app
      image: %s
---
apiVersion: apps/v1
kind: DeploymentList
items:
- apiVersion: apps/v1
  kind: Deployment
  metadata:
    name: from-deployment-list
  spec:
    template:
      spec:
        containers:
        - name: app
          image: %s
`, listUnsignedImage, listSecondImage),
		want: []string{listUnsignedImage, listSecondImage},
	}, {
		name: "custom resource list item with pod spec",
		manifest: fmt.Sprintf(`
apiVersion: example.com/v1
kind: List
items:
- apiVersion: example.com/v1
  kind: MyApp
  metadata:
    name: custom
  spec:
    containers:
    - name: app
      image: %s
`, listUnsignedImage),
		want: []string{listUnsignedImage},
	}, {
		name: "configmap does not hide a later pod item",
		manifest: fmt.Sprintf(`
apiVersion: v1
kind: List
items:
- apiVersion: v1
  kind: ConfigMap
  metadata:
    name: decoy
  data:
    note: ignore
- apiVersion: v1
  kind: Pod
  metadata:
    name: later
  spec:
    containers:
    - name: app
      image: %s
`, listSignedImage),
		want: []string{listSignedImage},
	}, {
		name:     "json list",
		manifest: fmt.Sprintf(`{"apiVersion":"v1","kind":"List","items":[{"apiVersion":"v1","kind":"Pod","metadata":{"name":"hidden"},"spec":{"containers":[{"name":"hidden","image":%q}]}}]}`, listUnsignedImage),
		want:     []string{listUnsignedImage},
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := getImagesFromYamlManifest([]byte(tc.manifest))
			if err != nil {
				t.Fatalf("getImagesFromYamlManifest returned error: %v", err)
			}
			if !reflect.DeepEqual(tc.want, got) {
				t.Errorf("getImagesFromYamlManifest returned %v, wanted %v", got, tc.want)
			}
		})
	}
}

// TestManifestVerifyChecksListItemImages runs manifest verification on the
// same file a later apply would use. A signed image must not make the command
// succeed while a different image nested in a List is left unchecked.
func TestManifestVerifyChecksListItemImages(t *testing.T) {
	s := httptest.NewServer(registry.New(registry.WithReferrersSupport(true)))
	defer s.Close()

	host := strings.TrimPrefix(s.URL, "http://")
	signed := host + "/signed:latest"
	unsigned := host + "/unsigned:latest"
	for _, image := range []string{signed, unsigned} {
		ref, err := name.ParseReference(image)
		if err != nil {
			t.Fatalf("parsing %s: %v", image, err)
		}
		if err := remote.Write(ref, empty.Image); err != nil {
			t.Fatalf("writing %s: %v", image, err)
		}
	}

	keys, err := cosign.GenerateKeyPair(func(bool) ([]byte, error) { return nil, nil })
	if err != nil {
		t.Fatalf("generating key pair: %v", err)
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
	ko := options.KeyOpts{
		KeyRef:           privateKey,
		PassFunc:         func(bool) ([]byte, error) { return nil, nil },
		SkipConfirmation: true,
	}
	if err := sign.SignCmd(t.Context(), &options.RootOptions{Timeout: options.DefaultTimeout}, ko, options.SignOptions{Upload: true}, []string{signed}); err != nil {
		t.Fatalf("signing %s: %v", signed, err)
	}

	verifyManifest := func(t *testing.T, contents string) error {
		t.Helper()
		path := filepath.Join(t.TempDir(), "manifest.yaml")
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := &VerifyManifestCommand{
			VerifyCommand: verify.VerifyCommand{
				KeyRef:      publicKey,
				IgnoreTlog:  true,
				CheckClaims: true,
			},
		}
		return cmd.Exec(t.Context(), []string{path})
	}

	signedPod := fmt.Sprintf(`
apiVersion: v1
kind: Pod
metadata:
  name: signed
spec:
  containers:
  - name: app
    image: %s
`, signed)

	t.Run("signed pod verifies", func(t *testing.T) {
		if err := verifyManifest(t, signedPod); err != nil {
			t.Fatalf("signed pod: %v", err)
		}
	})

	t.Run("unsigned pod is rejected", func(t *testing.T) {
		manifest := fmt.Sprintf(`
apiVersion: v1
kind: Pod
metadata:
  name: unsigned
spec:
  containers:
  - name: app
    image: %s
`, unsigned)
		err := verifyManifest(t, manifest)
		if err == nil || !strings.Contains(err.Error(), "no valid bundles exist in registry") {
			t.Fatalf("unsigned pod error = %v, want no valid bundles", err)
		}
	})

	mustRejectUnsigned := func(t *testing.T, manifest string) {
		t.Helper()
		err := verifyManifest(t, manifest)
		if err == nil || !strings.Contains(err.Error(), "no valid bundles exist in registry") {
			t.Fatalf("error = %v, want the unsigned image %s to be verified and rejected", err, unsigned)
		}
	}

	mustAcceptSigned := func(t *testing.T, manifest string) {
		t.Helper()
		if err := verifyManifest(t, manifest); err != nil {
			t.Fatalf("signed image %s nested in a list: %v", signed, err)
		}
	}

	t.Run("signed pod beside list deployment", func(t *testing.T) {
		manifest := signedPod + "---\n" + fmt.Sprintf(`
apiVersion: v1
kind: List
items:
- apiVersion: apps/v1
  kind: Deployment
  metadata:
    name: hidden
  spec:
    replicas: 1
    selector:
      matchLabels:
        app: hidden
    template:
      metadata:
        labels:
          app: hidden
      spec:
        containers:
        - name: hidden
          image: %s
`, unsigned)
		mustRejectUnsigned(t, manifest)
	})

	t.Run("signed pod beside list pod", func(t *testing.T) {
		manifest := signedPod + "---\n" + fmt.Sprintf(`
apiVersion: v1
kind: List
items:
- apiVersion: v1
  kind: Pod
  metadata:
    name: hidden
  spec:
    containers:
    - name: hidden
      image: %s
`, unsigned)
		mustRejectUnsigned(t, manifest)
	})

	t.Run("list of signed then unsigned pods", func(t *testing.T) {
		manifest := fmt.Sprintf(`
apiVersion: v1
kind: List
items:
- apiVersion: v1
  kind: Pod
  metadata:
    name: signed
  spec:
    containers:
    - name: app
      image: %s
- apiVersion: v1
  kind: Pod
  metadata:
    name: hidden
  spec:
    containers:
    - name: hidden
      image: %s
`, signed, unsigned)
		mustRejectUnsigned(t, manifest)
	})

	t.Run("list whose only image is signed", func(t *testing.T) {
		manifest := fmt.Sprintf(`
apiVersion: v1
kind: PodList
items:
- apiVersion: v1
  kind: ConfigMap
  metadata:
    name: decoy
  data:
    note: ignore
- apiVersion: v1
  kind: Pod
  metadata:
    name: signed
  spec:
    containers:
    - name: app
      image: %s
`, signed)
		mustAcceptSigned(t, manifest)
	})

	t.Run("nested list", func(t *testing.T) {
		manifest := signedPod + "---\n" + fmt.Sprintf(`
apiVersion: v1
kind: List
items:
- apiVersion: v1
  kind: List
  items:
  - apiVersion: v1
    kind: Pod
    metadata:
      name: nested
    spec:
      containers:
      - name: nested
        image: %s
`, unsigned)
		mustRejectUnsigned(t, manifest)
	})

	t.Run("cronjob init container in a list", func(t *testing.T) {
		manifest := signedPod + "---\n" + fmt.Sprintf(`
apiVersion: v1
kind: List
items:
- apiVersion: batch/v1
  kind: CronJob
  metadata:
    name: hidden
  spec:
    schedule: "* * * * *"
    jobTemplate:
      spec:
        template:
          spec:
            initContainers:
            - name: init
              image: %s
            containers:
            - name: job
              image: %s
`, unsigned, signed)
		mustRejectUnsigned(t, manifest)
	})

	t.Run("json list beside signed pod", func(t *testing.T) {
		manifest := fmt.Sprintf(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"signed"},"spec":{"containers":[{"name":"app","image":%q}]}}
---
{"apiVersion":"v1","kind":"List","items":[{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"hidden"},"spec":{"template":{"spec":{"containers":[{"name":"hidden","image":%q}]}}}}]}
`, signed, unsigned)
		mustRejectUnsigned(t, manifest)
	})
}
