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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"k8s.io/apimachinery/pkg/util/yaml"

	"github.com/sigstore/cosign/v4/cmd/cosign/cli/verify"
)

// VerifyManifestCommand verifies all image signatures on a supplied k8s resource
type VerifyManifestCommand struct {
	verify.VerifyCommand
}

// Exec runs the verification command
func (c *VerifyManifestCommand) Exec(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return flag.ErrHelp
	}

	manifestPath := args[0]

	err := isExtensionAllowed(manifestPath)
	if err != nil {
		return fmt.Errorf("check if extension is valid: %w", err)
	}
	manifest, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("could not read manifest: %w", err)
	}

	images, err := getImagesFromYamlManifest(manifest)
	if err != nil {
		return fmt.Errorf("unable to extract the container image references in the manifest %w", err)
	}
	if len(images) == 0 {
		return errors.New("no images found in manifest")
	}
	fmt.Fprintf(os.Stderr, "Extracted image(s): %s\n", strings.Join(images, ", "))

	return c.VerifyCommand.Exec(ctx, images)
}

// unionImagesKind is the union type that match PodSpec, PodSpecTemplate, and
// JobSpecTemplate; but filtering all keys except for `Image`.
type unionImagesKind struct {
	Spec struct {
		// PodSpec
		imageContainers `json:",inline"`
		// PodSpecTemplate
		Template struct {
			Spec struct {
				imageContainers `json:",inline"`
			}
		}
		// JobSpecTemplate
		JobTemplate struct {
			Spec struct {
				Template struct {
					Spec struct {
						imageContainers `json:",inline"`
					}
				}
			}
		}
	}
}

// imageContainers is a wrapper for every image a PodSpec pulls:
// `initContainers[].image`, `containers[].image`, `ephemeralContainers[].image`
// and `volumes[].image.reference`.
type imageContainers struct {
	Containers []struct {
		Image string
	}
	InitContainers []struct {
		Image string
	}
	EphemeralContainers []struct {
		Image string
	}
	Volumes []struct {
		Image struct {
			Reference string
		}
	}
}

func (uik *unionImagesKind) images() []string {
	images := []string(nil)
	var addImage = func(ic *imageContainers) {
		for _, c := range ic.InitContainers {
			if len(c.Image) > 0 {
				images = append(images, c.Image)
			}
		}
		for _, c := range ic.Containers {
			if len(c.Image) > 0 {
				images = append(images, c.Image)
			}
		}
		for _, c := range ic.EphemeralContainers {
			if len(c.Image) > 0 {
				images = append(images, c.Image)
			}
		}
		for _, v := range ic.Volumes {
			if len(v.Image.Reference) > 0 {
				images = append(images, v.Image.Reference)
			}
		}
	}

	// Pod
	addImage(&uik.Spec.imageContainers)

	// Deployment, ReplicaSet, StatefulSet, DaemonSet, Job
	addImage(&uik.Spec.Template.Spec.imageContainers)

	// CronJob
	addImage(&uik.Spec.JobTemplate.Spec.Template.Spec.imageContainers)

	return images
}

func getImagesFromYamlManifest(manifest []byte) ([]string, error) {
	dec := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(manifest), 4096)
	var images []string

	for {
		var doc json.RawMessage
		if err := dec.Decode(&doc); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return images, errors.New("unable to decode the manifest")
		}

		ic := unionImagesKind{}
		if err := json.Unmarshal(doc, &ic); err != nil {
			return images, errors.New("unable to decode the manifest")
		}
		docImages := ic.images()

		// Every image named anywhere in the document must have been collected
		// above, otherwise it would be applied without being verified.
		var tree any
		if err := json.Unmarshal(doc, &tree); err != nil {
			return images, errors.New("unable to decode the manifest")
		}
		var fields []imageField
		if root, ok := tree.(map[string]any); ok {
			delete(root, "status")
		}
		if err := findImageFields(tree, "", &fields); err != nil {
			return images, err
		}
		collected := make(map[string]int, len(docImages))
		for _, image := range docImages {
			collected[image]++
		}
		for _, f := range fields {
			if collected[f.image] == 0 {
				return images, fmt.Errorf("image %q at %s is not in a supported pod spec field", f.image, f.path)
			}
			collected[f.image]--
		}

		images = append(images, docImages...)
	}

	return images, nil
}

type imageField struct {
	path  string
	image string
}

// findImageFields walks a decoded document and records every non-empty value
// under a key matching "image", and every "reference" of an "image" object.
// Keys are matched case-insensitively because encoding/json matches struct
// fields that way.
func findImageFields(node any, path string, fields *[]imageField) error {
	switch n := node.(type) {
	case map[string]any:
		keys := make([]string, 0, len(n))
		for k := range n {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			p := path + "." + k
			if strings.EqualFold(k, "image") {
				if err := addImageField(n[k], p, fields); err != nil {
					return err
				}
			}
			if err := findImageFields(n[k], p, fields); err != nil {
				return err
			}
		}
	case []any:
		for i, v := range n {
			if err := findImageFields(v, fmt.Sprintf("%s[%d]", path, i), fields); err != nil {
				return err
			}
		}
	}
	return nil
}

func addImageField(value any, path string, fields *[]imageField) error {
	switch v := value.(type) {
	case nil:
		return nil
	case string:
		if v != "" {
			*fields = append(*fields, imageField{path: path, image: v})
		}
		return nil
	case map[string]any:
		hasReference := false
		for k, ref := range v {
			if !strings.EqualFold(k, "reference") {
				continue
			}
			hasReference = true
			switch r := ref.(type) {
			case nil:
			case string:
				if r != "" {
					*fields = append(*fields, imageField{path: path + "." + k, image: r})
				}
			default:
				return fmt.Errorf("unsupported image reference at %s.%s", path, k)
			}
		}
		if !hasReference && len(v) > 0 {
			return fmt.Errorf("unsupported image value at %s", path)
		}
		return nil
	default:
		return fmt.Errorf("unsupported image value at %s", path)
	}
}

func isExtensionAllowed(ext string) error {
	allowedExtensions := allowedExtensionsForManifest()
	for _, v := range allowedExtensions {
		if strings.EqualFold(filepath.Ext(strings.TrimSpace(ext)), v) {
			return nil
		}
	}
	return fmt.Errorf("only %v manifests are supported at this time", allowedExtensions)
}

func allowedExtensionsForManifest() []string {
	return []string{".yaml", ".yml"}
}
