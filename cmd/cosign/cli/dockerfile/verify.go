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

package dockerfile

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/moby/buildkit/frontend/dockerfile/command"
	"github.com/moby/buildkit/frontend/dockerfile/instructions"
	"github.com/moby/buildkit/frontend/dockerfile/parser"
	"github.com/moby/buildkit/frontend/dockerfile/shell"
	"github.com/sigstore/cosign/v4/cmd/cosign/cli/verify"
	"github.com/sigstore/cosign/v4/internal/ui"
)

// VerifyCommand verifies a signature on a supplied container image
// nolint
type VerifyDockerfileCommand struct {
	verify.VerifyCommand
	BaseOnly bool
}

// Exec runs the verification command
func (c *VerifyDockerfileCommand) Exec(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return flag.ErrHelp
	}

	dockerfile, err := os.Open(args[0])
	if err != nil {
		return fmt.Errorf("could not open Dockerfile: %w", err)
	}
	defer dockerfile.Close()

	fc := newFinderCache()
	images, err := fc.getImagesFromDockerfile(ctx, dockerfile)
	if err != nil {
		return fmt.Errorf("failed extracting images from Dockerfile: %w", err)
	}
	if len(images) == 0 {
		return errors.New("no images found in Dockerfile")
	}
	if c.BaseOnly {
		if fc.BaseImage == "" {
			return errors.New("no base image found in Dockerfile")
		}
		images = []string{fc.BaseImage}
	}
	fmt.Fprintf(os.Stderr, "Extracted image(s): %s\n", strings.Join(images, ", "))

	return c.VerifyCommand.Exec(ctx, images)
}

type finderCache struct {
	Env       map[string]string
	Stages    []string
	BaseImage string // image of the last FROM that is not scratch or a stage
	lex       *shell.Lex
}

func newFinderCache() *finderCache {
	return &finderCache{
		Env:    map[string]string{},
		Stages: []string{},
		lex:    shell.NewLex(parser.DefaultEscapeToken),
	}
}

// Stage names are matched case-insensitively, as BuildKit does.
func (fc *finderCache) isStage(input string) bool {
	return slices.ContainsFunc(fc.Stages, func(stage string) bool {
		return strings.EqualFold(stage, input)
	})
}

// getImagesFromDockerfile uses BuildKit's Dockerfile parser so that line
// continuations, the escape directive, comments and heredocs are handled
// exactly as they are when the image is built.
func (fc *finderCache) getImagesFromDockerfile(ctx context.Context, dockerfile io.Reader) ([]string, error) {
	result, err := parser.Parse(dockerfile)
	if err != nil {
		return nil, err
	}
	fc.lex = shell.NewLex(result.EscapeToken)

	var images []string
	for _, node := range result.AST.Children {
		switch strings.ToLower(node.Value) {
		case command.From, command.Copy, command.Run, command.Env, command.Arg:
		default:
			continue
		}
		inst, err := instructions.ParseInstruction(node)
		if err != nil {
			return nil, err
		}
		switch inst := inst.(type) {
		case *instructions.Stage:
			image, err := fc.getImageFromStage(inst, node.Original)
			if err != nil {
				return nil, err
			}
			switch {
			case image == "scratch":
				ui.Infof(ctx, "- scratch image ignored")
			case fc.isStage(image):
				ui.Infof(ctx, "- stage reference ignored: %s", image)
			default:
				images = append(images, image)
				fc.BaseImage = image
			}
			if inst.Name != "" {
				fc.Stages = append(fc.Stages, inst.Name)
			}
		case *instructions.CopyCommand:
			image, err := fc.getImageFromCopy(inst, node.Original)
			if err != nil {
				return nil, err
			}
			if image != "" {
				images = append(images, image)
			}
		case *instructions.RunCommand:
			for _, mount := range instructions.GetMounts(inst) {
				if mount.From == "" || mount.From == "scratch" || fc.isStage(mount.From) {
					continue
				}
				images = append(images, mount.From)
			}
		case *instructions.EnvCommand:
			for _, kv := range inst.Env {
				if inst.Unset {
					delete(fc.Env, kv.Key)
					continue
				}
				value, err := fc.expand(kv.Value)
				if err != nil {
					return nil, err
				}
				fc.Env[kv.Key] = value
			}
		case *instructions.ArgCommand:
			for _, kv := range inst.Args {
				if kv.Value == nil {
					continue
				}
				value, err := fc.expand(*kv.Value)
				if err != nil {
					return nil, err
				}
				fc.Env[kv.Key] = value
			}
		}
	}
	return images, nil
}

func (fc *finderCache) getImageFromStage(stage *instructions.Stage, original string) (string, error) {
	image, err := fc.expand(stage.BaseName)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(image) == "" {
		return "", fmt.Errorf("no image found in line %q (is a build arg missing from the environment?)", original)
	}
	return image, nil
}

func (fc *finderCache) getImageFromCopy(cmd *instructions.CopyCommand, original string) (string, error) {
	if cmd.From == "" {
		return "", nil
	}
	image, err := fc.expand(cmd.From)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(image) == "" {
		return "", fmt.Errorf("no image found for --from in line %q (is a build arg missing from the environment?)", original)
	}
	if fc.isStage(image) {
		return "", nil
	}
	return image, nil
}

// expand substitutes variables the way BuildKit does, looking up values
// declared by ENV and ARG first and then the process environment.
func (fc *finderCache) expand(word string) (string, error) {
	result, _, err := fc.lex.ProcessWord(word, finderEnv{fc.Env})
	return result, err
}

type finderEnv struct {
	vars map[string]string
}

func (e finderEnv) Get(key string) (string, bool) {
	if val, ok := e.vars[key]; ok {
		return val, true
	}
	// NOTE not using pkg/cosign/env due to env not relating to cosign
	//nolint:forbidigo
	return os.LookupEnv(key)
}

func (e finderEnv) Keys() []string {
	return slices.Collect(maps.Keys(e.vars))
}
