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

package gitlab

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	gitlab "gitlab.com/gitlab-org/api/client-go/v3"

	"github.com/sigstore/cosign/v4/pkg/cosign/env"
)

func TestIsGroup(t *testing.T) {
	tests := []struct {
		name           string
		ref            string
		projectStatus  int
		groupStatus    int
		expectedResult bool
		expectError    bool
	}{
		{
			name:           "valid project reference",
			ref:            "owner/project",
			projectStatus:  http.StatusOK,
			groupStatus:    http.StatusNotFound,
			expectedResult: false,
			expectError:    false,
		},
		{
			name:           "valid group reference",
			ref:            "mygroup",
			projectStatus:  http.StatusNotFound,
			groupStatus:    http.StatusOK,
			expectedResult: true,
			expectError:    false,
		},
		{
			name:           "invalid reference - neither project nor group",
			ref:            "invalid/reference",
			projectStatus:  http.StatusNotFound,
			groupStatus:    http.StatusNotFound,
			expectedResult: false,
			expectError:    true,
		},
		{
			name:           "numeric project ID",
			ref:            "12345",
			projectStatus:  http.StatusOK,
			groupStatus:    http.StatusNotFound,
			expectedResult: false,
			expectError:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create a test server that simulates GitLab API responses
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// Check if it's a project or group API call
				if r.URL.Path == "/api/v4/projects/"+tt.ref {
					w.WriteHeader(tt.projectStatus)
					if tt.projectStatus == http.StatusOK {
						w.Write([]byte(`{"id": 1, "name": "test-project"}`))
					}
					return
				}
				if r.URL.Path == "/api/v4/groups/"+tt.ref {
					w.WriteHeader(tt.groupStatus)
					if tt.groupStatus == http.StatusOK {
						w.Write([]byte(`{"id": 1, "name": "test-group"}`))
					}
					return
				}
				w.WriteHeader(http.StatusNotFound)
			}))
			defer server.Close()

			// Create a GitLab client pointed at the test server
			client, err := gitlab.NewClient("test-token", gitlab.WithBaseURL(server.URL+"/api/v4"))
			if err != nil {
				t.Fatalf("failed to create test client: %v", err)
			}

			// Test the isGroup function
			result, err := isGroup(client, tt.ref)

			// Check error expectation
			if tt.expectError && err == nil {
				t.Errorf("expected an error but got none")
			}
			if !tt.expectError && err != nil {
				t.Errorf("unexpected error: %v", err)
			}

			// Check result
			if result != tt.expectedResult {
				t.Errorf("expected result %v, got %v", tt.expectedResult, result)
			}
		})
	}
}

func TestNew(t *testing.T) {
	gl := New()
	if gl == nil {
		t.Error("New() returned nil")
	}
}

func TestReferenceScheme(t *testing.T) {
	expected := "gitlab"
	if ReferenceScheme != expected {
		t.Errorf("ReferenceScheme = %q, want %q", ReferenceScheme, expected)
	}
}

// signingVariableKeys are the CI variables that hold the cosign private key
// and the password that decrypts it. COSIGN_PUBLIC_KEY is created alongside
// them with the same flags, but it is public material and is not checked here.
var signingVariableKeys = []string{"COSIGN_PRIVATE_KEY", "COSIGN_PASSWORD"}

// TestPutSecretProjectSigningVariablesProtected runs generate-key-pair's
// GitLab project path and records the variable-create requests the real
// client sends. COSIGN_PRIVATE_KEY and COSIGN_PASSWORD must be protected so a
// pipeline on a branch that is not protected does not receive them.
func TestPutSecretProjectSigningVariablesProtected(t *testing.T) {
	bodies := putSecretAgainst(t, "owner/project", true)
	assertSigningVariablesProtected(t, bodies)
}

// TestPutSecretGroupSigningVariablesProtected is the group form of the same
// store: gitlab://[GROUP_NAME] writes the signing material with the group
// variable API.
func TestPutSecretGroupSigningVariablesProtected(t *testing.T) {
	bodies := putSecretAgainst(t, "mygroup", false)
	assertSigningVariablesProtected(t, bodies)
}

// putSecretAgainst points PutSecret at a local GitLab API. projectOK selects
// the project variable API; otherwise the reference resolves as a group.
// The returned bodies are the create-variable requests, with no values logged.
func putSecretAgainst(t *testing.T, ref string, projectOK bool) [][]byte {
	t.Helper()

	var mu sync.Mutex
	var bodies [][]byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/projects/"):
			if projectOK {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"id":1}`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/groups/"):
			if !projectOK {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"id":1}`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/variables"):
			body, err := io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			bodies = append(bodies, body)
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"key":"stored"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)

	t.Setenv(env.VariableGitLabToken.String(), "placeholder")
	t.Setenv(env.VariableGitLabHost.String(), server.URL)
	t.Chdir(t.TempDir())

	err := New().PutSecret(t.Context(), ref, func(bool) ([]byte, error) {
		return []byte("placeholder"), nil
	})
	if err != nil {
		t.Fatalf("PutSecret: %v", err)
	}
	return bodies
}

// assertSigningVariablesProtected fails while the private key or its password
// is created with protected absent or false. GitLab's API defaults an omitted
// protected flag to false, and a false value is stored and then injected into
// jobs whose ref is not protected.
func assertSigningVariablesProtected(t *testing.T, bodies [][]byte) {
	t.Helper()

	seen := map[string]bool{}
	for _, body := range bodies {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(body, &raw); err != nil {
			t.Fatalf("variable create body is not JSON: %v", err)
		}
		keyRaw, ok := raw["key"]
		if !ok {
			t.Fatal("variable create body has no key")
		}
		var key string
		if err := json.Unmarshal(keyRaw, &key); err != nil {
			t.Fatalf("variable create key: %v", err)
		}
		if key != "COSIGN_PRIVATE_KEY" && key != "COSIGN_PASSWORD" {
			continue
		}
		seen[key] = true
		protected, ok := raw["protected"]
		if !ok || string(protected) != "true" {
			shown := "omitted"
			if ok {
				shown = string(protected)
			}
			t.Errorf("%s would be present in a job on an unprotected ref (protected=%s, want true)", key, shown)
		}
	}
	for _, key := range signingVariableKeys {
		if !seen[key] {
			t.Errorf("%s was not created", key)
		}
	}
}
