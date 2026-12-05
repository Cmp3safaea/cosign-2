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

package policy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/in-toto/in-toto-golang/in_toto"
	slsa02 "github.com/in-toto/in-toto-golang/in_toto/slsa_provenance/v0.2"
	slsa1 "github.com/in-toto/in-toto-golang/in_toto/slsa_provenance/v1"
	"github.com/sigstore/cosign/v4/pkg/cosign/attestation"
	"github.com/sigstore/cosign/v4/pkg/cosign/rego"
	"github.com/sigstore/cosign/v4/pkg/oci/static"
)

const hiddenClaimValue = "smuggled"

// regoRejectHiddenClaim allows the attestation only when the predicate does
// not carry hiddenClaim. A verification input that dropped that field makes
// this policy allow a statement the same policy rejects.
const regoRejectHiddenClaim = `package signature

default allow = false

allow {
	not input.predicate.hiddenClaim
}
`

// regoRejectBuilderRunner allows a trusted builder id only when the builder
// object has no untrustedRunner field. That field is not part of the SLSA
// builder struct verification re-encodes into.
const regoRejectBuilderRunner = `package signature

default allow = false

allow {
	input.predicate.builder.id == "https://trusted.example/builder"
	not input.predicate.builder.untrustedRunner
}
`

// regoRejectSubjectURI allows the attestation only when the first subject has
// no uri. Statement headers used for several predicate types keep only name
// and digest, so a uri on the signed subject disappears before the policy runs.
const regoRejectSubjectURI = `package signature

default allow = false

allow {
	not input.subject[0].uri
}
`

func TestAttestationPolicyInputKeepsSignedClaims(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	cases := []struct {
		name          string
		predicateType string
		statement     map[string]any
		policy        string
		// claim is the signed JSON field the policy rejects. It must still be
		// present in the bytes the policy evaluates.
		claim string
	}{
		{
			name:          "slsaprovenance",
			predicateType: "slsaprovenance",
			statement:     statement(slsa02.PredicateSLSAProvenance, digest, slsaPredicate(true), nil),
			policy:        regoRejectHiddenClaim,
			claim:         "hiddenClaim",
		},
		{
			name:          "slsaprovenance builder field",
			predicateType: "slsaprovenance",
			statement: statement(slsa02.PredicateSLSAProvenance, digest, map[string]any{
				"builder":   map[string]any{"id": "https://trusted.example/builder", "untrustedRunner": hiddenClaimValue},
				"buildType": "https://example.com/build",
			}, nil),
			policy: regoRejectBuilderRunner,
			claim:  "untrustedRunner",
		},
		{
			name:          "slsaprovenance02",
			predicateType: "slsaprovenance02",
			statement:     statement(slsa02.PredicateSLSAProvenance, digest, slsaPredicate(true), nil),
			policy:        regoRejectHiddenClaim,
			claim:         "hiddenClaim",
		},
		{
			name:          "slsaprovenance1",
			predicateType: "slsaprovenance1",
			statement:     statement(slsa1.PredicateSLSAProvenance, digest, map[string]any{"buildDefinition": map[string]any{}, "runDetails": map[string]any{}, "hiddenClaim": hiddenClaimValue}, nil),
			policy:        regoRejectHiddenClaim,
			claim:         "hiddenClaim",
		},
		{
			name:          "slsa predicate URI",
			predicateType: slsa02.PredicateSLSAProvenance,
			statement:     statement(slsa02.PredicateSLSAProvenance, digest, slsaPredicate(true), nil),
			policy:        regoRejectHiddenClaim,
			claim:         "hiddenClaim",
		},
		{
			name:          "link",
			predicateType: "link",
			statement: statement(in_toto.PredicateLinkV1, digest, map[string]any{
				"_type":       "link",
				"name":        "build",
				"materials":   map[string]any{},
				"products":    map[string]any{},
				"command":     []any{},
				"hiddenClaim": hiddenClaimValue,
			}, nil),
			policy: regoRejectHiddenClaim,
			claim:  "hiddenClaim",
		},
		{
			name:          "spdx",
			predicateType: "spdx",
			statement:     statement(in_toto.PredicateSPDX, digest, map[string]any{"spdxVersion": "SPDX-2.3", "hiddenClaim": hiddenClaimValue}, nil),
			policy:        regoRejectHiddenClaim,
			claim:         "hiddenClaim",
		},
		{
			name:          "spdxjson",
			predicateType: "spdxjson",
			statement:     statement(in_toto.PredicateSPDX, digest, map[string]any{"spdxVersion": "SPDX-2.3", "hiddenClaim": hiddenClaimValue}, nil),
			policy:        regoRejectHiddenClaim,
			claim:         "hiddenClaim",
		},
		{
			name:          "spdx subject uri",
			predicateType: "spdx",
			statement: statement(in_toto.PredicateSPDX, digest, map[string]any{"spdxVersion": "SPDX-2.3"}, map[string]any{
				"uri": "https://attacker.example/other",
			}),
			policy: regoRejectSubjectURI,
			claim:  "https://attacker.example/other",
		},
		{
			name:          "cyclonedx",
			predicateType: "cyclonedx",
			statement:     statement(in_toto.PredicateCycloneDX, digest, map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.5", "hiddenClaim": hiddenClaimValue}, nil),
			policy:        regoRejectHiddenClaim,
			claim:         "hiddenClaim",
		},
		{
			name:          "cyclonedx subject uri",
			predicateType: "cyclonedx",
			statement: statement(in_toto.PredicateCycloneDX, digest, map[string]any{"bomFormat": "CycloneDX"}, map[string]any{
				"uri": "https://attacker.example/other",
			}),
			policy: regoRejectSubjectURI,
			claim:  "https://attacker.example/other",
		},
		{
			name:          "vuln",
			predicateType: "vuln",
			statement:     statement(attestation.CosignVulnProvenanceV01, digest, vulnPredicate(true), nil),
			policy:        regoRejectHiddenClaim,
			claim:         "hiddenClaim",
		},
		{
			name:          "vuln subject uri",
			predicateType: "vuln",
			statement: statement(attestation.CosignVulnProvenanceV01, digest, vulnPredicate(false), map[string]any{
				"uri": "https://attacker.example/other",
			}),
			policy: regoRejectSubjectURI,
			claim:  "https://attacker.example/other",
		},
		{
			name:          "custom",
			predicateType: "custom",
			statement:     statement(attestation.CosignCustomProvenanceV01, digest, map[string]any{"Data": "ok", "hiddenClaim": hiddenClaimValue}, nil),
			policy:        regoRejectHiddenClaim,
			claim:         "hiddenClaim",
		},
		{
			name:          "openvex",
			predicateType: "openvex",
			statement:     statement(attestation.OpenVexNamespace, digest, map[string]any{"@context": attestation.OpenVexNamespace, "hiddenClaim": hiddenClaimValue}, nil),
			policy:        regoRejectHiddenClaim,
			claim:         "hiddenClaim",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			signed := mustJSON(t, tc.statement)
			if !strings.Contains(string(signed), tc.claim) {
				t.Fatalf("signed statement does not contain %q", tc.claim)
			}
			policyPath := writePolicy(t, tc.policy)

			signedErrs := rego.ValidateJSON(signed, []string{policyPath})
			if len(signedErrs) == 0 {
				t.Fatalf("policy did not reject the signed statement; the test cannot show a bypass")
			}

			att, err := static.NewAttestation(dsseEnvelope(t, signed))
			if err != nil {
				t.Fatal(err)
			}
			policyInput, gotPredicate, err := AttestationToPayloadJSON(context.Background(), tc.predicateType, att)
			if err != nil {
				t.Fatalf("AttestationToPayloadJSON: %v", err)
			}
			if len(policyInput) == 0 {
				t.Fatalf("predicate %s was skipped, got predicate type %s", tc.predicateType, gotPredicate)
			}

			// The policy engine must see the signed claim. Re-encoding through
			// a typed struct removes it, and the same Rego policy then allows
			// the attestation.
			if errs := rego.ValidateJSON(policyInput, []string{policyPath}); len(errs) == 0 {
				t.Fatalf("policy accepted verification input that no longer contains the signed claim %q\npolicy input: %s", tc.claim, policyInput)
			}
			if !strings.Contains(string(policyInput), tc.claim) {
				t.Fatalf("policy input dropped signed claim %q\npolicy input: %s", tc.claim, policyInput)
			}
		})
	}
}

func TestAttestationPolicyInputAllowsStatementWithoutHiddenClaim(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	signed := mustJSON(t, statement(slsa02.PredicateSLSAProvenance, digest, slsaPredicate(false), nil))
	policyPath := writePolicy(t, regoRejectHiddenClaim)
	att, err := static.NewAttestation(dsseEnvelope(t, signed))
	if err != nil {
		t.Fatal(err)
	}
	policyInput, _, err := AttestationToPayloadJSON(context.Background(), "slsaprovenance", att)
	if err != nil {
		t.Fatal(err)
	}
	if errs := rego.ValidateJSON(policyInput, []string{policyPath}); len(errs) != 0 {
		t.Fatalf("policy rejected a statement with no hidden claim: %v\ninput: %s", errs, policyInput)
	}
}

func statement(predicateType, digest string, predicate map[string]any, extraSubject map[string]any) map[string]any {
	subject := map[string]any{
		"name":   "registry.example/app",
		"digest": map[string]string{"sha256": digest},
	}
	for k, v := range extraSubject {
		subject[k] = v
	}
	return map[string]any{
		"_type":         in_toto.StatementInTotoV01,
		"predicateType": predicateType,
		"subject":       []any{subject},
		"predicate":     predicate,
	}
}

func slsaPredicate(withHidden bool) map[string]any {
	p := map[string]any{
		"builder":   map[string]any{"id": "https://trusted.example/builder"},
		"buildType": "https://example.com/build",
	}
	if withHidden {
		p["hiddenClaim"] = hiddenClaimValue
	}
	return p
}

func vulnPredicate(withHidden bool) map[string]any {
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
	if withHidden {
		p["hiddenClaim"] = hiddenClaimValue
	}
	return p
}

func dsseEnvelope(t *testing.T, statement []byte) []byte {
	t.Helper()
	env := map[string]any{
		"payloadType": "application/vnd.in-toto+json",
		"payload":     base64.StdEncoding.EncodeToString(statement),
		"signatures":  []any{},
	}
	return mustJSON(t, env)
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writePolicy(t *testing.T, src string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.rego")
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}
