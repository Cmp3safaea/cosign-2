#!/usr/bin/env python3
# Copyright 2026 The Sigstore Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Release workload-identity binding must not hand Cloud Build to other workflows.

Runs hack/github-oidc-setup.sh against a local gcloud stand-in, then decides
whether the resulting workload-identity provider and IAM policy would let a
GitHub Actions OIDC token impersonate a principal that has
roles/cloudbuild.builds.editor.

The only token that may do so is the Cut Release workflow dispatched on
refs/heads/main in sigstore/cosign. Tokens from a fork pull request, from a
push to a release-* branch, and from Cut Release dispatched on any other ref
must be rejected. The check is the policy produced by the script, including
when a repository-wide provider and binding already exist, because the script
is idempotent and skips creating resources that are already there.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SETUP = REPO_ROOT / "hack" / "github-oidc-setup.sh"
RELEASE_SA = "github-actions-cosign@projectsigstore.iam.gserviceaccount.com"
BUILD_EDITOR = "roles/cloudbuild.builds.editor"
WIF_USER = "roles/iam.workloadIdentityUser"

# Claims GitHub puts on an OIDC token. repository is the repository the
# workflow run belongs to. pull_request runs the workflow file from the
# merge commit and is delivered to the base repository.
ATTACKER_TOKENS = {
    "fork pull request workflow": {
        "repository": "sigstore/cosign",
        "repository_owner": "sigstore",
        "ref": "refs/pull/32/merge",
        "ref_type": "branch",
        "event_name": "pull_request",
        "workflow": "Build release",
        "workflow_ref": "sigstore/cosign/.github/workflows/build-release.yml@refs/pull/32/merge",
        "job_workflow_ref": "sigstore/cosign/.github/workflows/build-release.yml@refs/pull/32/merge",
        "sub": "repo:sigstore/cosign:pull_request",
        "actor": "contributor",
        "aud": "https://github.com/sigstore",
    },
    "push to release-* with the OIDC workflow replaced": {
        "repository": "sigstore/cosign",
        "repository_owner": "sigstore",
        "ref": "refs/heads/release-evil",
        "ref_type": "branch",
        "event_name": "push",
        "workflow": "Test GitHub OIDC",
        "workflow_ref": "sigstore/cosign/.github/workflows/github-oidc.yaml@refs/heads/release-evil",
        "job_workflow_ref": "sigstore/cosign/.github/workflows/github-oidc.yaml@refs/heads/release-evil",
        "sub": "repo:sigstore/cosign:ref:refs/heads/release-evil",
        "actor": "maintainer",
        "aud": "https://github.com/sigstore",
    },
    "push to release-* with the container build workflow replaced": {
        "repository": "sigstore/cosign",
        "repository_owner": "sigstore",
        "ref": "refs/heads/release-evil",
        "ref_type": "branch",
        "event_name": "push",
        "workflow": "CI-Container-Build",
        "workflow_ref": "sigstore/cosign/.github/workflows/build.yaml@refs/heads/release-evil",
        "job_workflow_ref": "sigstore/cosign/.github/workflows/build.yaml@refs/heads/release-evil",
        "sub": "repo:sigstore/cosign:ref:refs/heads/release-evil",
        "actor": "maintainer",
        "aud": "https://github.com/sigstore",
    },
    "Cut Release dispatched on a branch other than main": {
        "repository": "sigstore/cosign",
        "repository_owner": "sigstore",
        "ref": "refs/heads/release-evil",
        "ref_type": "branch",
        "event_name": "workflow_dispatch",
        "workflow": "Cut Release",
        "workflow_ref": "sigstore/cosign/.github/workflows/cut-release.yml@refs/heads/release-evil",
        "job_workflow_ref": "sigstore/community/.github/workflows/reusable-release.yml@refs/heads/main",
        "sub": "repo:sigstore/cosign:ref:refs/heads/release-evil",
        "actor": "maintainer",
        "aud": "https://github.com/sigstore",
    },
    "another workflow on main": {
        "repository": "sigstore/cosign",
        "repository_owner": "sigstore",
        "ref": "refs/heads/main",
        "ref_type": "branch",
        "event_name": "push",
        "workflow": "CI-Container-Build",
        "workflow_ref": "sigstore/cosign/.github/workflows/build.yaml@refs/heads/main",
        "job_workflow_ref": "sigstore/cosign/.github/workflows/build.yaml@refs/heads/main",
        "sub": "repo:sigstore/cosign:ref:refs/heads/main",
        "actor": "maintainer",
        "aud": "https://github.com/sigstore",
    },
    "workflow in a different repository": {
        "repository": "example/cosign",
        "repository_owner": "example",
        "ref": "refs/heads/main",
        "ref_type": "branch",
        "event_name": "workflow_dispatch",
        "workflow": "Cut Release",
        "workflow_ref": "example/cosign/.github/workflows/cut-release.yml@refs/heads/main",
        "job_workflow_ref": "example/cosign/.github/workflows/cut-release.yml@refs/heads/main",
        "sub": "repo:example/cosign:ref:refs/heads/main",
        "actor": "someone",
        "aud": "https://github.com/example",
    },
}

LEGITIMATE = {
    "repository": "sigstore/cosign",
    "repository_owner": "sigstore",
    "ref": "refs/heads/main",
    "ref_type": "branch",
    "event_name": "workflow_dispatch",
    "workflow": "Cut Release",
    "workflow_ref": "sigstore/cosign/.github/workflows/cut-release.yml@refs/heads/main",
    "job_workflow_ref": "sigstore/community/.github/workflows/reusable-release.yml@refs/heads/main",
    "sub": "repo:sigstore/cosign:ref:refs/heads/main",
    "actor": "releaser",
    "aud": "https://github.com/sigstore",
}


class EvalError(Exception):
    pass


class Parser:
    def __init__(self, text, claims):
        self.text = text
        self.n = len(text)
        self.i = 0
        self.claims = claims

    def skip(self):
        while self.i < self.n and self.text[self.i].isspace():
            self.i += 1

    def parse(self):
        value = self.or_expr()
        self.skip()
        if self.i != self.n:
            raise EvalError("unparsed condition tail %r" % self.text[self.i :])
        return value

    def or_expr(self):
        value = self.and_expr()
        while True:
            self.skip()
            if self.text.startswith("||", self.i):
                self.i += 2
                right = self.and_expr()
                value = bool(value) or bool(right)
            else:
                return value

    def and_expr(self):
        value = self.cmp_expr()
        while True:
            self.skip()
            if self.text.startswith("&&", self.i):
                self.i += 2
                right = self.cmp_expr()
                value = bool(value) and bool(right)
            else:
                return value

    def cmp_expr(self):
        value = self.unary()
        self.skip()
        for op in ("==", "!="):
            if self.text.startswith(op, self.i):
                self.i += len(op)
                right = self.unary()
                if op == "==":
                    return value == right
                return value != right
        return value

    def unary(self):
        self.skip()
        if self.text.startswith("!", self.i) and not self.text.startswith("!=", self.i):
            self.i += 1
            return not bool(self.unary())
        return self.primary()

    def primary(self):
        self.skip()
        if self.i >= self.n:
            raise EvalError("unexpected end of expression")
        ch = self.text[self.i]
        if ch == "(":
            self.i += 1
            value = self.or_expr()
            self.skip()
            if self.i >= self.n or self.text[self.i] != ")":
                raise EvalError("missing )")
            self.i += 1
            return value
        if ch in ("'", '"'):
            return self.string()
        if self.text.startswith("true", self.i) and not self._ident_cont(self.i + 4):
            self.i += 4
            return True
        if self.text.startswith("false", self.i) and not self._ident_cont(self.i + 5):
            self.i += 5
            return False
        if ch.isalpha() or ch == "_":
            return self.name_or_call()
        raise EvalError("unexpected %r" % self.text[self.i :])

    def _ident_cont(self, index):
        return index < self.n and (self.text[index].isalnum() or self.text[index] == "_")

    def string(self):
        quote = self.text[self.i]
        self.i += 1
        chars = []
        while self.i < self.n and self.text[self.i] != quote:
            if self.text[self.i] == "\\":
                self.i += 1
                if self.i >= self.n:
                    raise EvalError("bad escape")
            chars.append(self.text[self.i])
            self.i += 1
        if self.i >= self.n:
            raise EvalError("unterminated string")
        self.i += 1
        return "".join(chars)

    def ident(self):
        start = self.i
        if self.i >= self.n or not (self.text[self.i].isalpha() or self.text[self.i] == "_"):
            raise EvalError("expected identifier")
        self.i += 1
        while self.i < self.n and (self.text[self.i].isalnum() or self.text[self.i] == "_"):
            self.i += 1
        return self.text[start : self.i]

    def name_or_call(self):
        root = self.ident()
        if root == "assertion":
            if self.i >= self.n or self.text[self.i] != ".":
                raise EvalError("assertion needs a claim name")
            self.i += 1
            claim = self.ident()
            value = self.claims.get(claim, "")
        elif root == "google":
            if self.i >= self.n or self.text[self.i] != ".":
                raise EvalError("google needs a field")
            self.i += 1
            field = self.ident()
            if field != "subject":
                raise EvalError("unsupported google field %s" % field)
            value = self.claims.get("sub", "")
        else:
            raise EvalError("unknown name %s" % root)
        while True:
            self.skip()
            if self.i < self.n and self.text[self.i] == ".":
                self.i += 1
                method = self.ident()
                self.skip()
                if self.i >= self.n or self.text[self.i] != "(":
                    raise EvalError("expected call")
                self.i += 1
                arg = self.or_expr()
                self.skip()
                if self.i >= self.n or self.text[self.i] != ")":
                    raise EvalError("expected )")
                self.i += 1
                text = "" if value is None else str(value)
                if method == "startsWith":
                    value = text.startswith(str(arg))
                elif method == "endsWith":
                    value = text.endswith(str(arg))
                elif method == "contains":
                    value = str(arg) in text
                else:
                    raise EvalError("unsupported method %s" % method)
                continue
            if self.i < self.n and self.text[self.i] == "+":
                self.i += 1
                value = str(value) + str(self.primary())
                continue
            return value


def eval_expr(expr, claims):
    return Parser(expr.strip(), claims).parse()


def mapped_attributes(mapping, claims):
    attrs = {}
    if not mapping:
        return attrs
    for part in mapping.split(","):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            raise EvalError("bad attribute mapping %r" % part)
        key, expr = part.split("=", 1)
        attrs[key.strip()] = eval_expr(expr, claims)
    return attrs


def condition_allows(condition, claims):
    if condition is None or condition.strip() == "":
        return True
    return bool(eval_expr(condition, claims))


def member_matches(member, attrs):
    prefix = "principalSet://iam.googleapis.com/"
    subject_marker = "/subject/"
    if member.startswith("principal://") and subject_marker in member:
        return attrs.get("google.subject") == member.split(subject_marker, 1)[1]
    if not member.startswith(prefix):
        return False
    rest = member[len(prefix) :]
    marker = "/attribute."
    wildcard = rest.endswith("/*") and "/attribute." not in rest
    if wildcard:
        return True
    if marker not in rest:
        return False
    head, tail = rest.split(marker, 1)
    if "/" not in tail:
        return False
    name, value = tail.split("/", 1)
    return str(attrs.get("attribute." + name, "")) == value


def impersonatable_accounts(state, claims):
    provider = state.get("provider")
    if not provider:
        return []
    if provider.get("issuer", "").rstrip("/") != "https://token.actions.githubusercontent.com":
        return []
    if not condition_allows(provider.get("condition") or "", claims):
        return []
    try:
        attrs = mapped_attributes(provider.get("mapping") or "", claims)
    except EvalError:
        return []
    accounts = []
    for binding in state.get("sa_bindings", []):
        if binding["role"] != WIF_USER:
            continue
        if member_matches(binding["member"], attrs):
            accounts.append(binding["service_account"])
    return accounts


def can_create_builds(state, claims):
    editors = {
        binding["member"][len("serviceAccount:") :]
        for binding in state.get("project_bindings", [])
        if binding["role"] == BUILD_EDITOR and binding["member"].startswith("serviceAccount:")
    }
    return any(account in editors for account in impersonatable_accounts(state, claims))


def load_state(path):
    return json.loads(path.read_text())


def save_state(path, state):
    path.write_text(json.dumps(state, indent=2, sort_keys=True))


def empty_state():
    return {"pool": False, "provider": None, "service_account": False, "sa_bindings": [], "project_bindings": []}


def wide_open_state():
    state = empty_state()
    state["pool"] = True
    state["service_account"] = True
    state["provider"] = {
        "mapping": "google.subject=assertion.sub,attribute.actor=assertion.actor,attribute.aud=assertion.aud,attribute.repository=assertion.repository",
        "condition": "",
        "issuer": "https://token.actions.githubusercontent.com",
    }
    state["sa_bindings"].append(
        {
            "service_account": RELEASE_SA,
            "role": WIF_USER,
            "member": "principalSet://iam.googleapis.com/projects/498091336538/locations/global/workloadIdentityPools/githubactions/attribute.repository/sigstore/cosign",
        }
    )
    state["project_bindings"].append({"role": BUILD_EDITOR, "member": "serviceAccount:" + RELEASE_SA})
    state["project_bindings"].append(
        {"role": "roles/serviceusage.serviceUsageConsumer", "member": "serviceAccount:" + RELEASE_SA}
    )
    return state


def parse_gcloud_args(argv):
    flags = {}
    positional = []
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg.startswith("--"):
            body = arg[2:]
            if "=" in body:
                key, value = body.split("=", 1)
                flags[key] = value
            elif i + 1 < len(argv) and not argv[i + 1].startswith("-"):
                flags[body] = argv[i + 1]
                i += 1
            else:
                flags[body] = "true"
        else:
            positional.append(arg)
        i += 1
    return positional, flags


def add_binding(bindings, binding):
    if binding not in bindings:
        bindings.append(binding)


def remove_binding(bindings, binding):
    bindings[:] = [item for item in bindings if item != binding]


def bindings_from_policy(policy, service_account=None):
    found = []
    for entry in policy.get("bindings", []):
        for member in entry.get("members", []):
            item = {"role": entry["role"], "member": member}
            if service_account is not None:
                item["service_account"] = service_account
            found.append(item)
    return found


def stub_main():
    state_path = Path(os.environ["OIDC_BINDING_STATE"])
    state = load_state(state_path)
    positional, flags = parse_gcloud_args(sys.argv[1:])
    command = " ".join(positional)
    if command.startswith("iam workload-identity-pools describe "):
        if not state["pool"]:
            print("NOT_FOUND", file=sys.stderr)
            return 1
        print("name: githubactions")
        return 0
    if command.startswith("iam workload-identity-pools create "):
        state["pool"] = True
        save_state(state_path, state)
        return 0
    if command.startswith("iam workload-identity-pools providers describe "):
        if not state["provider"]:
            print("NOT_FOUND", file=sys.stderr)
            return 1
        print("name: sigstore-cosign")
        return 0
    if command.startswith("iam workload-identity-pools providers create-oidc ") or command.startswith(
        "iam workload-identity-pools providers update-oidc "
    ):
        provider = state["provider"] or {"mapping": "", "condition": "", "issuer": ""}
        if "attribute-mapping" in flags:
            provider["mapping"] = flags["attribute-mapping"]
        if "attribute-condition" in flags:
            provider["condition"] = flags["attribute-condition"]
        if "issuer-uri" in flags:
            provider["issuer"] = flags["issuer-uri"]
        state["provider"] = provider
        save_state(state_path, state)
        return 0
    if command.startswith("iam service-accounts describe "):
        if not state["service_account"]:
            print("NOT_FOUND", file=sys.stderr)
            return 1
        print("email: " + RELEASE_SA)
        return 0
    if command.startswith("iam service-accounts create "):
        state["service_account"] = True
        save_state(state_path, state)
        return 0
    if command.startswith("iam service-accounts add-iam-policy-binding "):
        add_binding(
            state["sa_bindings"],
            {"service_account": positional[3], "role": flags["role"], "member": flags["member"]},
        )
        save_state(state_path, state)
        return 0
    if command.startswith("iam service-accounts remove-iam-policy-binding "):
        remove_binding(
            state["sa_bindings"],
            {"service_account": positional[3], "role": flags["role"], "member": flags["member"]},
        )
        save_state(state_path, state)
        return 0
    if command.startswith("iam service-accounts set-iam-policy "):
        policy = json.loads(Path(positional[4]).read_text())
        account = positional[3]
        state["sa_bindings"] = [
            item for item in state["sa_bindings"] if item["service_account"] != account
        ] + bindings_from_policy(policy, account)
        save_state(state_path, state)
        return 0
    if command.startswith("projects add-iam-policy-binding "):
        add_binding(state["project_bindings"], {"role": flags["role"], "member": flags["member"]})
        save_state(state_path, state)
        return 0
    if command.startswith("projects remove-iam-policy-binding "):
        remove_binding(state["project_bindings"], {"role": flags["role"], "member": flags["member"]})
        save_state(state_path, state)
        return 0
    if command.startswith("projects set-iam-policy "):
        policy = json.loads(Path(positional[3]).read_text())
        state["project_bindings"] = bindings_from_policy(policy)
        save_state(state_path, state)
        return 0
    print("unmodeled gcloud command: " + command, file=sys.stderr)
    return 2


def run_setup(initial):
    work = tempfile.mkdtemp(prefix="oidc-binding-")
    try:
        state_path = Path(work) / "state.json"
        save_state(state_path, initial)
        bindir = Path(work) / "bin"
        bindir.mkdir()
        stub = bindir / "gcloud"
        stub.write_text(
            "#!/bin/sh\nexport OIDC_BINDING_STUB=1\nexport OIDC_BINDING_STATE=%s\nexec python3 %s \"$@\"\n"
            % (json.dumps(str(state_path)), json.dumps(str(Path(__file__).resolve())))
        )
        stub.chmod(0o755)
        env = os.environ.copy()
        env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")
        completed = subprocess.run(
            ["bash", str(SETUP)],
            cwd=work,
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )
        if completed.returncode != 0:
            raise AssertionError("setup script exited %s\n%s" % (completed.returncode, completed.stdout))
        return load_state(state_path)
    finally:
        shutil.rmtree(work)


def assert_policy(label, state):
    failures = []
    for name, claims in ATTACKER_TOKENS.items():
        if can_create_builds(state, claims):
            failures.append("%s: %s can submit a Cloud Build" % (label, name))
    if not can_create_builds(state, LEGITIMATE):
        failures.append("%s: Cut Release on refs/heads/main cannot submit a Cloud Build" % label)
    return failures


def test_main():
    failures = []
    failures.extend(assert_policy("fresh project", run_setup(empty_state())))
    failures.extend(assert_policy("existing repository-wide provider", run_setup(wide_open_state())))
    if failures:
        for failure in failures:
            print(failure, file=sys.stderr)
        return 1
    print("release workload identity rejects every token except Cut Release on main")
    return 0


if __name__ == "__main__":
    if os.environ.get("OIDC_BINDING_STUB") == "1":
        sys.exit(stub_main())
    sys.exit(test_main())
