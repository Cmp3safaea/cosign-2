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
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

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
		switch fc.baseImage {
		case "":
			return errors.New("no FROM instruction found in Dockerfile")
		case scratchImage:
			return errors.New("the final stage of the Dockerfile is built from scratch, so it has no base image to verify")
		}
		images = []string{fc.baseImage}
	}
	fmt.Fprintf(os.Stderr, "Extracted image(s): %s\n", strings.Join(images, ", "))

	return c.VerifyCommand.Exec(ctx, images)
}

const scratchImage = "scratch"

// These follow the BuildKit Dockerfile parser so that the instructions,
// stages and base images found here are the ones docker build uses.
var (
	instructionWhitespace = regexp.MustCompile(`[\t\v\f\r ]+`)
	parserDirective       = regexp.MustCompile(`^#\s*([a-zA-Z][a-zA-Z0-9]*)\s*=\s*(.+?)\s*$`)
	lineContinuation      = map[byte]*regexp.Regexp{
		'\\': regexp.MustCompile(`([^\\])\\[ \t]*$|^\\[ \t]*$`),
		'`':  regexp.MustCompile("([^`])`[ \t]*$|^`[ \t]*$"),
	}
	heredocWord     = regexp.MustCompile(`^(\d*)<<(-?)([^<]*)$`)
	heredocName     = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	validStageName  = regexp.MustCompile("^[a-z][a-z0-9-_.]*$")
	variableName    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*`)
	bareVariableRef = regexp.MustCompile(`^\$\{[A-Za-z_][A-Za-z0-9_]*\}`)
)

type finderCache struct {
	Env map[string]string
	// globalEnv holds ARG and ENV values declared before the first FROM,
	// the only ones docker build substitutes into FROM lines.
	globalEnv map[string]string
	// unresolved holds global variables whose value could not be computed
	// exactly; a FROM line that uses one is rejected.
	unresolved map[string]bool
	// stageBases maps each stage name to the image its stage is built on.
	stageBases map[string]string
	// baseImage is the image the final stage is built on.
	baseImage string
	seenFrom  bool
}

func newFinderCache() *finderCache {
	return &finderCache{
		Env:        map[string]string{},
		globalEnv:  map[string]string{},
		unresolved: map[string]bool{},
		stageBases: map[string]string{},
	}
}

func (fc *finderCache) isStage(input string) bool {
	_, found := fc.stageBases[strings.ToLower(input)]
	return found
}

func (fc *finderCache) getImagesFromDockerfile(ctx context.Context, dockerfile io.Reader) ([]string, error) {
	instructions, err := readInstructions(dockerfile)
	if err != nil {
		return nil, err
	}
	var images []string
	for _, ins := range instructions {
		switch ins.cmd {
		case "from":
			image, stage, err := fc.parseFrom(ins.args)
			if err != nil {
				return nil, err
			}
			// Like docker build, only stages defined on earlier lines are
			// matched, and a stage takes precedence over scratch.
			base, isStage := fc.stageBases[image]
			switch {
			case isStage:
				ui.Infof(ctx, "- stage reference ignored: %s", image)
			case image == scratchImage:
				ui.Infof(ctx, "- scratch image ignored")
				base = scratchImage
			default:
				images = append(images, image)
				base = image
			}
			if stage != "" {
				fc.stageBases[stage] = base
			}
			fc.baseImage = base
			fc.seenFrom = true
		case "copy":
			if image := fc.getImageFromCopyLine(ins.args); image != "" {
				images = append(images, image)
			}
		case "env", "arg":
			fc.getEnvAndArgs(ins.args)
			if !fc.seenFrom {
				fc.setGlobalArgs(ins.args)
			}
		}
	}
	return images, nil
}

// parseFrom returns the image and the optional stage name of a FROM
// instruction's arguments.
func (fc *finderCache) parseFrom(args string) (string, string, error) {
	original := "FROM " + args
	rest, err := stripFlags(args)
	if err != nil {
		return "", "", fmt.Errorf("%w in line %q", err, original)
	}
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return "", "", fmt.Errorf("no image found in line %q", original)
	}
	fields := instructionWhitespace.Split(rest, -1)
	var stage string
	switch {
	case len(fields) == 2 && strings.EqualFold(fields[1], "AS"):
		return "", "", fmt.Errorf("expected stage name after \"AS\" in line %q", original)
	case len(fields) == 3 && strings.EqualFold(fields[1], "AS"):
		stage = strings.ToLower(fields[2])
		if !validStageName.MatchString(stage) {
			return "", "", fmt.Errorf("invalid stage name %q in line %q", fields[2], original)
		}
	case len(fields) != 1:
		return "", "", fmt.Errorf("unexpected arguments in line %q", original)
	}
	image, err := fc.expandGlobal(fields[0])
	if err != nil {
		return "", "", fmt.Errorf("%w in line %q", err, original)
	}
	if image == "" {
		return "", "", fmt.Errorf("no image found in line %q (is a build arg missing from the environment?)", original)
	}
	return image, stage, nil
}

// expandGlobal substitutes global variables into s. Only $NAME, ${NAME},
// ${NAME-word}, ${NAME:-word}, ${NAME+word} and ${NAME:+word} with a literal
// word are supported; any other use of $ is rejected rather than risk
// computing a different value than docker build.
func (fc *finderCache) expandGlobal(s string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] != '$' {
			b.WriteByte(s[i])
			i++
			continue
		}
		rest := s[i+1:]
		if !strings.HasPrefix(rest, "{") {
			name := variableName.FindString(rest)
			if name == "" {
				return "", fmt.Errorf("unsupported variable reference in %q", s)
			}
			value, _, err := fc.lookupGlobal(name)
			if err != nil {
				return "", err
			}
			b.WriteString(value)
			i += 1 + len(name)
			continue
		}
		end := strings.IndexByte(rest, '}')
		if end < 0 {
			return "", fmt.Errorf("unterminated variable reference in %q", s)
		}
		inner := rest[1:end]
		name := variableName.FindString(inner)
		if name == "" {
			return "", fmt.Errorf("unsupported variable reference in %q", s)
		}
		modifier := inner[len(name):]
		var op, word string
		for _, candidate := range []string{":-", ":+", "-", "+"} {
			if strings.HasPrefix(modifier, candidate) {
				op, word = candidate, modifier[len(candidate):]
				break
			}
		}
		if (op == "" && modifier != "") || strings.ContainsAny(word, "${\\\"'`") {
			return "", fmt.Errorf("unsupported variable substitution %q in %q", "${"+inner+"}", s)
		}
		value, set, err := fc.lookupGlobal(name)
		if err != nil {
			return "", err
		}
		switch op {
		case "-":
			if !set {
				value = word
			}
		case ":-":
			if !set || value == "" {
				value = word
			}
		case "+":
			value = ""
			if set {
				value = word
			}
		case ":+":
			if set && value != "" {
				value = word
			} else {
				value = ""
			}
		}
		b.WriteString(value)
		i += 1 + end + 1
	}
	return b.String(), nil
}

func (fc *finderCache) lookupGlobal(name string) (string, bool, error) {
	if fc.unresolved[name] {
		return "", false, fmt.Errorf("cannot resolve the value of variable %q", name)
	}
	if val, ok := fc.globalEnv[name]; ok {
		return val, true, nil
	}
	// NOTE not using pkg/cosign/env due to env not relating to cosign
	//nolint:forbidigo
	if val, ok := os.LookupEnv(name); ok {
		return val, true, nil
	}
	return "", false, nil
}

func (fc *finderCache) setGlobalArgs(args string) {
	for f := range strings.FieldsSeq(args) {
		key, raw, ok := strings.Cut(f, "=")
		if !ok {
			continue
		}
		value, err := fc.expandGlobal(raw)
		if err != nil {
			delete(fc.globalEnv, key)
			fc.unresolved[key] = true
			continue
		}
		fc.globalEnv[key] = value
		delete(fc.unresolved, key)
	}
}

func (fc *finderCache) getImageFromCopyLine(line string) string {
	line = os.Expand(line, func(key string) string { // Substitute templated vars
		if val, ok := fc.Env[key]; ok {
			return val
		}
		// NOTE not using pkg/cosign/env due to env not relating to cosign
		//nolint:forbidigo
		if val, ok := os.LookupEnv(key); ok {
			return val
		}
		return ""
	})
	var image string
	fields := strings.FieldsSeq(line)
	for f := range fields {
		if !strings.Contains(f, "--from=") {
			continue
		}
		split := strings.Split(f, "=")
		if len(split) < 2 {
			continue
		}
		if fc.isStage(split[1]) {
			continue
		}
		image = split[1]
		break
	}
	return image
}

func (fc *finderCache) getEnvAndArgs(line string) {
	line = os.Expand(line, func(key string) string { // Substitute templated vars
		if val, ok := fc.Env[key]; ok {
			return val
		}
		// NOTE not using pkg/cosign/env due to env not relating to cosign
		//nolint:forbidigo
		if val, ok := os.LookupEnv(key); ok {
			return val
		}
		return ""
	})
	fields := strings.FieldsSeq(line)
	for f := range fields {
		keyvalue := strings.Split(f, "=")
		if len(keyvalue) < 2 {
			continue
		}
		key := strings.Trim(keyvalue[0], " ")
		value := strings.Trim(keyvalue[1], " ")
		fc.Env[key] = value
	}
}

type instruction struct {
	cmd  string // lower-cased instruction keyword
	args string
	line string
}

func newInstruction(line string) instruction {
	parts := instructionWhitespace.Split(strings.TrimSpace(line), 2)
	ins := instruction{cmd: strings.ToLower(parts[0]), line: line}
	if len(parts) == 2 {
		ins.args = parts[1]
	}
	return ins
}

type heredoc struct {
	name  string
	chomp bool
}

// readInstructions splits a Dockerfile into instructions the way BuildKit
// does: parser directives, line continuations, comments and heredoc bodies
// are handled so that text docker build does not run as an instruction is
// never read as one, and vice versa.
func readInstructions(r io.Reader) ([]instruction, error) {
	scanner := bufio.NewScanner(r)
	nextLine := func() string { return strings.TrimRight(scanner.Text(), "\r") }
	escape := byte('\\')
	inDirectives := true
	seenDirectives := map[string]bool{}
	var instructions []instruction
	for first := true; scanner.Scan(); first = false {
		line := nextLine()
		if first {
			line = strings.TrimPrefix(line, "\ufeff")
		}
		line = strings.TrimLeftFunc(line, unicode.IsSpace)
		if inDirectives {
			var key string
			match := parserDirective.FindStringSubmatch(line)
			if match != nil {
				key = strings.ToLower(match[1])
			}
			switch key {
			case "escape", "syntax", "check":
				if seenDirectives[key] {
					return nil, fmt.Errorf("only one %s parser directive can be used", key)
				}
				seenDirectives[key] = true
				if key == "escape" {
					if match[2] != "`" && match[2] != `\` {
						return nil, fmt.Errorf("invalid escape token %q does not match ` or \\", match[2])
					}
					escape = match[2][0]
				}
				continue
			default:
				inDirectives = false
			}
		}
		if isComment(line) {
			continue
		}
		text, more := trimContinuation(line, escape)
		if !more && text == "" {
			continue
		}
		var b strings.Builder
		b.WriteString(text)
		for more && scanner.Scan() {
			next := nextLine()
			if isComment(next) || strings.TrimLeftFunc(next, unicode.IsSpace) == "" {
				continue
			}
			next, more = trimContinuation(next, escape)
			b.WriteString(next)
		}
		ins := newInstruction(b.String())
		heredocs, err := ins.heredocs()
		if err != nil {
			return nil, err
		}
		for _, h := range heredocs {
			terminated := false
			for scanner.Scan() {
				body := nextLine()
				if h.chomp {
					body = strings.TrimLeft(body, "\t")
				}
				if body == h.name {
					terminated = true
					break
				}
			}
			if !terminated && scanner.Err() == nil {
				return nil, fmt.Errorf("unterminated heredoc %q in line %q", h.name, ins.line)
			}
		}
		instructions = append(instructions, ins)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return instructions, nil
}

func isComment(line string) bool {
	return strings.HasPrefix(strings.TrimLeftFunc(line, unicode.IsSpace), "#")
}

func trimContinuation(line string, escape byte) (string, bool) {
	re := lineContinuation[escape]
	if re.MatchString(line) {
		return re.ReplaceAllString(line, "$1"), true
	}
	return line, false
}

// heredocs returns the heredocs docker build reads after this instruction.
// Lines whose heredocs cannot be determined unambiguously are rejected.
func (ins instruction) heredocs() ([]heredoc, error) {
	cmd, args := ins.cmd, ins.args
	if cmd == "onbuild" {
		inner := newInstruction(args)
		cmd, args = inner.cmd, inner.args
	}
	switch cmd {
	case "add", "copy", "run":
	default:
		return nil, nil
	}
	if !strings.Contains(ins.line, "<<") {
		return nil, nil
	}
	rest, err := stripFlags(args)
	if err != nil {
		return nil, fmt.Errorf("%w in line %q", err, ins.line)
	}
	var jsonForm []string
	if rest = strings.TrimSpace(rest); strings.HasPrefix(rest, "[") && json.Unmarshal([]byte(rest), &jsonForm) == nil {
		return nil, nil
	}
	words, err := shellWords(ins.line)
	if err != nil {
		return nil, fmt.Errorf("cannot determine heredocs in line %q: %w", ins.line, err)
	}
	var docs []heredoc
	for _, w := range words {
		match := heredocWord.FindStringSubmatch(w)
		if match == nil || match[3] == "" {
			continue
		}
		name := match[3]
		if len(name) >= 2 && (name[0] == '"' || name[0] == '\'') && name[len(name)-1] == name[0] {
			name = name[1 : len(name)-1]
		}
		if !heredocName.MatchString(name) {
			return nil, fmt.Errorf("unsupported heredoc delimiter %q in line %q", match[3], ins.line)
		}
		docs = append(docs, heredoc{name: name, chomp: match[2] == "-"})
	}
	if len(docs) != countHeredocCandidates(ins.line) {
		return nil, fmt.Errorf("ambiguous heredoc in line %q", ins.line)
	}
	return docs, nil
}

// countHeredocCandidates counts every "<<" that starts a whitespace
// separated word and is followed by a delimiter, ignoring quoting. Every
// heredoc docker build can find is among them.
func countHeredocCandidates(line string) int {
	count := 0
	for i := 0; ; {
		j := strings.Index(line[i:], "<<")
		if j < 0 {
			return count
		}
		at := i + j
		i = at + 2
		start := at
		for start > 0 && line[start-1] >= '0' && line[start-1] <= '9' {
			start--
		}
		if prev, _ := utf8.DecodeLastRuneInString(line[:start]); start > 0 && !unicode.IsSpace(prev) {
			continue
		}
		k := at + 2
		if k < len(line) && line[k] == '-' {
			k++
		}
		if next, size := utf8.DecodeRuneInString(line[k:]); size > 0 && next != '<' && !unicode.IsSpace(next) {
			count++
		}
	}
}

// shellWords splits line into words the way BuildKit does when it looks for
// heredocs: quotes and escapes are kept, and whitespace inside quotes or
// after an escape does not split words. Variable substitutions other than
// $NAME and ${NAME} are rejected.
func shellWords(line string) ([]string, error) {
	var words []string
	var word strings.Builder
	for i := 0; i < len(line); {
		r, size := utf8.DecodeRuneInString(line[i:])
		switch {
		case r == '\'':
			end := strings.IndexByte(line[i+1:], '\'')
			if end < 0 {
				return nil, errors.New("unterminated single quote")
			}
			word.WriteString(line[i : i+end+2])
			i += end + 2
		case r == '"':
			end, err := doubleQuoteEnd(line, i)
			if err != nil {
				return nil, err
			}
			word.WriteString(line[i:end])
			i = end
		case r == '\\':
			if i+1 == len(line) {
				word.WriteByte('\\')
				i++
				continue
			}
			_, next := utf8.DecodeRuneInString(line[i+1:])
			word.WriteString(line[i : i+1+next])
			i += 1 + next
		case strings.HasPrefix(line[i:], "${"):
			ref := bareVariableRef.FindString(line[i:])
			if ref == "" {
				return nil, errors.New("unsupported variable substitution")
			}
			word.WriteString(ref)
			i += len(ref)
		case unicode.IsSpace(r):
			if word.Len() > 0 {
				words = append(words, word.String())
				word.Reset()
			}
			i += size
		default:
			word.WriteString(line[i : i+size])
			i += size
		}
	}
	if word.Len() > 0 {
		words = append(words, word.String())
	}
	return words, nil
}

// doubleQuoteEnd returns the index just past the double quote that closes
// the one at line[start].
func doubleQuoteEnd(line string, start int) (int, error) {
	for i := start + 1; i < len(line); {
		switch {
		case line[i] == '"':
			return i + 1, nil
		case strings.HasPrefix(line[i:], "${"):
			ref := bareVariableRef.FindString(line[i:])
			if ref == "" {
				return 0, errors.New("unsupported variable substitution")
			}
			i += len(ref)
		case line[i] == '\\' && i+1 < len(line) && strings.IndexByte(`"$\`, line[i+1]) >= 0:
			i += 2
		default:
			i++
		}
	}
	return 0, errors.New("unterminated double quote")
}

// stripFlags removes the leading --flag arguments of an instruction.
func stripFlags(args string) (string, error) {
	rest := strings.TrimLeftFunc(args, unicode.IsSpace)
	for strings.HasPrefix(rest, "--") {
		end := strings.IndexFunc(rest, unicode.IsSpace)
		if end < 0 {
			end = len(rest)
		}
		flag := rest[:end]
		if strings.ContainsAny(flag, `"'`) {
			return "", fmt.Errorf("unsupported quoting in flag %q", flag)
		}
		rest = strings.TrimLeftFunc(rest[end:], unicode.IsSpace)
		if flag == "--" {
			break
		}
	}
	return rest, nil
}
