// Package host builds the plugin and runs it as the agent does, as a program that is reached over gRPC.
package host

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"

	"github.com/compliance-framework/agent/runner"
	"github.com/compliance-framework/agent/runner/proto"
	"github.com/hashicorp/go-hclog"
	goplugin "github.com/hashicorp/go-plugin"
)

// built is the folder of the plugin that binary built.
var built string

// binary builds the plugin once for all tests of a package.
var binary = sync.OnceValues(func() (string, error) {
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "..")
	dir, err := os.MkdirTemp("", "plugin-github-repositories-")
	if err != nil {
		return "", err
	}
	built = dir
	out := filepath.Join(dir, "plugin")
	cmd := exec.Command("go", "build", "-o", out, ".")
	cmd.Dir = root
	if text, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("building the plugin: %w\n%s", err, text)
	}
	return out, nil
})

// Build builds the plugin before the first Run. A test that uses kittest calls it before kittest.Trap, because go build
// may have to download modules, and the trap refuses that.
func Build() error {
	_, err := binary()
	return err
}

// Clean removes the built plugin, when there is one.
func Clean() {
	if built != "" {
		_ = os.RemoveAll(built)
	}
}

// Policies are the folders of policies of a run. The plugin gives an evidence for each, with the input that the
// policy had.
type Policies struct{ Repository, Dependency string }

// Result is what a run of the plugin gave.
type Result struct {
	// Repositories has the input of the repository policy, by the name of the repository.
	Repositories map[string]map[string]any
	// Dependencies has the input of the dependency policy, by REPOSITORY/DEPENDENCY.
	Dependencies map[string]map[string]any
	Evidence     []*proto.Evidence
	// Status is what the plugin answered, when Err is nil. A plugin that fails gives the error alone over gRPC.
	Status proto.ExecutionStatus
	Err    error
}

// UUIDs gives the ids of the evidence, sorted.
func (r *Result) UUIDs() []string {
	var out []string
	for _, e := range r.Evidence {
		out = append(out, e.UUID)
	}
	slices.Sort(out)
	return out
}

// Run configures the plugin, and has it collect everything once.
func Run(t *testing.T, config map[string]string, policies Policies) *Result {
	t.Helper()
	path, err := binary()
	if err != nil {
		t.Fatal(err)
	}
	client := goplugin.NewClient(&goplugin.ClientConfig{
		HandshakeConfig:  runner.HandshakeConfig,
		Plugins:          map[string]goplugin.Plugin{"runner": &runner.RunnerV2GRPCPlugin{}},
		Cmd:              exec.Command(path),
		Logger:           hclog.New(&hclog.LoggerOptions{Output: t.Output(), Level: hclog.Warn}),
		AllowedProtocols: []goplugin.Protocol{goplugin.ProtocolGRPC},
	})
	defer client.Kill()
	conn, err := client.Client()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := conn.Dispense("runner")
	if err != nil {
		t.Fatal(err)
	}
	p := raw.(runner.RunnerV2)

	if _, err := p.Configure(&proto.ConfigureRequest{Config: maps.Clone(config)}); err != nil {
		t.Fatalf("configuring the plugin: %v", err)
	}
	var paths []string
	behaviour := map[string]*proto.StringList{}
	for kind, dir := range map[string]string{"repository": policies.Repository, "dependency": policies.Dependency} {
		if dir != "" {
			paths = append(paths, dir)
			behaviour[dir] = &proto.StringList{Values: []string{kind}}
		}
	}
	api := &recorder{}
	if _, err := p.Init(&proto.InitRequest{PolicyPaths: paths, PolicyBehavior: behaviour}, api); err != nil {
		t.Fatalf("initialising the plugin: %v", err)
	}
	response, err := p.Eval(&proto.EvalRequest{PolicyPaths: paths, PolicyBehavior: behaviour}, api)

	result := &Result{Repositories: map[string]map[string]any{}, Dependencies: map[string]map[string]any{}, Evidence: api.evidence, Status: response.GetStatus(), Err: err}
	for _, e := range api.evidence {
		var input map[string]any
		if err := json.Unmarshal(e.GetPolicyEvaluation().GetInput(), &input); err != nil {
			t.Fatalf("the input of a policy: %v", err)
		}
		labels := e.GetLabels()
		if labels["type"] == "repository-dependency" {
			result.Dependencies[labels["repository"]+"/"+labels["dependency"]] = input
		} else {
			result.Repositories[labels["repository"]] = input
		}
	}
	return result
}

// recorder is the agent's side: it keeps what the plugin sends.
type recorder struct {
	mu       sync.Mutex
	evidence []*proto.Evidence
}

func (r *recorder) CreateEvidence(_ context.Context, evidence []*proto.Evidence) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.evidence = append(r.evidence, evidence...)
	return nil
}

func (r *recorder) UpsertRiskTemplates(context.Context, string, []*proto.RiskTemplate) error {
	return nil
}

func (r *recorder) UpsertSubjectTemplates(context.Context, []*proto.SubjectTemplate) error {
	return nil
}
