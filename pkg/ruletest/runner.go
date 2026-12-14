package ruletest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	wasabi "github.com/adversitydotdev/wasabi/v4"
	v2 "github.com/adversitydotdev/wazctl/models/schemas/rules/v2"
	"github.com/adversitydotdev/wazctl/pkg/actions"
)

// Status represents the outcome of a single test case.
type Status string

const (
	StatusPassed  Status = "passed"
	StatusFailed  Status = "failed"
	StatusSkipped Status = "skipped"
	StatusError   Status = "error"
)

// LogtestClient is the minimal subset of actions.WazctlClient required to run
// logtest-based rule tests.
type LogtestClient interface {
	RunLogtest(ctx context.Context, opts actions.LogtestOptions) (*wasabi.ApiResponse, error)
	EndLogtestSession(ctx context.Context, token string) (*wasabi.ApiResponse, error)
}

// FixtureClient is the optional subset of actions.WazctlClient used when
// --deploy is enabled to upload and clean up temporary rules, decoders, and
// CDB lists.
type FixtureClient interface {
	PutRuleFile(ctx context.Context, filename string, content []byte, relativeDirname string, overwrite bool) (json.RawMessage, error)
	DeleteRuleFile(ctx context.Context, filename, relativeDirname string) (*wasabi.ApiControllersMitreControllerGetGroups200Response, error)
	PutDecoderFile(ctx context.Context, filename string, content []byte, relativeDirname string, overwrite bool) (json.RawMessage, error)
	DeleteDecoderFile(ctx context.Context, filename, relativeDirname string) (*wasabi.ApiControllersMitreControllerGetGroups200Response, error)
	PutCDBListFile(ctx context.Context, filename string, content []byte, overwrite bool) (json.RawMessage, error)
	DeleteCDBListFile(ctx context.Context, filename string) (*wasabi.ApiControllersClusterControllerUpdateConfiguration200Response, error)
}

// RunOptions configures how test suites are executed.
type RunOptions struct {
	DeployFixtures bool
	Filter         *regexp.Regexp
	FailFast       bool
	ErrOut         io.Writer
}

// Report aggregates results across one or more rule test suites.
type Report struct {
	Suites     []SuiteResult `json:"suites" yaml:"suites"`
	Passed     int           `json:"passed" yaml:"passed"`
	Failed     int           `json:"failed" yaml:"failed"`
	Skipped    int           `json:"skipped" yaml:"skipped"`
	Errors     int           `json:"errors" yaml:"errors"`
	DurationMs int64         `json:"durationMs" yaml:"durationMs"`
}

// Success reports true when no test cases failed or errored.
func (r *Report) Success() bool {
	return r.Failed == 0 && r.Errors == 0
}

// SuiteResult captures outcomes for a single rule test YAML file.
type SuiteResult struct {
	File       string       `json:"file" yaml:"file"`
	Name       string       `json:"name" yaml:"name"`
	Cases      []CaseResult `json:"cases" yaml:"cases"`
	Passed     int          `json:"passed" yaml:"passed"`
	Failed     int          `json:"failed" yaml:"failed"`
	Skipped    int          `json:"skipped" yaml:"skipped"`
	Errors     int          `json:"errors" yaml:"errors"`
	DurationMs int64        `json:"durationMs" yaml:"durationMs"`
}

// ActualSummary captures key observed fields from the final logtest output for
// quick inspection in tables and JSON reports.
type ActualSummary struct {
	Alert       bool   `json:"alert" yaml:"alert"`
	RuleID      string `json:"ruleId,omitempty" yaml:"ruleId,omitempty"`
	RuleLevel   int    `json:"ruleLevel,omitempty" yaml:"ruleLevel,omitempty"`
	DecoderName string `json:"decoderName,omitempty" yaml:"decoderName,omitempty"`
}

// CaseResult captures the outcome of one TestCase.
type CaseResult struct {
	Name       string             `json:"name" yaml:"name"`
	Status     Status             `json:"status" yaml:"status"`
	DurationMs int64              `json:"durationMs" yaml:"durationMs"`
	Actual     *ActualSummary     `json:"actual,omitempty" yaml:"actual,omitempty"`
	Failures   []AssertionFailure `json:"failures,omitempty" yaml:"failures,omitempty"`
	Error      string             `json:"error,omitempty" yaml:"error,omitempty"`
}

// Runner executes v2 RuleTestSuites against a Wazuh manager.
type Runner struct {
	Logtest  LogtestClient
	Fixtures FixtureClient
}

// NewRunner creates a Runner backed by a live actions.WazctlClient.
func NewRunner(client *actions.WazctlClient) *Runner {
	return &Runner{
		Logtest:  client,
		Fixtures: client,
	}
}

// DiscoverFiles expands file and directory arguments into a sorted, deduplicated
// list of YAML/JSON rule test file paths.
func DiscoverFiles(paths []string) ([]string, error) {
	if len(paths) == 0 {
		return nil, fmt.Errorf("at least one rule test file or directory is required")
	}
	seen := make(map[string]struct{})
	var files []string
	add := func(p string) {
		clean := filepath.Clean(p)
		if _, ok := seen[clean]; !ok {
			seen[clean] = struct{}{}
			files = append(files, clean)
		}
	}

	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return nil, fmt.Errorf("stat %s: %w", p, err)
		}
		if !info.IsDir() {
			add(p)
			continue
		}
		err = filepath.WalkDir(p, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			base := d.Name()
			if d.IsDir() {
				if path != p && strings.HasPrefix(base, ".") {
					return filepath.SkipDir
				}
				return nil
			}
			// Skip hidden files like .wazctl.yaml when scanning directories.
			if strings.HasPrefix(base, ".") {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(base))
			if ext == ".yaml" || ext == ".yml" {
				add(path)
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("scanning %s: %w", p, err)
		}
	}

	if len(files) == 0 {
		return nil, fmt.Errorf("no rule test YAML files found in %s", strings.Join(paths, ", "))
	}
	sort.Strings(files)
	return files, nil
}

// RunFiles loads, validates, and runs all rule test suites at files.
func (r *Runner) RunFiles(ctx context.Context, files []string, opts RunOptions) (*Report, error) {
	start := time.Now()
	report := &Report{}

	for _, file := range files {
		suite, err := v2.LoadFile(file)
		if err != nil {
			return nil, err
		}
		baseDir := filepath.Dir(file)
		if opts.DeployFixtures {
			if err := v2.ValidateFixtures(suite, baseDir); err != nil {
				return nil, fmt.Errorf("%s: %w", file, err)
			}
		}

		sr, err := r.RunSuite(ctx, suite, file, baseDir, opts)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		report.Suites = append(report.Suites, sr)
		report.Passed += sr.Passed
		report.Failed += sr.Failed
		report.Skipped += sr.Skipped
		report.Errors += sr.Errors

		if opts.FailFast && (sr.Failed > 0 || sr.Errors > 0) {
			break
		}
	}

	report.DurationMs = time.Since(start).Milliseconds()
	return report, nil
}

// RunSuite executes a single parsed v2 RuleTestSuite.
func (r *Runner) RunSuite(ctx context.Context, suite *v2.RuleTestSuite, file, baseDir string, opts RunOptions) (SuiteResult, error) {
	if r.Logtest == nil {
		return SuiteResult{}, fmt.Errorf("logtest client is not configured")
	}

	start := time.Now()
	sr := SuiteResult{
		File: file,
		Name: suite.Name,
	}

	var cleanup func()
	if opts.DeployFixtures && (len(suite.Rules) > 0 || len(suite.Decoders) > 0 || len(suite.Lists) > 0) {
		var err error
		cleanup, err = r.deployFixtures(ctx, suite, baseDir, opts.ErrOut)
		if err != nil {
			return sr, err
		}
		defer cleanup()
	}

	defaultFormat := "syslog"
	defaultLocation := "wazctl"
	if suite.Defaults != nil {
		if suite.Defaults.LogFormat != "" {
			defaultFormat = suite.Defaults.LogFormat
		}
		if suite.Defaults.Location != "" {
			defaultLocation = suite.Defaults.Location
		}
	}

	for _, tc := range suite.Cases {
		if tc.Skip || (opts.Filter != nil && !opts.Filter.MatchString(tc.Name)) {
			sr.Cases = append(sr.Cases, CaseResult{
				Name:   tc.Name,
				Status: StatusSkipped,
			})
			sr.Skipped++
			continue
		}

		cr := r.runCase(ctx, tc, defaultFormat, defaultLocation)
		sr.Cases = append(sr.Cases, cr)
		switch cr.Status {
		case StatusPassed:
			sr.Passed++
		case StatusFailed:
			sr.Failed++
		case StatusError:
			sr.Errors++
		case StatusSkipped:
			sr.Skipped++
		}

		if opts.FailFast && (cr.Status == StatusFailed || cr.Status == StatusError) {
			break
		}
	}

	sr.DurationMs = time.Since(start).Milliseconds()
	return sr, nil
}

func (r *Runner) runCase(ctx context.Context, tc v2.TestCase, defaultFormat, defaultLocation string) CaseResult {
	start := time.Now()
	cr := CaseResult{Name: tc.Name}

	caseFormat := defaultFormat
	if tc.LogFormat != "" {
		caseFormat = tc.LogFormat
	}
	caseLocation := defaultLocation
	if tc.Location != "" {
		caseLocation = tc.Location
	}

	var (
		token     string
		lastRes   *LogtestResult
		activeTok string
	)
	defer func() {
		if activeTok != "" {
			r.endSessionBestEffort(activeTok)
		}
	}()

	for _, ev := range tc.Events {
		repeat := ev.Repeat
		if repeat <= 0 {
			repeat = 1
		}
		fmtVal := caseFormat
		if ev.LogFormat != "" {
			fmtVal = ev.LogFormat
		}
		locVal := caseLocation
		if ev.Location != "" {
			locVal = ev.Location
		}

		for i := 0; i < repeat; i++ {
			reqToken := ""
			if tc.Stateful {
				reqToken = token
			}
			resp, err := r.Logtest.RunLogtest(ctx, actions.LogtestOptions{
				Event:     ev.Event,
				LogFormat: fmtVal,
				Location:  locVal,
				Token:     reqToken,
			})
			if err != nil {
				cr.Status = StatusError
				cr.Error = err.Error()
				cr.DurationMs = time.Since(start).Milliseconds()
				return cr
			}
			parsed, err := ParseLogtestResponse(resp)
			if err != nil {
				cr.Status = StatusError
				cr.Error = err.Error()
				cr.DurationMs = time.Since(start).Milliseconds()
				return cr
			}
			if parsed.CodeMsg < 0 {
				cr.Status = StatusError
				cr.Error = fmt.Sprintf("logtest engine error (codemsg=%d): %s", parsed.CodeMsg, strings.Join(parsed.Messages, "; "))
				cr.DurationMs = time.Since(start).Milliseconds()
				return cr
			}

			if tc.Stateful {
				if parsed.Token != "" {
					token = parsed.Token
					activeTok = parsed.Token
				}
			} else if parsed.Token != "" {
				// Close stateless session immediately so we never exhaust the manager's session pool.
				r.endSessionBestEffort(parsed.Token)
			}
			lastRes = parsed
		}
	}

	if lastRes == nil {
		cr.Status = StatusError
		cr.Error = "no events were executed"
		cr.DurationMs = time.Since(start).Milliseconds()
		return cr
	}

	summary := &ActualSummary{Alert: lastRes.Alert}
	if lastRes.Output.Rule != nil {
		summary.RuleID = lastRes.Output.Rule.ID
		summary.RuleLevel = lastRes.Output.Rule.Level
	}
	if lastRes.Output.Decoder != nil {
		summary.DecoderName = lastRes.Output.Decoder.Name
	}
	cr.Actual = summary

	failures := Evaluate(tc.Expect, lastRes)
	if len(failures) > 0 {
		cr.Status = StatusFailed
		cr.Failures = failures
	} else {
		cr.Status = StatusPassed
	}
	cr.DurationMs = time.Since(start).Milliseconds()
	return cr
}

func (r *Runner) endSessionBestEffort(token string) {
	cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, _ = r.Logtest.EndLogtestSession(cleanupCtx, token)
}

type deployedItem struct {
	kind string // "rule", "decoder", "list"
	name string
}

func (r *Runner) deployFixtures(ctx context.Context, suite *v2.RuleTestSuite, baseDir string, errOut io.Writer) (func(), error) {
	if r.Fixtures == nil {
		return nil, fmt.Errorf("fixture client is not configured for --deploy")
	}

	suffix := fmt.Sprintf("%d", time.Now().UnixNano()%1e9)
	var deployed []deployedItem

	cleanup := func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		// Remove in reverse dependency order: rules -> decoders -> lists.
		for i := len(deployed) - 1; i >= 0; i-- {
			it := deployed[i]
			var err error
			switch it.kind {
			case "rule":
				_, err = r.Fixtures.DeleteRuleFile(cleanupCtx, it.name, "")
			case "decoder":
				_, err = r.Fixtures.DeleteDecoderFile(cleanupCtx, it.name, "")
			case "list":
				_, err = r.Fixtures.DeleteCDBListFile(cleanupCtx, it.name)
			}
			if err != nil && errOut != nil {
				fmt.Fprintf(errOut, "warning: failed to clean up %s fixture %q: %v\n", it.kind, it.name, err)
			}
		}
	}

	// Upload in dependency order: lists -> decoders -> rules.
	for i, f := range suite.Lists {
		rf, err := v2.ResolveFixture(f, baseDir, fmt.Sprintf("wazctl_test_list_%s_%d", suffix, i))
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("lists[%d]: %w", i, err)
		}
		if _, err := r.Fixtures.PutCDBListFile(ctx, rf.Name, rf.Content, true); err != nil {
			cleanup()
			return nil, fmt.Errorf("deploying CDB list %q: %w", rf.Name, err)
		}
		deployed = append(deployed, deployedItem{kind: "list", name: rf.Name})
	}

	for i, f := range suite.Decoders {
		rf, err := v2.ResolveFixture(f, baseDir, fmt.Sprintf("wazctl_test_decoder_%s_%d.xml", suffix, i))
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("decoders[%d]: %w", i, err)
		}
		if _, err := r.Fixtures.PutDecoderFile(ctx, rf.Name, rf.Content, "", true); err != nil {
			cleanup()
			return nil, fmt.Errorf("deploying decoder %q: %w", rf.Name, err)
		}
		deployed = append(deployed, deployedItem{kind: "decoder", name: rf.Name})
	}

	for i, f := range suite.Rules {
		rf, err := v2.ResolveFixture(f, baseDir, fmt.Sprintf("wazctl_test_rule_%s_%d.xml", suffix, i))
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("rules[%d]: %w", i, err)
		}
		if _, err := r.Fixtures.PutRuleFile(ctx, rf.Name, rf.Content, "", true); err != nil {
			cleanup()
			return nil, fmt.Errorf("deploying rule %q: %w", rf.Name, err)
		}
		deployed = append(deployed, deployedItem{kind: "rule", name: rf.Name})
	}

	return cleanup, nil
}
