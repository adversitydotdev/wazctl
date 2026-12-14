package ruletest

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	wasabi "github.com/adversitydotdev/wasabi/v4"
	v2 "github.com/adversitydotdev/wazctl/models/schemas/rules/v2"
	"github.com/adversitydotdev/wazctl/pkg/actions"
)

type fakeLogtest struct {
	runFn   func(ctx context.Context, opts actions.LogtestOptions) (*wasabi.ApiResponse, error)
	calls   []actions.LogtestOptions
	ended   []string
	nextTok int
}

func (f *fakeLogtest) RunLogtest(ctx context.Context, opts actions.LogtestOptions) (*wasabi.ApiResponse, error) {
	f.calls = append(f.calls, opts)
	return f.runFn(ctx, opts)
}

func (f *fakeLogtest) EndLogtestSession(_ context.Context, token string) (*wasabi.ApiResponse, error) {
	f.ended = append(f.ended, token)
	return &wasabi.ApiResponse{}, nil
}

type fakeFixtures struct {
	ops         []string
	failOnPutOp string
}

func (f *fakeFixtures) PutRuleFile(_ context.Context, filename string, _ []byte, _ string, _ bool) (json.RawMessage, error) {
	op := "put:rule:" + filename
	f.ops = append(f.ops, op)
	if f.failOnPutOp == op {
		return nil, errors.New("boom")
	}
	return json.RawMessage(`{"error":0}`), nil
}

func (f *fakeFixtures) DeleteRuleFile(_ context.Context, filename, _ string) (*wasabi.ApiControllersMitreControllerGetGroups200Response, error) {
	f.ops = append(f.ops, "del:rule:"+filename)
	return nil, nil
}

func (f *fakeFixtures) PutDecoderFile(_ context.Context, filename string, _ []byte, _ string, _ bool) (json.RawMessage, error) {
	op := "put:decoder:" + filename
	f.ops = append(f.ops, op)
	if f.failOnPutOp == op {
		return nil, errors.New("boom")
	}
	return json.RawMessage(`{"error":0}`), nil
}

func (f *fakeFixtures) DeleteDecoderFile(_ context.Context, filename, _ string) (*wasabi.ApiControllersMitreControllerGetGroups200Response, error) {
	f.ops = append(f.ops, "del:decoder:"+filename)
	return nil, nil
}

func (f *fakeFixtures) PutCDBListFile(_ context.Context, filename string, _ []byte, _ bool) (json.RawMessage, error) {
	op := "put:list:" + filename
	f.ops = append(f.ops, op)
	if f.failOnPutOp == op {
		return nil, errors.New("boom")
	}
	return json.RawMessage(`{"error":0}`), nil
}

func (f *fakeFixtures) DeleteCDBListFile(_ context.Context, filename string) (*wasabi.ApiControllersClusterControllerUpdateConfiguration200Response, error) {
	f.ops = append(f.ops, "del:list:"+filename)
	return nil, nil
}

func apiResp(data map[string]any) *wasabi.ApiResponse {
	return &wasabi.ApiResponse{
		AdditionalProperties: map[string]any{
			"data":  data,
			"error": 0,
		},
	}
}

func TestLookupDataField(t *testing.T) {
	data := map[string]any{
		"srcip":  "1.2.3.4",
		"flat.k": "flatval",
		"win": map[string]any{
			"system": map[string]any{
				"eventID": float64(4625),
				"active":  true,
			},
		},
	}

	checks := []struct {
		key  string
		want string
		ok   bool
	}{
		{"srcip", "1.2.3.4", true},
		{"flat.k", "flatval", true},
		{"win.system.eventID", "4625", true},
		{"win.system.active", "true", true},
		{"win.system.missing", "", false},
		{"nope", "", false},
	}
	for _, tc := range checks {
		got, ok := LookupDataField(data, tc.key)
		if ok != tc.ok || got != tc.want {
			t.Errorf("LookupDataField(%q) = (%q, %v), want (%q, %v)", tc.key, got, ok, tc.want, tc.ok)
		}
	}
}

func TestEvaluateAllAssertions(t *testing.T) {
	res := &LogtestResult{
		Alert: true,
		Output: LogtestOutput{
			Decoder: &LogtestDecoder{Name: "sshd", Parent: "sshd"},
			Rule: &LogtestRule{
				ID:          "100101",
				Level:       10,
				Description: "SSH brute-force from 203.0.113.10",
				Groups:      []string{"local", "sshd", "authentication_failures"},
				FiredTimes:  5,
				Mitre:       &LogtestMitre{ID: []string{"T1110", "T1110.001"}},
			},
			Data: map[string]any{
				"srcip":   "203.0.113.10",
				"dstuser": "admin",
			},
		},
	}

	bTrue := true
	lvl10 := 10
	lvl8 := 8
	lvl12 := 12
	ft5 := 5
	ft3 := 3

	passExpect := v2.Expectations{
		Alert:   &bTrue,
		Decoder: &v2.DecoderExpect{Name: "sshd", Parent: "sshd"},
		Rule: &v2.RuleExpect{
			ID:                  "100101",
			NotID:               "100100",
			Level:               &lvl10,
			MinLevel:            &lvl8,
			MaxLevel:            &lvl12,
			GroupsContains:      []string{"local", "sshd"},
			MitreContains:       []string{"T1110"},
			DescriptionContains: "brute-force",
			DescriptionRegex:    `from 203\.0\.113\.\d+`,
			FiredTimes:          &ft5,
			MinFiredTimes:       &ft3,
		},
		Data:      map[string]string{"srcip": "203.0.113.10"},
		DataRegex: map[string]string{"dstuser": "^adm"},
	}
	if failures := Evaluate(passExpect, res); len(failures) != 0 {
		t.Fatalf("expected zero failures, got %+v", failures)
	}

	// Now verify failures are all collected
	bFalse := false
	failExpect := v2.Expectations{
		Alert:   &bFalse,
		Decoder: &v2.DecoderExpect{Name: "json"},
		Rule: &v2.RuleExpect{
			ID:            "999999",
			NotID:         "100101",
			MinLevel:      &lvl12,
			MitreContains: []string{"T9999"},
		},
		Data:      map[string]string{"srcip": "1.1.1.1", "missing": "x"},
		DataRegex: map[string]string{"dstuser": "^root$"},
	}
	failures := Evaluate(failExpect, res)
	if len(failures) != 9 {
		t.Fatalf("expected 9 failures, got %d: %+v", len(failures), failures)
	}
}

func TestRunnerStatefulSessionAndFixtureLifecycle(t *testing.T) {
	lt := &fakeLogtest{
		runFn: func(_ context.Context, opts actions.LogtestOptions) (*wasabi.ApiResponse, error) {
			tok := opts.Token
			if tok == "" {
				tok = "tok-1"
			}
			// Simulate correlation firing on 3rd stateful call
			ruleID := "100100"
			level := 5
			if opts.Token != "" && len(ltCallsCount(opts)) > 0 {
				ruleID = "100101"
				level = 10
			}
			return apiResp(map[string]any{
				"token":   tok,
				"alert":   true,
				"codemsg": 0,
				"output": map[string]any{
					"decoder": map[string]any{"name": "sshd"},
					"rule": map[string]any{
						"id":          ruleID,
						"level":       level,
						"description": "test",
						"groups":      []string{"local"},
					},
				},
			}), nil
		},
	}
	fx := &fakeFixtures{}
	runner := &Runner{Logtest: lt, Fixtures: fx}

	bTrue := true
	suite := &v2.RuleTestSuite{
		SchemaVersion: 2,
		Name:          "lifecycle_suite",
		Lists:         []v2.Fixture{{Name: "l1", Content: "a:b\n"}},
		Decoders:      []v2.Fixture{{Name: "d1.xml", Content: `<decoder name="d1"><prematch>^x</prematch></decoder>`}},
		Rules:         []v2.Fixture{{Name: "r1.xml", Content: `<group name="local,"><rule id="100100" level="5"><description>x</description></rule></group>`}},
		Cases: []v2.TestCase{
			{
				Name:   "stateless_pass",
				Events: []v2.EventInput{{Event: "ev1"}},
				Expect: v2.Expectations{Alert: &bTrue, Rule: &v2.RuleExpect{ID: "100100"}},
			},
			{
				Name:     "stateful_repeat_pass",
				Stateful: true,
				Events:   []v2.EventInput{{Event: "ev2", Repeat: 3}},
				Expect:   v2.Expectations{Alert: &bTrue, Rule: &v2.RuleExpect{ID: "100101"}},
			},
			{
				Name:   "skipped_case",
				Skip:   true,
				Events: []v2.EventInput{{Event: "ev3"}},
				Expect: v2.Expectations{Alert: &bTrue},
			},
		},
	}

	sr, err := runner.RunSuite(context.Background(), suite, "suite.yaml", "", RunOptions{DeployFixtures: true})
	if err != nil {
		t.Fatalf("RunSuite error: %v", err)
	}
	if sr.Passed != 2 || sr.Failed != 0 || sr.Skipped != 1 || sr.Errors != 0 {
		t.Fatalf("unexpected counts: %+v", sr)
	}

	// Verify upload order (list -> decoder -> rule) and reverse cleanup (rule -> decoder -> list)
	wantOps := []string{
		"put:list:l1",
		"put:decoder:d1.xml",
		"put:rule:r1.xml",
		"del:rule:r1.xml",
		"del:decoder:d1.xml",
		"del:list:l1",
	}
	if strings.Join(fx.ops, ",") != strings.Join(wantOps, ",") {
		t.Fatalf("fixture ops = %v, want %v", fx.ops, wantOps)
	}

	// Stateless call sends empty token; stateful calls reuse tok-1 on calls 2 and 3
	if len(lt.calls) != 4 {
		t.Fatalf("logtest calls = %d, want 4", len(lt.calls))
	}
	if lt.calls[0].Token != "" || lt.calls[1].Token != "" || lt.calls[2].Token != "tok-1" || lt.calls[3].Token != "tok-1" {
		t.Fatalf("unexpected session token sequence: %+v", lt.calls)
	}
	// Both the stateless session and the stateful session must be closed
	if len(lt.ended) != 2 {
		t.Fatalf("expected 2 EndLogtestSession calls, got %d (%v)", len(lt.ended), lt.ended)
	}
}

func ltCallsCount(opts actions.LogtestOptions) string { return opts.Token }

func TestRunnerDeployRollbackOnFailure(t *testing.T) {
	fx := &fakeFixtures{failOnPutOp: "put:rule:r1.xml"}
	runner := &Runner{Logtest: &fakeLogtest{}, Fixtures: fx}
	suite := &v2.RuleTestSuite{
		SchemaVersion: 2,
		Name:          "rollback_suite",
		Lists:         []v2.Fixture{{Name: "l1", Content: "a:b\n"}},
		Decoders:      []v2.Fixture{{Name: "d1.xml", Content: `<decoder name="d1"><prematch>^x</prematch></decoder>`}},
		Rules:         []v2.Fixture{{Name: "r1.xml", Content: `<group name="local,"><rule id="100100" level="5"><description>x</description></rule></group>`}},
		Cases: []v2.TestCase{{
			Name:   "c1",
			Events: []v2.EventInput{{Event: "x"}},
			Expect: v2.Expectations{Alert: new(bool)},
		}},
	}

	_, err := runner.RunSuite(context.Background(), suite, "s.yaml", "", RunOptions{DeployFixtures: true})
	if err == nil {
		t.Fatal("expected deploy error")
	}
	wantOps := []string{"put:list:l1", "put:decoder:d1.xml", "put:rule:r1.xml", "del:decoder:d1.xml", "del:list:l1"}
	if strings.Join(fx.ops, ",") != strings.Join(wantOps, ",") {
		t.Fatalf("rollback ops = %v, want %v", fx.ops, wantOps)
	}
}

func TestRunnerFilterFailFastAndJUnit(t *testing.T) {
	lt := &fakeLogtest{
		runFn: func(_ context.Context, _ actions.LogtestOptions) (*wasabi.ApiResponse, error) {
			return apiResp(map[string]any{"alert": false, "codemsg": 0, "output": map[string]any{}}), nil
		},
	}
	runner := &Runner{Logtest: lt}
	bTrue := true
	suite := &v2.RuleTestSuite{
		SchemaVersion: 2,
		Name:          "filter_suite",
		Cases: []v2.TestCase{
			{Name: "alpha_fail", Events: []v2.EventInput{{Event: "e"}}, Expect: v2.Expectations{Alert: &bTrue}},
			{Name: "alpha_second", Events: []v2.EventInput{{Event: "e"}}, Expect: v2.Expectations{Alert: &bTrue}},
			{Name: "beta_ignored", Events: []v2.EventInput{{Event: "e"}}, Expect: v2.Expectations{Alert: &bTrue}},
		},
	}

	sr, err := runner.RunSuite(context.Background(), suite, "f.yaml", "", RunOptions{
		Filter:   regexp.MustCompile("^alpha_"),
		FailFast: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if sr.Failed != 1 || len(sr.Cases) != 1 {
		t.Fatalf("expected fail-fast to stop after first failure, got %+v", sr)
	}

	report := &Report{Suites: []SuiteResult{sr}, Failed: sr.Failed}
	var buf bytes.Buffer
	if err := WriteJUnitXML(&buf, report); err != nil {
		t.Fatalf("WriteJUnitXML error: %v", err)
	}
	var parsed junitTestSuites
	if err := xml.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid JUnit XML: %v\n%s", err, buf.String())
	}
	if parsed.Failures != 1 || len(parsed.Suites) != 1 || parsed.Suites[0].Cases[0].Failure == nil {
		t.Fatalf("unexpected JUnit structure: %+v", parsed)
	}
}

func TestDiscoverFilesSkipsDotfiles(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, ".wazctl.yaml"), []byte("x"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "a.yaml"), []byte("x"), 0o600)
	_ = os.MkdirAll(filepath.Join(dir, "sub"), 0o750)
	_ = os.WriteFile(filepath.Join(dir, "sub", "b.yml"), []byte("x"), 0o600)
	_ = os.MkdirAll(filepath.Join(dir, ".hidden"), 0o750)
	_ = os.WriteFile(filepath.Join(dir, ".hidden", "c.yaml"), []byte("x"), 0o600)

	files, err := DiscoverFiles([]string{dir})
	if err != nil {
		t.Fatalf("DiscoverFiles error: %v", err)
	}
	if len(files) != 2 {
		t.Fatalf("expected 2 files, got %v", files)
	}
}
