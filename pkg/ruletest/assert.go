package ruletest

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	v2 "github.com/adversitydotdev/wazctl/models/schemas/rules/v2"
)

// AssertionFailure records one mismatch between expected and actual logtest output.
type AssertionFailure struct {
	Field    string `json:"field" yaml:"field"`
	Expected string `json:"expected" yaml:"expected"`
	Actual   string `json:"actual" yaml:"actual"`
	Message  string `json:"message" yaml:"message"`
}

// Evaluate checks every assertion in expect against res and returns all
// mismatches (empty slice means pass).
func Evaluate(expect v2.Expectations, res *LogtestResult) []AssertionFailure {
	var failures []AssertionFailure
	add := func(field, expected, actual, msg string) {
		failures = append(failures, AssertionFailure{
			Field:    field,
			Expected: expected,
			Actual:   actual,
			Message:  msg,
		})
	}

	if expect.Alert != nil && res.Alert != *expect.Alert {
		add("alert",
			strconv.FormatBool(*expect.Alert),
			strconv.FormatBool(res.Alert),
			fmt.Sprintf("alert: expected %t, got %t", *expect.Alert, res.Alert))
	}

	if expect.Decoder != nil {
		var actualName, actualParent string
		if res.Output.Decoder != nil {
			actualName = res.Output.Decoder.Name
			actualParent = res.Output.Decoder.Parent
		}
		if expect.Decoder.Name != "" && actualName != expect.Decoder.Name {
			add("decoder.name", expect.Decoder.Name, actualName,
				fmt.Sprintf("decoder.name: expected %q, got %q", expect.Decoder.Name, actualName))
		}
		if expect.Decoder.Parent != "" && actualParent != expect.Decoder.Parent {
			add("decoder.parent", expect.Decoder.Parent, actualParent,
				fmt.Sprintf("decoder.parent: expected %q, got %q", expect.Decoder.Parent, actualParent))
		}
	}

	if expect.Rule != nil {
		evaluateRule(expect.Rule, res.Output.Rule, add)
	}

	if len(expect.Data) > 0 {
		keys := sortedKeys(expect.Data)
		for _, k := range keys {
			want := expect.Data[k]
			got, ok := LookupDataField(res.Output.Data, k)
			if !ok {
				add("data."+k, want, "<missing>",
					fmt.Sprintf("data.%s: expected %q, but field was not decoded", k, want))
				continue
			}
			if got != want {
				add("data."+k, want, got,
					fmt.Sprintf("data.%s: expected %q, got %q", k, want, got))
			}
		}
	}

	if len(expect.DataRegex) > 0 {
		keys := sortedKeys(expect.DataRegex)
		for _, k := range keys {
			pat := expect.DataRegex[k]
			got, ok := LookupDataField(res.Output.Data, k)
			if !ok {
				add("dataRegex."+k, pat, "<missing>",
					fmt.Sprintf("data.%s: expected regex %q, but field was not decoded", k, pat))
				continue
			}
			re, err := regexp.Compile(pat)
			if err != nil {
				add("dataRegex."+k, pat, got,
					fmt.Sprintf("data.%s: invalid regex %q: %v", k, pat, err))
				continue
			}
			if !re.MatchString(got) {
				add("dataRegex."+k, pat, got,
					fmt.Sprintf("data.%s: value %q did not match regex %q", k, got, pat))
			}
		}
	}

	return failures
}

func evaluateRule(want *v2.RuleExpect, got *LogtestRule, add func(field, expected, actual, msg string)) {
	if want.NotID != "" && got != nil && got.ID == want.NotID {
		add("rule.notId", "!= "+want.NotID, got.ID,
			fmt.Sprintf("rule.notId: rule %q unexpectedly fired", want.NotID))
	}

	requiresMatch := want.ID != "" ||
		want.Level != nil ||
		want.MinLevel != nil ||
		want.MaxLevel != nil ||
		len(want.GroupsContains) > 0 ||
		len(want.MitreContains) > 0 ||
		want.DescriptionContains != "" ||
		want.DescriptionRegex != "" ||
		want.FiredTimes != nil ||
		want.MinFiredTimes != nil

	if !requiresMatch {
		return
	}
	if got == nil {
		add("rule", "matched rule", "<none>", "expected a rule match, but no rule fired")
		return
	}

	if want.ID != "" && got.ID != want.ID {
		add("rule.id", want.ID, got.ID,
			fmt.Sprintf("rule.id: expected %q, got %q", want.ID, got.ID))
	}
	if want.Level != nil && got.Level != *want.Level {
		add("rule.level", strconv.Itoa(*want.Level), strconv.Itoa(got.Level),
			fmt.Sprintf("rule.level: expected %d, got %d", *want.Level, got.Level))
	}
	if want.MinLevel != nil && got.Level < *want.MinLevel {
		add("rule.minLevel", fmt.Sprintf(">= %d", *want.MinLevel), strconv.Itoa(got.Level),
			fmt.Sprintf("rule.level: expected >= %d, got %d", *want.MinLevel, got.Level))
	}
	if want.MaxLevel != nil && got.Level > *want.MaxLevel {
		add("rule.maxLevel", fmt.Sprintf("<= %d", *want.MaxLevel), strconv.Itoa(got.Level),
			fmt.Sprintf("rule.level: expected <= %d, got %d", *want.MaxLevel, got.Level))
	}

	for _, grp := range want.GroupsContains {
		if !slices.Contains(got.Groups, grp) {
			add("rule.groupsContains", grp, strings.Join(got.Groups, ","),
				fmt.Sprintf("rule.groups: missing expected group %q (got %v)", grp, got.Groups))
		}
	}

	var mitreIDs []string
	if got.Mitre != nil {
		mitreIDs = got.Mitre.ID
	}
	for _, mid := range want.MitreContains {
		if !slices.Contains(mitreIDs, mid) {
			add("rule.mitreContains", mid, strings.Join(mitreIDs, ","),
				fmt.Sprintf("rule.mitre.id: missing expected technique %q (got %v)", mid, mitreIDs))
		}
	}

	if want.DescriptionContains != "" && !strings.Contains(got.Description, want.DescriptionContains) {
		add("rule.descriptionContains", want.DescriptionContains, got.Description,
			fmt.Sprintf("rule.description: %q does not contain %q", got.Description, want.DescriptionContains))
	}
	if want.DescriptionRegex != "" {
		re, err := regexp.Compile(want.DescriptionRegex)
		if err != nil {
			add("rule.descriptionRegex", want.DescriptionRegex, got.Description,
				fmt.Sprintf("rule.descriptionRegex: invalid regex %q: %v", want.DescriptionRegex, err))
		} else if !re.MatchString(got.Description) {
			add("rule.descriptionRegex", want.DescriptionRegex, got.Description,
				fmt.Sprintf("rule.description: %q did not match regex %q", got.Description, want.DescriptionRegex))
		}
	}

	if want.FiredTimes != nil && got.FiredTimes != *want.FiredTimes {
		add("rule.firedTimes", strconv.Itoa(*want.FiredTimes), strconv.Itoa(got.FiredTimes),
			fmt.Sprintf("rule.firedtimes: expected %d, got %d", *want.FiredTimes, got.FiredTimes))
	}
	if want.MinFiredTimes != nil && got.FiredTimes < *want.MinFiredTimes {
		add("rule.minFiredTimes", fmt.Sprintf(">= %d", *want.MinFiredTimes), strconv.Itoa(got.FiredTimes),
			fmt.Sprintf("rule.firedtimes: expected >= %d, got %d", *want.MinFiredTimes, got.FiredTimes))
	}
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
