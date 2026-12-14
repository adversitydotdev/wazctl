package ruletest

import (
	"encoding/xml"
	"fmt"
	"io"
	"strings"
)

type junitTestSuites struct {
	XMLName  xml.Name         `xml:"testsuites"`
	Tests    int              `xml:"tests,attr"`
	Failures int              `xml:"failures,attr"`
	Errors   int              `xml:"errors,attr"`
	Skipped  int              `xml:"skipped,attr"`
	Time     string           `xml:"time,attr"`
	Suites   []junitTestSuite `xml:"testsuite"`
}

type junitTestSuite struct {
	Name     string          `xml:"name,attr"`
	Tests    int             `xml:"tests,attr"`
	Failures int             `xml:"failures,attr"`
	Errors   int             `xml:"errors,attr"`
	Skipped  int             `xml:"skipped,attr"`
	Time     string          `xml:"time,attr"`
	Cases    []junitTestCase `xml:"testcase"`
}

type junitTestCase struct {
	Name      string        `xml:"name,attr"`
	ClassName string        `xml:"classname,attr"`
	Time      string        `xml:"time,attr"`
	Failure   *junitMessage `xml:"failure,omitempty"`
	Error     *junitMessage `xml:"error,omitempty"`
	Skipped   *struct{}     `xml:"skipped,omitempty"`
}

type junitMessage struct {
	Message string `xml:"message,attr"`
	Body    string `xml:",chardata"`
}

// WriteJUnitXML serializes a Report into JUnit XML format for CI systems.
func WriteJUnitXML(w io.Writer, report *Report) error {
	if report == nil {
		return fmt.Errorf("report is nil")
	}

	doc := junitTestSuites{
		Tests:    report.Passed + report.Failed + report.Errors + report.Skipped,
		Failures: report.Failed,
		Errors:   report.Errors,
		Skipped:  report.Skipped,
		Time:     formatSeconds(report.DurationMs),
	}

	for _, s := range report.Suites {
		js := junitTestSuite{
			Name:     s.Name,
			Tests:    s.Passed + s.Failed + s.Errors + s.Skipped,
			Failures: s.Failed,
			Errors:   s.Errors,
			Skipped:  s.Skipped,
			Time:     formatSeconds(s.DurationMs),
		}
		for _, c := range s.Cases {
			jc := junitTestCase{
				Name:      c.Name,
				ClassName: s.Name,
				Time:      formatSeconds(c.DurationMs),
			}
			switch c.Status {
			case StatusSkipped:
				jc.Skipped = &struct{}{}
			case StatusError:
				jc.Error = &junitMessage{Message: c.Error, Body: c.Error}
			case StatusFailed:
				var lines []string
				for _, f := range c.Failures {
					lines = append(lines, f.Message)
				}
				summary := fmt.Sprintf("%d assertion(s) failed", len(c.Failures))
				if len(lines) > 0 {
					summary = lines[0]
				}
				jc.Failure = &junitMessage{
					Message: summary,
					Body:    strings.Join(lines, "\n"),
				}
			}
			js.Cases = append(js.Cases, jc)
		}
		doc.Suites = append(doc.Suites, js)
	}

	if _, err := io.WriteString(w, xml.Header); err != nil {
		return err
	}
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n")
	return err
}

func formatSeconds(ms int64) string {
	return fmt.Sprintf("%.3f", float64(ms)/1000.0)
}
