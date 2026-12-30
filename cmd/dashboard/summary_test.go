package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSummaryAllowList(t *testing.T) {
	var c SupportCounts
	if e := json.Unmarshal([]byte(`{"Host":"private","Operator":"private","Note":"private","Processes":0,"Findings":3,"Network":["private"]}`), &c); e != nil {
		t.Fatal(e)
	}
	b, e := summaryJSON(c)
	if e != nil || strings.Contains(b, "private") || !strings.Contains(b, `"Processes": 0`) || !strings.Contains(b, `"Connections": null`) {
		t.Fatal(b, e)
	}
	bad := -1
	c.Issues = &bad
	if _, e = summaryJSON(c); e == nil {
		t.Fatal("negative count accepted")
	}
}
