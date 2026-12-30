package main

import "testing"

func TestReplay(t *testing.T) {
	for i, n := range []int{5, 1, 0} {
		views, err := scenario("host", i)
		if err != nil {
			t.Fatal(err)
		}
		if len(views) != 12 || len(views[11].Latest.Findings) != n {
			t.Fatal(i, views[11].Latest.Findings)
		}
		if i == 0 && views[8].Latest.Findings[0].Rule != "ID-01" {
			t.Fatal("burst missing")
		}
	}
}
