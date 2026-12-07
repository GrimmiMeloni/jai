package live

import (
	"strings"
	"testing"
)

func TestBuildShapeQuery_WIPUsesDateSpineAndProjectLiteral(t *testing.T) {
	sql, err := BuildShapeQuery(QueryParams{Measure: "wip", Project: "PC", From: "2026-01-01", To: "2026-01-03"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"generate_series", "fact_field_interval", "field = 'status'", "list_contains(getvariable('wip_stages')", "f.project = 'PC'", "GROUP BY slice"} {
		if !strings.Contains(sql, want) {
			t.Fatalf("missing %q in %s", want, sql)
		}
	}
}

func TestBuildShapeQuery_CFDStacksByStage(t *testing.T) {
	sql, err := BuildShapeQuery(QueryParams{Measure: "cfd", To: "2026-01-03"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sql, "stage") || !strings.Contains(sql, "generate_series") {
		t.Fatalf("bad CFD SQL: %s", sql)
	}
}

func TestBuildShapeQuery_SecurityDueDateBuckets(t *testing.T) {
	sql, err := BuildShapeQuery(QueryParams{Measure: "security_sla", Project: "PC"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"due_date", "security_types", "sla:compliant", "sla:breached", "sla:open_overdue", "sla:open_within", "sla:missing_due_date", "__timing"} {
		if !strings.Contains(sql, want) {
			t.Fatalf("missing %q in %s", want, sql)
		}
	}
}

func TestBuildShapeQuery_RejectsBadInput(t *testing.T) {
	if _, err := BuildShapeQuery(QueryParams{Measure: "wip", From: "x'; DROP"}); err == nil {
		t.Fatal("expected bad date error")
	}
	if _, err := BuildShapeQuery(QueryParams{Measure: "cycle_time"}); err == nil {
		t.Fatal("expected non-shape measure error")
	}
}

func TestWhitelistShapeRouting(t *testing.T) {
	w := NewWhitelist([]string{"PC"})
	sql, err := w.Build(QueryParams{Measure: "wip", Project: "PC", Grain: "week", Cohort: "open"})
	if err != nil || !strings.Contains(sql, "generate_series") {
		t.Fatalf("shape not routed: %v %s", err, sql)
	}
	if _, err := w.Build(QueryParams{Measure: "wip", Project: "NOPE"}); err == nil {
		t.Fatal("unknown project must be rejected")
	}
	if _, err := w.BuildIssues(QueryParams{Measure: "wip"}, "2026-01-01", "", 10); err == nil {
		t.Fatal("drill-through must be unsupported for shape measures")
	}
}

func TestShapeQueriesExecute(t *testing.T) {
	path := buildFixtureDBWithOptions(t, `
ALTER TABLE jai.issues ADD COLUMN project VARCHAR;
ALTER TABLE jai.issues ADD COLUMN type VARCHAR;
ALTER TABLE jai.issues ADD COLUMN resolved VARCHAR;
ALTER TABLE jai.issues ADD COLUMN due_date VARCHAR;
UPDATE jai.issues SET project='ROX', type='Vuln', created='2024-01-01 00:00:00';
UPDATE jai.issues SET resolved='2024-01-10 12:00:00', due_date='2024-01-10 00:00:00' WHERE key='ROX-1';
UPDATE jai.issues SET resolved='2024-02-20 00:00:00', due_date='2024-02-10 00:00:00' WHERE key='ROX-2';
UPDATE jai.issues SET due_date='2024-03-01 00:00:00' WHERE key='ROX-3';
UPDATE jai.issues SET resolved='garbage', due_date='2024-01-01 00:00:00' WHERE key='ROX-4';
INSERT INTO jai.fact_field_interval VALUES
  (7,'ROX-1','ROX','status',0,'','To Do','todo','', TIMESTAMP '2024-01-01', TIMESTAMP '2024-01-02', 0),
  (7,'ROX-1','ROX','status',1,'','Prog','active','', TIMESTAMP '2024-01-02', NULL, 1),
  (7,'ROX-2','ROX','status',0,'','Prog','active','', TIMESTAMP '2024-01-02', TIMESTAMP '2024-01-03', 0),
  (7,'ROX-2','ROX','status',1,'','?','','unknown', TIMESTAMP '2024-01-03', NULL, 1),
  (7,'ROX-1','ROX','assignee',0,'a1','Ann','','', TIMESTAMP '2024-01-01', TIMESTAMP '2024-01-03', 0),
  (7,'ROX-2','ROX','assignee',0,'','','','unknown', TIMESTAMP '2024-01-01', NULL, 1);
`)
	eng, err := NewEngine(EngineConfig{DBPath: path, WIPStages: []string{"active"}, SecurityTypes: []string{"Vuln"}})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	run := func(p QueryParams) []map[string]any {
		t.Helper()
		sql, err := BuildShapeQuery(p)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := eng.QueryCheck(sql)
		if err != nil {
			t.Fatalf("%v\n%s", err, sql)
		}
		return rows
	}
	wip := run(QueryParams{Measure: "wip", From: "2024-01-01", To: "2024-01-04", AsOf: "2024-01-05"})
	want := map[string]float64{"2024-01-01": 0, "2024-01-02": 2, "2024-01-03": 1, "2024-01-04": 1}
	if len(wip) != 4 {
		t.Fatalf("wip rows: %v", wip)
	}
	for _, r := range wip {
		if r["n"].(float64) != want[r["slice"].(string)] {
			t.Fatalf("wip %v want %v", r, want)
		}
	}
	if cfd := run(QueryParams{Measure: "cfd", From: "2024-01-02", To: "2024-01-02"}); len(cfd) != 1 && len(cfd) != 2 {
		t.Fatalf("cfd rows: %v", cfd)
	}
	// as_of without to: the final spine point (the as_of day) must still include open intervals.
	open := run(QueryParams{Measure: "wip", From: "2024-01-01", AsOf: "2024-01-05"})
	if len(open) != 5 || open[4]["slice"] != "2024-01-05" || open[4]["n"].(float64) != 1 {
		t.Fatalf("as_of-without-to final point lost open intervals: %v", open)
	}
	dw := run(QueryParams{Measure: "stage_dwell", AsOf: "2024-01-11"})
	if len(dw) != 3 {
		t.Fatalf("dwell rows: %v", dw)
	}
	for _, r := range dw {
		if r["slice"] == "active" && (r["n"].(float64) != 2 || r["total"].(float64) != 10 || r["avg"].(float64) != 5) {
			t.Fatalf("active dwell wrong: %v", r)
		}
	}
	ow := run(QueryParams{Measure: "workload_time_on_owner", AsOf: "2024-01-11"})
	if len(ow) != 2 {
		t.Fatalf("owner rows: %v", ow)
	}
	found := false
	for _, r := range ow {
		if r["slice"] == "(unknown owner)" {
			found = true
			if r["total"].(float64) != 10 {
				t.Fatalf("unknown owner days: %v", r)
			}
		}
		if r["slice"] == "Ann" && r["total"].(float64) != 2 {
			t.Fatalf("Ann days: %v", r)
		}
	}
	if !found {
		t.Fatalf("unknown owner missing: %v", ow)
	}
	sec := run(QueryParams{Measure: "security_sla", AsOf: "2024-03-02"})
	got := map[string]float64{}
	for _, r := range sec {
		got[r["slice"].(string)] = r["n"].(float64)
	}
	for k, v := range map[string]float64{"sla:compliant": 1, "sla:breached": 1, "sla:open_overdue": 1, "sla:invalid_timestamp": 1, "sla:missing_due_date": 0, "__timing": 2} {
		if got[k] != v {
			t.Fatalf("security %s=%v want %v (%v)", k, got[k], v, got)
		}
	}
}
