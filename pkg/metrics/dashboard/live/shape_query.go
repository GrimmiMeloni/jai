package live

import (
	"fmt"
	"strings"
)

// shapeMeasures are measure tokens served by server-authored interval/date-spine
// queries instead of the fact_issue_flow template. They validate their own
// token set and are NOT drillable to /issues (no per-issue rows exist for them).
var shapeMeasures = map[string]bool{
	"wip": true, "cfd": true, "stage_dwell": true,
	"workload_time_on_owner": true, "security_sla": true,
}

// stageOrderExpr mirrors metrics.StageOrder: todo, active, waiting, done, unknown.
// %s is replaced with the column holding the stage name.
const stageOrderFmt = "CASE %s WHEN 'todo' THEN 0 WHEN 'active' THEN 1 WHEN 'waiting' THEN 2 WHEN 'done' THEN 3 ELSE 4 END"

func stageOrder(col string) string { return fmt.Sprintf(stageOrderFmt, col) }

// partsShape validates the project against the active set and the dates by
// format, and returns a queryParts flagged as a shape query. Grain and cohort
// are ignored for shapes.
func (w *Whitelist) partsShape(p QueryParams) (queryParts, error) {
	if p.Project != "" && p.Project != "all" {
		w.mu.RLock()
		known := w.projects[p.Project]
		w.mu.RUnlock()
		if !known {
			return queryParts{}, fmt.Errorf("unknown project %q", p.Project)
		}
	}
	if _, err := shapeDates(p); err != nil {
		return queryParts{}, err
	}
	return queryParts{shape: true, shapeParams: p}, nil
}

type shapeWindow struct{ from, to, asOf string }

// shapeDates validates from/to/as_of as YYYY-MM-DD and returns canonical values.
func shapeDates(p QueryParams) (shapeWindow, error) {
	var out shapeWindow
	for _, f := range []struct {
		name string
		in   string
		dst  *string
	}{{"from", p.From, &out.from}, {"to", p.To, &out.to}, {"as_of", p.AsOf, &out.asOf}} {
		if f.in == "" {
			continue
		}
		d, err := parseDate(f.in)
		if err != nil {
			return out, fmt.Errorf("invalid %s date %q", f.name, f.in)
		}
		*f.dst = d
	}
	return out, nil
}

// BuildShapeQuery assembles the server-authored SQL for a shape measure. The only
// client-derived text is the project (membership-validated by Whitelist.partsShape
// and escaped here) and canonical YYYY-MM-DD dates.
func BuildShapeQuery(raw QueryParams) (string, error) {
	p := raw
	if !shapeMeasures[p.Measure] {
		return "", fmt.Errorf("unknown shape measure %q", p.Measure)
	}
	win, err := shapeDates(p)
	if err != nil {
		return "", err
	}
	proj := ""
	if p.Project != "" && p.Project != "all" {
		proj = sqlEscape(p.Project)
	}
	// Open intervals age to the query as_of; wall clock only when none is given.
	asOf := "CAST(current_timestamp AS TIMESTAMP)"
	if win.asOf != "" {
		asOf = "TIMESTAMP '" + win.asOf + " 00:00:00'"
	}
	switch p.Measure {
	case "wip", "cfd":
		return spineSQL(p.Measure, proj, win, asOf), nil
	case "stage_dwell":
		return dwellSQL("status", "COALESCE(NULLIF(f.stage, ''), 'unknown')", proj, win, asOf, stageOrder("slice")+", slice"), nil
	case "workload_time_on_owner":
		owner := "CASE WHEN f.provenance = 'unknown' THEN '(unknown owner)' " +
			"WHEN trim(COALESCE(f.value, '')) = '' THEN COALESCE(NULLIF(trim(f.value_id), ''), '(Unassigned)') " +
			"WHEN lower(trim(f.value)) = 'unassigned' THEN '(Unassigned)' ELSE trim(f.value) END"
		return dwellSQL("assignee", owner, proj, win, asOf, "total DESC, slice"), nil
	default:
		return securitySQL(proj, win, asOf), nil
	}
}

// intervalCTE selects intervals of one field for the active generation, aging
// open intervals to as_of. Timestamps are TRY_CAST because the scan is all-varchar.
func intervalCTE(field, keyExpr, proj, asOf string) string {
	var b strings.Builder
	b.WriteString("as_of_ts AS (SELECT " + asOf + " AS t),\n")
	b.WriteString("iv AS (SELECT f.issue_key AS issue_key, " + keyExpr + " AS k,\n")
	b.WriteString("  TRY_CAST(f.entered_at AS TIMESTAMP) AS s,\n")
	b.WriteString("  COALESCE(TRY_CAST(f.exited_at AS TIMESTAMP), (SELECT t FROM as_of_ts)) AS e\n")
	b.WriteString("FROM jai.fact_field_interval f\n")
	b.WriteString("WHERE f.generation = getvariable('g') AND field = '" + field + "'\n")
	if proj != "" {
		b.WriteString("  AND f.project = '" + proj + "'\n")
	}
	b.WriteString("  AND TRY_CAST(f.entered_at AS TIMESTAMP) IS NOT NULL)")
	return b.String()
}

func spineSQL(measure, proj string, win shapeWindow, asOf string) string {
	lo := "(SELECT CAST(min(s) AS DATE) FROM iv)"
	if win.from != "" {
		lo = "DATE '" + win.from + "'"
	}
	hi := "CAST((SELECT t FROM as_of_ts) AS DATE)"
	if win.asOf != "" {
		// Spine ends on the as_of day; open intervals age to the END of that day so
		// still-open issues are counted on the final point.
		hi = "DATE '" + win.asOf + "'"
		asOf = "TIMESTAMP '" + win.asOf + " 00:00:00' + INTERVAL 1 DAY"
	}
	if win.to != "" {
		hi = "DATE '" + win.to + "'"
	}
	var b strings.Builder
	b.WriteString("WITH " + intervalCTE("status", "COALESCE(NULLIF(f.stage, ''), 'unknown')", proj, asOf) + ",\n")
	b.WriteString("spine AS (SELECT CAST(d AS TIMESTAMP) AS day FROM generate_series(" + lo + ", " + hi + ", INTERVAL 1 DAY) AS g(d))\n")
	if measure == "wip" {
		b.WriteString("SELECT CAST(CAST(spine.day AS DATE) AS VARCHAR) AS slice, '' AS segment,\n")
		b.WriteString("  count(DISTINCT iv.issue_key) AS n, NULL AS p50, NULL AS p85, NULL AS p95, NULL AS avg, NULL AS total\n")
		b.WriteString("FROM spine LEFT JOIN iv ON iv.s <= spine.day AND iv.e > spine.day AND list_contains(getvariable('wip_stages'), iv.k)\n")
		b.WriteString("GROUP BY slice\nORDER BY slice\nLIMIT 5000")
		return b.String()
	}
	b.WriteString("SELECT CAST(CAST(spine.day AS DATE) AS VARCHAR) AS slice, iv.k AS segment,\n")
	b.WriteString("  count(DISTINCT iv.issue_key) AS n, NULL AS p50, NULL AS p85, NULL AS p95, NULL AS avg, NULL AS total\n")
	b.WriteString("FROM spine JOIN iv ON iv.s <= spine.day AND iv.e > spine.day\n")
	b.WriteString("GROUP BY slice, segment\n")
	b.WriteString("ORDER BY slice, " + stageOrder("segment") + ", segment\nLIMIT 20000")
	return b.String()
}

func dwellSQL(field, keyExpr, proj string, win shapeWindow, asOf, order string) string {
	var b strings.Builder
	b.WriteString("WITH " + intervalCTE(field, keyExpr, proj, asOf) + ",\n")
	b.WriteString("d AS (SELECT k, greatest(epoch(e) - epoch(s), 0) / 86400.0 AS days FROM iv WHERE 1 = 1")
	if win.from != "" {
		b.WriteString(" AND e >= TIMESTAMP '" + win.from + " 00:00:00'")
	}
	if win.to != "" {
		b.WriteString(" AND s < TIMESTAMP '" + win.to + " 00:00:00' + INTERVAL 1 DAY")
	}
	b.WriteString(")\n")
	b.WriteString("SELECT k AS slice, '' AS segment, count(*) AS n,\n")
	b.WriteString("  round(quantile_cont(days, 0.50), 3) AS p50, round(quantile_cont(days, 0.85), 3) AS p85, round(quantile_cont(days, 0.95), 3) AS p95,\n")
	b.WriteString("  round(avg(days), 3) AS avg, round(sum(days), 3) AS total\n")
	b.WriteString("FROM d GROUP BY slice\n")
	b.WriteString("ORDER BY " + order + "\nLIMIT 1000")
	return b.String()
}

// securitySQL implements ticket-due-date SLA mode over jai.issues. Date-only
// comparison: resolved on/before due is compliant; only open after due is
// overdue. Missing due dates get their own bucket, never compliant. An empty
// security_types binding matches nothing (zero rows).
func securitySQL(proj string, win shapeWindow, asOf string) string {
	var b strings.Builder
	w := func(s string) { b.WriteString(s) }
	w("WITH as_of_ts AS (SELECT " + asOf + " AS t),\n")
	w("pj AS (SELECT getvariable('sla_policy') <> '' AS pm, CAST(NULLIF(getvariable('sla_policy'), '') AS JSON) AS j),\n")
	w("cfg AS (SELECT pm, COALESCE(json_extract_string(j, '$.severity_field'), '') AS sf,\n")
	w("  COALESCE(NULLIF(json_extract_string(j, '$.clock_start'), ''), 'created') AS cs,\n")
	w("  COALESCE(CAST(json_extract(j, '$.ready') AS BOOLEAN), false) AS ready,\n")
	w("  COALESCE(CAST(json_extract(j, '$.numeric') AS BOOLEAN), false) AS num,\n")
	w("  COALESCE(json_extract_string(j, '$.treat_as'), '') AS treat,\n")
	w("  TRY_CAST(json_extract(j, '$.deadlines_days') AS MAP(VARCHAR, BIGINT)) AS dl,\n")
	w("  TRY_CAST(json_extract(j, '$.severity_bands') AS STRUCT(ge DOUBLE, label VARCHAR)[]) AS bands FROM pj),\n")
	w("raw AS (SELECT i.created, i.resolved, i.due_date, to_json(i) AS rj, cfg.* FROM jai.issues i, cfg\nWHERE list_contains(getvariable('security_types'), i.type)\n")
	if proj != "" {
		w("  AND i.project = '" + proj + "'\n")
	}
	if win.from != "" {
		w("  AND CAST(TRY_CAST(i.created AS TIMESTAMP) AS DATE) >= DATE '" + win.from + "'\n")
	}
	if win.to != "" {
		w("  AND CAST(TRY_CAST(i.created AS TIMESTAMP) AS DATE) <= DATE '" + win.to + "'\n")
	}
	w("),\n")
	w("p1 AS (SELECT pm, ready, num, treat, dl, bands, created, resolved, due_date,\n")
	w("  CASE WHEN pm THEN NULLIF(trim(json_extract_string(rj, '$.' || sf)), '') END AS sev,\n")
	w("  CASE WHEN pm THEN NULLIF(trim(json_extract_string(rj, '$.' || cs)), '') ELSE created END AS clk_raw FROM raw),\n")
	w("base AS (SELECT pm, ready, num, treat, dl, bands, sev,\n")
	w("  CAST(TRY_CAST(created AS TIMESTAMP) AS DATE) AS c,\n")
	w("  TRY_CAST(clk_raw AS TIMESTAMP) AS ck,\n")
	w("  TRY_CAST(NULLIF(resolved, '') AS TIMESTAMP) AS rts,\n")
	w("  CAST(TRY_CAST(NULLIF(resolved, '') AS TIMESTAMP) AS DATE) AS r,\n")
	w("  CAST(TRY_CAST(NULLIF(due_date, '') AS TIMESTAMP) AS DATE) AS due,\n")
	// Non-empty but unparseable timestamps are flagged, never coerced to open/missing.
	w("  (NULLIF(resolved, '') IS NOT NULL AND TRY_CAST(resolved AS TIMESTAMP) IS NULL) OR\n")
	w("  (NOT pm AND NULLIF(due_date, '') IS NOT NULL AND TRY_CAST(due_date AS TIMESTAMP) IS NULL) OR\n")
	w("  (pm AND clk_raw IS NOT NULL AND TRY_CAST(clk_raw AS TIMESTAMP) IS NULL) AS bad_ts FROM p1),\n")
	// Severity: categorical = exact label that has a deadline; numeric = first descending band.
	w("sv AS (SELECT *, CASE WHEN sev IS NULL THEN NULL\n")
	w("  WHEN num THEN list_filter(bands, lambda x: TRY_CAST(sev AS DOUBLE) >= x.ge)[1].label\n")
	w("  WHEN element_at(dl, sev)[1] IS NOT NULL THEN sev END AS lbl FROM base),\n")
	w("dd AS (SELECT *, CASE WHEN lbl IS NOT NULL AND NOT num THEN element_at(dl, lbl)[1]\n")
	// treat_as applies only to a genuinely missing severity, never to a present-but-unmapped one.
	w("  WHEN treat <> '' AND NOT num AND sev IS NULL THEN element_at(dl, treat)[1] END AS days FROM sv),\n")
	w("bkx AS (SELECT pm, sev, lbl, CASE\n")
	w("  WHEN bad_ts THEN 'sla:invalid_timestamp'\n")
	w("  WHEN pm AND NOT (ready AND NOT num) THEN 'sla:unjudged'\n")
	w("  WHEN pm AND NOT num AND (dl IS NULL OR len(list_filter(map_values(dl), lambda v: v IS NULL)) > 0) THEN 'sla:policy_invalid'\n")
	w("  WHEN pm AND days IS NULL THEN 'sla:excluded_severity'\n")
	w("  WHEN pm AND ck IS NULL THEN 'sla:no_clock_origin'\n")
	w("  WHEN pm AND rts IS NOT NULL THEN CASE WHEN rts <= ck + to_days(CAST(days AS INTEGER)) THEN 'sla:compliant' ELSE 'sla:breached' END\n")
	w("  WHEN pm THEN CASE WHEN (SELECT t FROM as_of_ts) > ck + to_days(CAST(days AS INTEGER)) THEN 'sla:open_overdue' ELSE 'sla:open_within' END\n")
	w("  WHEN due IS NULL THEN 'sla:missing_due_date'\n")
	w("  WHEN r IS NOT NULL AND r <= due THEN 'sla:compliant'\n")
	w("  WHEN r IS NOT NULL THEN 'sla:breached'\n")
	w("  WHEN CAST((SELECT t FROM as_of_ts) AS DATE) > due THEN 'sla:open_overdue'\n")
	w("  ELSE 'sla:open_within' END AS slice FROM dd),\n")
	// Policy mode also counts open-overdue as breached (pkg/metrics parity) and
	// surfaces the severity cohort; missing/unmapped severity are own buckets.
	w("bk AS (SELECT slice FROM bkx\n")
	w("  UNION ALL SELECT 'sla:breached' FROM bkx WHERE pm AND slice = 'sla:open_overdue'\n")
	w("  UNION ALL SELECT CASE WHEN sev IS NULL THEN 'severity:(missing)' WHEN lbl IS NULL THEN 'severity:(unmapped)' ELSE 'severity:' || lbl END FROM bkx WHERE pm),\n")
	w("tm AS (SELECT CASE WHEN pm THEN greatest(epoch(rts) - epoch(ck), 0) / 86400.0 ELSE greatest(date_diff('day', c, r), 0) * 1.0 END AS days\n")
	w("  FROM dd WHERE r IS NOT NULL AND NOT bad_ts AND ((pm AND ck IS NOT NULL) OR (NOT pm AND c IS NOT NULL)))\n")
	w("SELECT * FROM (\n")
	w("SELECT slice, '' AS segment, count(*) AS n, NULL AS p50, NULL AS p85, NULL AS p95, NULL AS avg, NULL AS total FROM bk GROUP BY slice\n")
	w("UNION ALL\n")
	w("SELECT '__timing' AS slice, '' AS segment, count(*) AS n,\n")
	w("  round(quantile_cont(days, 0.50), 3), round(quantile_cont(days, 0.85), 3), round(quantile_cont(days, 0.95), 3), round(avg(days), 3), round(sum(days), 3)\n")
	w("FROM tm HAVING count(*) > 0\n")
	w(") ORDER BY slice\nLIMIT 100")
	return b.String()
}
