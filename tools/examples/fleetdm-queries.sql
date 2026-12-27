-- Three reports for Fleet (fleetdm.com). Make one report of each, with interval, and store its results. Then export them:
--   curl -H "Authorization: Bearer $TOKEN" https://<Fleet>/api/v1/fleet/reports/<id>/report > ai-tools.json      (without per_page: all rows)
--   fleetctl report --report-name <name> --labels "All Hosts" --exit > ai-tools.jsonl                             (live: only the computers that are online)
--   endpoint-inventory fleet scope.json --fleetdm ai-tools.json --fleetdm browser.json --fleetdm editor.json --observed <time of the export>
--
-- LEFT JOIN: a computer on which nothing was found answers with one empty row. A computer without any row was not asked, was offline, or its query failed. Without it the two look the same.
-- Fleet keeps `report_cap` rows of a report (1000 by default) and nothing of a computer with more than 1,000 rows. Raise report_cap: the import refuses a report that was cut off.
-- `args` can hold a key that somebody wrote into a command line. The import keeps only the name and version of the package. Delete the exported files after it.

-- 1. ai_tools comes with the agent of Fleet (fleetd), for macOS, Windows and Linux. Plain osquery does not have it: there this query fails, and the computer stays "not known"
SELECT DISTINCT s.hardware_serial, 'ai_tools' AS source_table, a.type, a.name, a.identifier, a.source, a.version, a.confidence,
  CASE WHEN json_valid(a.detail) THEN json_extract(a.detail, '$.command') END AS command,
  CASE WHEN json_valid(a.detail) THEN json_extract(a.detail, '$.args') END AS args
FROM system_info s LEFT JOIN ai_tools a ON a.type IN ('mcp_server', 'ide_plugins', 'agents', 'apps', 'browser_extension');

-- 2. All extensions of Chrome, Edge and other Chromium browsers. ai_tools has only those that it takes for AI, also of Firefox
SELECT DISTINCT s.hardware_serial, 'chrome_extensions' AS source_table, e.browser_type, e.identifier, e.version
FROM system_info s LEFT JOIN (SELECT c.browser_type, c.identifier, c.version FROM users u CROSS JOIN chrome_extensions c USING (uid)) e ON 1;

-- 3. All extensions of VS Code, Cursor, Windsurf and others. `name` is publisher.name
SELECT DISTINCT s.hardware_serial, 'vscode_extensions' AS source_table, e.vscode_edition, e.name, e.version
FROM system_info s LEFT JOIN (SELECT v.vscode_edition, v.name, v.version FROM users u CROSS JOIN vscode_extensions v USING (uid)) e ON 1;
