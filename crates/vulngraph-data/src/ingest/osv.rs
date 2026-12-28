use crate::builder::GraphBuilder;
use vulngraph_engine::types::*;

pub fn ingest_osv(
    osv_dir: &std::path::Path,
    builder: &mut GraphBuilder,
) -> (usize, usize, super::VersionRanges) {
    let mut vuln_count = 0usize;
    let mut link_count = 0usize;
    let mut processed = 0usize;
    let mut version_ranges: super::VersionRanges = std::collections::HashMap::new();

    let entries: Vec<_> = match std::fs::read_dir(osv_dir) {
        Ok(e) => e.flatten().collect(),
        Err(_) => return (0, 0, version_ranges),
    };

    for entry in &entries {
        let path = entry.path();
        if path.extension().is_none_or(|e| e != "json") { continue; }

        processed += 1;
        if processed.is_multiple_of(100_000) {
            eprintln!("  ... {} OSV files processed", processed);
        }

        let content = match std::fs::read_to_string(&path) {
            Ok(c) => c,
            Err(_) => continue,
        };
        let doc: serde_json::Value = match serde_json::from_str(&content) {
            Ok(v) => v,
            Err(_) => continue,
        };

        // Find CVE aliases for this vuln
        let osv_id = doc.get("id").and_then(|v| v.as_str()).unwrap_or("");
        let aliases = doc.get("aliases").and_then(|v| v.as_array());
        let mut cve_ids: Vec<String> = Vec::new();

        if osv_id.starts_with("CVE-") {
            cve_ids.push(osv_id.to_string());
        }
        if let Some(arr) = aliases {
            for alias in arr {
                if let Some(s) = alias.as_str()
                    && s.starts_with("CVE-") && !cve_ids.contains(&s.to_string()) {
                        cve_ids.push(s.to_string());
                    }
            }
        }

        if cve_ids.is_empty() { continue; }

        // Extract affected packages
        let affected = match doc.get("affected").and_then(|v| v.as_array()) {
            Some(arr) => arr,
            None => continue,
        };

        let mut linked = false;
        for a in affected {
            let pkg = match a.get("package") {
                Some(p) => p,
                None => continue,
            };
            let name = match pkg.get("name").and_then(|v| v.as_str()) {
                Some(n) => n,
                None => continue,
            };
            let ecosystem = pkg.get("ecosystem").and_then(|v| v.as_str()).unwrap_or("unknown");

            // Normalize ecosystem name
            let eco_norm = ecosystem.split(':').next().unwrap_or(ecosystem);
            let pkg_id = format!("{}:{}", eco_norm, name);
            let pkg_nid = builder.get_or_create_node(&pkg_id, NodeType::PACKAGE);

            // Extract version ranges (SEMVER or ECOSYSTEM) for this package->CVE
            let mut ranges_for_pkg: Vec<(String, Option<String>)> = Vec::new();
            if let Some(range_arr) = a.get("ranges").and_then(|v| v.as_array()) {
                for range in range_arr {
                    let rtype = range.get("type").and_then(|v| v.as_str()).unwrap_or("");
                    if rtype != "SEMVER" && rtype != "ECOSYSTEM" {
                        continue;
                    }
                    if let Some(events) = range.get("events").and_then(|v| v.as_array()) {
                        let mut introduced: Option<String> = None;
                        let range_start_len = ranges_for_pkg.len();
                        for event in events {
                            if let Some(i) = event.get("introduced").and_then(|v| v.as_str()) {
                                introduced = Some(i.to_string());
                            }
                            if let Some(f) = event.get("fixed").and_then(|v| v.as_str()) {
                                ranges_for_pkg.push((
                                    introduced.clone().unwrap_or("0".to_string()),
                                    Some(f.to_string()),
                                ));
                            }
                            // OSV `last_affected` is itself affected.
                            if let Some(la) = event.get("last_affected").and_then(|v| v.as_str()) {
                                ranges_for_pkg.push((
                                    introduced.clone().unwrap_or("0".to_string()),
                                    Some(super::ranges::last_affected(la)),
                                ));
                            }
                        }
                        // If introduced but no terminal event (fixed/last_affected) -> still vulnerable
                        if let Some(intro) = introduced.clone() && ranges_for_pkg.len() == range_start_len {
                            ranges_for_pkg.push((intro, None));
                        }
                    }
                }
            }

            for cve_id in &cve_ids {
                if let Some(cve_nid) = builder.lookup_node(cve_id) {
                    builder.add_edge(cve_nid, pkg_nid, EdgeType::AFFECTS);
                    link_count += 1;
                    linked = true;
                }

                // Store version ranges if we have them
                if !ranges_for_pkg.is_empty() {
                    version_ranges
                        .entry(pkg_id.clone())
                        .or_default()
                        .entry(cve_id.clone())
                        .or_default()
                        .extend(ranges_for_pkg.iter().cloned());
                }
            }
        }

        if linked { vuln_count += 1; }
    }

    (vuln_count, link_count, version_ranges)
}
