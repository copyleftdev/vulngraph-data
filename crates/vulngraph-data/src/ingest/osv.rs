use crate::builder::GraphBuilder;
use vulngraph_engine::types::*;

pub fn ingest_osv(
    osv_dir: &std::path::Path,
    builder: &mut GraphBuilder,
) -> (usize, usize, usize, super::VersionRanges) {
    let mut vuln_count = 0usize;
    let mut link_count = 0usize;
    let mut unlisted = super::unlisted::Unlisted::default();
    let mut processed = 0usize;
    let mut version_ranges: super::VersionRanges = std::collections::HashMap::new();

    let entries: Vec<_> = match std::fs::read_dir(osv_dir) {
        Ok(e) => e.flatten().collect(),
        Err(_) => return (0, 0, 0, version_ranges),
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
                // Ranges of a CVE without a node could never be found.
                let Some(cve_nid) = unlisted.node(cve_id, &doc, builder) else { continue };
                builder.add_edge(cve_nid, pkg_nid, EdgeType::AFFECTS);
                link_count += 1;
                linked = true;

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

    (vuln_count, link_count, unlisted.finish(builder), version_ranges)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use std::path::Path;

    fn advisory(id: &str, cve: &str, more: Value) -> Value {
        let mut doc = json!({ "id": id, "aliases": [cve], "affected": [{
            "package": { "ecosystem": "PyPI", "name": "vllm" },
            "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": "1.2" }] }],
        }] });
        doc.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        doc
    }

    /// Build from `docs`, with CVE-2026-0001 in the CVE list. The counts, the ranges, and the files.
    fn build(docs: &[Value]) -> (usize, super::super::VersionRanges, Vec<Vec<u8>>, Vec<bool>) {
        let dir = tempfile::TempDir::new().unwrap();
        for (i, doc) in docs.iter().enumerate() {
            std::fs::write(dir.path().join(format!("{i}.json")), doc.to_string()).unwrap();
        }
        let out = tempfile::TempDir::new().unwrap();
        let mut builder = GraphBuilder::new(out.path());
        builder.set_build_timestamp(1);
        let listed = builder.add_node("CVE-2026-0001", NodeType::CVE);
        builder.set_description(listed, "from the CVE list");
        let (_, _, unlisted, ranges) = ingest_osv(dir.path(), &mut builder);
        let known = ["CVE-2026-0001", "CVE-2026-0002", "CWE-79"].map(|n| builder.lookup_node(n).is_some());
        let path = builder.build().unwrap();
        (unlisted, ranges, files(&path), known.to_vec())
    }

    fn files(path: &Path) -> Vec<Vec<u8>> {
        let mut names: Vec<_> = std::fs::read_dir(path).unwrap().flatten().map(|e| e.path()).collect();
        names.sort();
        names.iter().filter(|p| p.is_file()).map(|p| std::fs::read(p).unwrap()).collect()
    }

    fn says(files: &[Vec<u8>], text: &str) -> bool {
        files.iter().any(|f| f.windows(text.len()).any(|w| w == text.as_bytes()))
    }

    #[test]
    fn a_cve_only_an_advisory_names_gets_a_node() {
        let more = json!({ "summary": " ", "details": "Out of memory", "published": "2026-01-02T00:00:00Z",
            "database_specific": { "cwe_ids": ["CWE-79"] } });
        let (unlisted, ranges, files, known) = build(&[advisory("GHSA-a", "CVE-2026-0002", more)]);
        assert_eq!((unlisted, known), (1, vec![true; 3]));
        assert_eq!(ranges["PyPI:vllm"]["CVE-2026-0002"], [("0".to_string(), Some("1.2".to_string()))]);
        assert!(says(&files, "Out of memory"));
        let day: u64 = 1_767_312_000;
        assert!(files.iter().any(|f| f.windows(8).any(|w| w == day.to_le_bytes())));
    }

    #[test]
    fn a_withdrawn_advisory_makes_neither_a_cve_nor_ranges() {
        let gone = json!({ "withdrawn": "2026-01-03T00:00:00Z" });
        let (unlisted, ranges, _, known) = build(&[advisory("GHSA-a", "CVE-2026-0002", gone)]);
        assert_eq!((unlisted, known[1], ranges.len()), (0, false, 0));
    }

    #[test]
    fn the_cve_list_is_not_overruled() {
        let more = json!({ "summary": "from an advisory", "database_specific": { "cwe_ids": ["CWE-79"] } });
        let (unlisted, ranges, files, known) = build(&[advisory("GHSA-a", "CVE-2026-0001", more)]);
        assert_eq!((unlisted, known[2], ranges["PyPI:vllm"].len()), (0, false, 1));
        assert!(says(&files, "from the CVE list") && !says(&files, "from an advisory"));
    }

    #[test]
    fn the_first_advisory_by_id_is_quoted_whatever_the_order() {
        let a = advisory("GHSA-a", "CVE-2026-0002", json!({ "summary": "first", "published": "2026-02-01T00:00:00Z" }));
        let b = advisory("PYSEC-b", "CVE-2026-0002", json!({ "summary": "second", "published": "2026-01-02T00:00:00Z" }));
        for docs in [[a.clone(), b.clone()], [b, a]] {
            let (unlisted, _, files, _) = build(&docs);
            assert_eq!(unlisted, 1);
            assert!(says(&files, "first") && !says(&files, "second"));
        }
    }
}
