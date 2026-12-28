use crate::builder::GraphBuilder;
use vulngraph_engine::types::*;
use super::VersionRanges;
use std::collections::BTreeSet;

pub fn ingest_cvelistv5(
    cve_dir: &std::path::Path,
    builder: &mut GraphBuilder,
    version_ranges: &mut VersionRanges,
) -> usize {
    let mut count: usize = 0;

    // Walk year directories
    let mut year_dirs: Vec<_> = std::fs::read_dir(cve_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .collect();
    year_dirs.sort_by_key(|e| e.file_name());

    for year_entry in year_dirs {
        let year_path = year_entry.path();
        // Walk subdirectories (CVE ID ranges)
        super::walk_json_files(&year_path, &mut |path| {
            if let Ok(content) = std::fs::read_to_string(path)
                && let Ok(cve) = serde_json::from_str::<serde_json::Value>(&content)
                && let Some(cve_id) = cve.pointer("/cveMetadata/cveId")
                    .and_then(|v| v.as_str())
                {
                        let node_id = builder.add_node(cve_id, NodeType::CVE);

                        // Extract description (first English entry)
                        if let Some(descs) = cve.pointer("/containers/cna/descriptions")
                            .and_then(|v| v.as_array())
                        {
                            let desc_text = descs.iter()
                                .find(|d| {
                                    d.get("lang").and_then(|l| l.as_str())
                                        .map(|l| l.starts_with("en"))
                                        .unwrap_or(false)
                                })
                                .or_else(|| descs.first())
                                .and_then(|d| d.get("value"))
                                .and_then(|v| v.as_str());
                            if let Some(text) = desc_text {
                                // Cap at 512 chars to keep the blob compact
                                let truncated = if text.len() > 512 {
                                    let mut end = 512;
                                    while end > 0 && !text.is_char_boundary(end) { end -= 1; }
                                    &text[..end]
                                } else {
                                    text
                                };
                                builder.set_description(node_id, truncated);
                            }
                        }

                        // Extract publication date
                        if let Some(published) = cve.pointer("/cveMetadata/datePublished")
                            .and_then(|v| v.as_str())
                            && let Some(epoch) = parse_iso8601_to_epoch(published) {
                                builder.set_published_at(node_id, epoch);
                        }

                        // Extract CWE classifications
                        for cwe in extract_cwes(&cve) {
                            let cwe_node = builder.get_or_create_node(&cwe, NodeType::WEAKNESS);
                            builder.add_edge(node_id, cwe_node, EdgeType::CLASSIFIED_AS);
                        }

                        // Extract CVSS score from metrics (CNA first, then ADP fallback)
                        let cvss = extract_cvss_from_metrics(cve.pointer("/containers/cna/metrics"))
                            .or_else(|| {
                                // ADP containers (e.g. NVD) often have CVSS when CNA doesn't
                                cve.pointer("/containers/adp")
                                    .and_then(|v| v.as_array())
                                    .and_then(|adps| {
                                        adps.iter().find_map(|adp| {
                                            extract_cvss_from_metrics(adp.get("metrics"))
                                        })
                                    })
                            });
                        if let Some(s) = cvss {
                            builder.set_cvss(node_id, s as f32);
                        }

                        // Extract affected products as Package nodes + version ranges
                        if let Some(affected) = cve.pointer("/containers/cna/affected")
                            && let Some(arr) = affected.as_array() {
                                for product in arr {
                                    let vendor = product.get("vendor")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("unknown");
                                    let product_name = product.get("product")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("unknown");

                                    if vendor != "n/a" && product_name != "n/a" {
                                        let pkg_id = format!("cpe:{}:{}", vendor, product_name);
                                        let pkg_node = builder.get_or_create_node(&pkg_id, NodeType::PACKAGE);
                                        builder.add_edge(node_id, pkg_node, EdgeType::AFFECTS);

                                        // Extract version ranges for remediation
                                        extract_version_ranges(
                                            product, cve_id, &pkg_id, version_ranges,
                                        );
                                    }
                                }
                            }

                        count += 1;
                        if count.is_multiple_of(50_000) {
                            eprintln!("  ... {} CVEs processed", count);
                        }
                }
        });
    }

    count
}

/// The weaknesses of a CVE record: the CNA's, else those added later by ADPs. CISA classifies many
/// CVEs whose CNA did not, including most of the exploited ones.
fn extract_cwes(cve: &serde_json::Value) -> BTreeSet<String> {
    let cna = cwes_in(cve.pointer("/containers/cna"));
    if !cna.is_empty() {
        return cna;
    }
    cve.pointer("/containers/adp")
        .and_then(|v| v.as_array())
        .map(|adps| adps.iter().flat_map(|adp| cwes_in(Some(adp))).collect())
        .unwrap_or_default()
}

/// The weaknesses one container names, by `cweId` or, where that is absent, at the start of the text.
fn cwes_in(container: Option<&serde_json::Value>) -> BTreeSet<String> {
    let list = |v: &serde_json::Value, key: &str| {
        v.get(key).and_then(|x| x.as_array()).cloned().unwrap_or_default()
    };
    container
        .map(|c| list(c, "problemTypes"))
        .unwrap_or_default()
        .iter()
        .flat_map(|p| list(p, "descriptions"))
        .filter_map(|d| {
            ["cweId", "description"]
                .iter()
                .find_map(|key| super::cwe_id(d.get(key)?.as_str()?))
        })
        .collect()
}

/// Parse ISO8601 "YYYY-MM-DDTHH:MM:SS..." to Unix epoch seconds.
fn parse_iso8601_to_epoch(s: &str) -> Option<u64> {
    if s.len() < 19 { return None; }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: i64 = s.get(5..7)?.parse().ok()?;
    let day: i64 = s.get(8..10)?.parse().ok()?;
    let hour: i64 = s.get(11..13)?.parse().ok()?;
    let min: i64 = s.get(14..16)?.parse().ok()?;
    let sec: i64 = s.get(17..19)?.parse().ok()?;
    let y = if month <= 2 { year - 1 } else { year };
    let m = if month <= 2 { month + 9 } else { month - 3 };
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (m * 306 + 5) / 10 + (day - 1) - 719468;
    let epoch = days * 86400 + hour * 3600 + min * 60 + sec;
    if epoch > 0 { Some(epoch as u64) } else { None }
}

/// Extract version ranges from a CVE "affected" product entry.
///
/// CVEList V5 format:
///   versions: [{ version: "7.0.0", status: "affected", lessThan: "7.0.8" }, ...]
///   defaultStatus: "unaffected"  (versions outside listed ranges are safe)
///
/// We extract: (introduced=version, fixed=lessThan) for each "affected" entry.
/// For "unaffected" entries with defaultStatus="affected", we record (introduced="0", fixed=version).
fn extract_version_ranges(
    product: &serde_json::Value,
    cve_id: &str,
    pkg_id: &str,
    version_ranges: &mut VersionRanges,
) {
    let versions = match product.get("versions").and_then(|v| v.as_array()) {
        Some(v) => v,
        None => return,
    };

    let default_status = product.get("defaultStatus")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");

    let pkg_entry = version_ranges.entry(pkg_id.to_string()).or_default();
    let cve_entry = pkg_entry.entry(cve_id.to_string()).or_default();

    for ver in versions {
        let status = ver.get("status").and_then(|v| v.as_str()).unwrap_or("unknown");
        let version = ver.get("version").and_then(|v| v.as_str()).unwrap_or("");

        if status == "affected" {
            // lessThan or lessThanOrEqual = the fix version
            let fix = ver.get("lessThan")
                .or_else(|| ver.get("lessThanOrEqual"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let introduced = if version.is_empty() { "0".to_string() } else { version.to_string() };
            cve_entry.push((introduced, fix));
        } else if status == "unaffected" && default_status == "affected" {
            // This version is a fix — everything before it is affected
            if !version.is_empty() {
                cve_entry.push(("0".to_string(), Some(version.to_string())));
            }
        }
    }
}

pub fn extract_cvss_from_metrics(metrics: Option<&serde_json::Value>) -> Option<f64> {
    let arr = metrics?.as_array()?;
    for metric in arr {
        // Try cvssV3_1, cvssV3_0, cvssV4_0 in preference order
        let score = metric.get("cvssV3_1")
            .or_else(|| metric.get("cvssV3_0"))
            .or_else(|| metric.get("cvssV4_0"))
            .and_then(|v| v.get("baseScore"))
            .and_then(|v| v.as_f64());
        if score.is_some() { return score; }
        // CVSS v2 fallback
        let v2 = metric.get("cvssV2_0")
            .and_then(|v| v.get("baseScore"))
            .and_then(|v| v.as_f64());
        if v2.is_some() { return v2; }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn container(description: Value) -> Value {
        json!({ "problemTypes": [{ "descriptions": [description] }] })
    }

    fn cwes(cna: Value, adp: Value) -> Vec<String> {
        extract_cwes(&json!({ "containers": { "cna": cna, "adp": adp } })).into_iter().collect()
    }

    #[test]
    fn cna_weakness_wins_over_adp() {
        let adp = json!([container(json!({ "cweId": "CWE-20" }))]);
        assert_eq!(cwes(container(json!({ "cweId": "CWE-79" })), adp), ["CWE-79"]);
    }

    #[test]
    fn adp_fills_in_when_the_cna_gave_none() {
        let adp = json!([{ "title": "CVE Program Container" }, container(json!({ "cweId": "CWE-502" }))]);
        assert_eq!(cwes(container(json!({ "description": "n/a" })), adp.clone()), ["CWE-502"]);
        assert_eq!(cwes(json!({}), adp), ["CWE-502"]);
    }

    #[test]
    fn weakness_is_read_from_text_without_an_id() {
        assert_eq!(cwes(container(json!({ "description": "CWE-89 SQL Injection" })), json!([])), ["CWE-89"]);
    }

    #[test]
    fn no_weakness_stays_none() {
        assert!(cwes(json!({}), json!([container(json!({ "cweId": "CWE-noinfo" }))])).is_empty());
    }
}
