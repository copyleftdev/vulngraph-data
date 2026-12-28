//! CVEs that an advisory names before (or without) a record in the CVE list. Numbers are reserved
//! first and published later, so a known flaw can lack a record. Without a node of its own no query
//! can find it, which reads as "nothing known".

use crate::builder::GraphBuilder;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use vulngraph_engine::types::*;

#[derive(Default)]
struct Facts {
    text: Option<String>,
    published: Option<u64>,
    cwes: BTreeSet<String>,
}

/// What the advisories say of each such CVE, by advisory id: files are read in no fixed order, and
/// the outcome must not depend on it.
#[derive(Default)]
pub struct Unlisted(BTreeMap<String, BTreeMap<String, Facts>>);

impl Unlisted {
    /// The node of `cve_id`, made if a standing advisory is the first to name it.
    pub fn node(&mut self, cve_id: &str, advisory: &Value, builder: &mut GraphBuilder) -> Option<NodeId> {
        let known = builder.lookup_node(cve_id);
        if known.is_some() && !self.0.contains_key(cve_id) {
            return known;
        }
        if advisory.get("withdrawn").is_some() || !is_cve_id(cve_id) {
            return None;
        }
        let id = advisory.get("id").and_then(|v| v.as_str()).unwrap_or_default();
        let by_advisory = self.0.entry(cve_id.to_string()).or_default();
        by_advisory.entry(id.to_string()).or_insert_with(|| facts(advisory));
        Some(builder.get_or_create_node(cve_id, NodeType::CVE))
    }

    /// Write down what the advisories say. Returns how many CVEs were made.
    pub fn finish(self, builder: &mut GraphBuilder) -> usize {
        let count = self.0.len();
        for (cve_id, by_advisory) in self.0 {
            let node = builder.get_or_create_node(&cve_id, NodeType::CVE);
            if let Some(text) = by_advisory.values().find_map(|f| f.text.as_deref()) {
                builder.set_description(node, super::capped(text));
            }
            if let Some(published) = by_advisory.values().filter_map(|f| f.published).min() {
                builder.set_published_at(node, published);
            }
            let cwes: BTreeSet<_> = by_advisory.into_values().flat_map(|f| f.cwes).collect();
            for cwe in cwes {
                let cwe_node = builder.get_or_create_node(&cwe, NodeType::WEAKNESS);
                builder.add_edge(node, cwe_node, EdgeType::CLASSIFIED_AS);
            }
        }
        count
    }
}

fn facts(advisory: &Value) -> Facts {
    let text = |key: &str| advisory.get(key).and_then(|v| v.as_str());
    let cwes = advisory.pointer("/database_specific/cwe_ids").and_then(|v| v.as_array());
    Facts {
        text: ["summary", "details"]
            .iter()
            .filter_map(|key| text(key))
            .map(str::trim)
            .find(|t| !t.is_empty())
            .map(str::to_string),
        published: text("published").and_then(super::parse_iso8601_to_epoch),
        cwes: cwes.into_iter().flatten().filter_map(|v| super::cwe_id(v.as_str()?)).collect(),
    }
}

/// `CVE-<year>-<four digits or more>`. A slip in an advisory must not become a CVE.
fn is_cve_id(text: &str) -> bool {
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    text.strip_prefix("CVE-")
        .and_then(|rest| rest.split_once('-'))
        .is_some_and(|(year, n)| year.len() == 4 && n.len() >= 4 && digits(year) && digits(n))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_well_formed_cve_numbers_are_taken() {
        assert!(is_cve_id("CVE-2026-0001") && is_cve_id("CVE-2026-1234567"));
        for slip in ["CVE-2026-1", "CVE-26-0001", "CVE-2026-", "CVE-2026", "CVE-2026-00x1", "CVE-2o26-0001", "GHSA-2026-0001"] {
            assert!(!is_cve_id(slip), "{slip}");
        }
    }
}
