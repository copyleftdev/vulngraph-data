//! Published weakness → technique mapping, for the common weaknesses CAPEC leaves unmapped.
//!
//! CAPEC links no technique to cross-site scripting, SQL injection, SSRF, path traversal or
//! command injection. `data/cwe_attack_ctid.psv` holds the Center for Threat-Informed Defense's
//! mapping for them, and records where it came from.

use crate::builder::GraphBuilder;
use std::collections::BTreeSet;
use vulngraph_engine::types::*;

const CTID: &str = include_str!("../../data/cwe_attack_ctid.psv");

/// `(CWE id, technique id)` pairs of a mapping file. A malformed line is an error: the file ships
/// with the binary, so there is no bad upstream record to tolerate.
fn parse(text: &str) -> Result<BTreeSet<(String, String)>, String> {
    let mut pairs = BTreeSet::new();
    for line in text.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let fields: Vec<&str> = line.split('|').collect();
        let [_, cwes, techniques] = fields[..] else {
            return Err(format!("expected 3 fields: {line}"));
        };
        for cwe in cwes.split_whitespace() {
            cwe.parse::<u32>().map_err(|_| format!("bad CWE number {cwe}: {line}"))?;
            for technique in techniques.split_whitespace() {
                pairs.insert((format!("CWE-{cwe}"), technique.to_string()));
            }
        }
    }
    Ok(pairs)
}

/// Link weaknesses to techniques. Returns (links, techniques missing from the graph): ATT&CK
/// retires techniques, and a link to a retired one is dropped, not invented.
pub fn ingest_cwe_attack(builder: &mut GraphBuilder) -> (usize, BTreeSet<String>) {
    let pairs = parse(CTID).expect("data/cwe_attack_ctid.psv is valid");
    let mut links = 0;
    let mut missing = BTreeSet::new();
    for (cwe, technique) in &pairs {
        let Some(technique_node) = builder.lookup_node(technique) else {
            missing.insert(technique.clone());
            continue;
        };
        // A weakness no CVE uses has no node, so there is nothing to link.
        if let Some(cwe_node) = builder.lookup_node(cwe) {
            builder.add_edge(cwe_node, technique_node, EdgeType::USES_TECHNIQUE);
            links += 1;
        }
    }
    (links, missing)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_mapping_covers_the_weaknesses_capec_misses() {
        let pairs = parse(CTID).unwrap();
        for cwe in ["CWE-79", "CWE-89", "CWE-918", "CWE-22", "CWE-78", "CWE-352", "CWE-502"] {
            assert!(pairs.iter().any(|(c, _)| c == cwe), "{cwe} has no technique");
        }
        for (_, t) in &pairs {
            let digits = t.strip_prefix('T').unwrap_or("").replace('.', "");
            assert!(matches!(digits.len(), 4 | 7) && digits.parse::<u32>().is_ok(), "bad technique {t}");
        }
    }

    #[test]
    fn malformed_lines_are_refused() {
        assert!(parse("name|79").is_err());
        assert!(parse("name|CWE-79|T1059").is_err());
    }

    #[test]
    fn links_only_nodes_that_exist() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut b = GraphBuilder::new(dir.path());
        b.add_node("CWE-601", NodeType::WEAKNESS);
        b.add_node("T1036", NodeType::TECHNIQUE);
        let (links, missing) = ingest_cwe_attack(&mut b);
        assert_eq!((links, b.node_count()), (1, 2));
        assert!(missing.contains("T1566.002") && !missing.contains("T1036"));
    }
}
