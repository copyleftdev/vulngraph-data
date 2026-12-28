//! Affected versions of a CVE record, as the `(introduced, bound)` pairs of `version_ranges.json`.
//!
//! Every reader treats a pair as `introduced <= version < bound`, or no upper limit without a bound,
//! and compares only the leading digits of each dot-separated part. So `*` and `V5.0` read as 0, and
//! a pair whose ends read the same matches nothing. Text that cannot be read must therefore never
//! become a bound: it widens the range instead, because a missed CVE is worse than an extra one.
//!
//! A version that is itself affected is stored as the smallest bound above it, `5.0` as
//! `5.0.0.0.0.1-last-affected`. Existing readers compare that correctly, and the suffix tells
//! newer ones that it is not a fixed release.

use serde_json::Value;
use std::cmp::Ordering;

pub type Range = (String, Option<String>);

/// SYNC: vulngraph `engine/src/deps.rs` and vulngraph-cli `semver.rs` recognise this suffix.
const LAST_AFFECTED: &str = ".0.0.0.1-last-affected";

/// The bound that keeps `version` itself inside the range.
pub fn last_affected(version: &str) -> String {
    format!("{version}{LAST_AFFECTED}")
}

/// Version order. SYNC: `parse_semver` and `semver_cmp` in the readers.
fn compare(a: &str, b: &str) -> Ordering {
    let parts = |v: &str| -> Vec<u64> {
        let mut parts: Vec<u64> =
            v.trim_start_matches('v').split('.').map(|p| digits(p).parse().unwrap_or(0)).collect();
        while parts.last() == Some(&0) {
            parts.pop();
        }
        parts
    };
    parts(a).cmp(&parts(b))
}

fn digits(text: &str) -> &str {
    &text[..text.find(|c: char| !c.is_ascii_digit()).unwrap_or(text.len())]
}

/// Words that stand for no particular version.
fn is_any(text: &str) -> bool {
    let t = text.trim().to_ascii_lowercase();
    ["", "0", "*", "-", "n/a", "unspecified", "unknown", "any", "all", "all versions"].contains(&t.as_str())
}

/// The version `text` starts with, without a leading `v`, up to the first space or list mark.
/// Dates, commit hashes, epochs (`0:4.12`) and text that starts otherwise are refused.
fn leading_version(text: &str) -> Option<&str> {
    let text = text.trim().trim_start_matches(['v', 'V']);
    let end = text.find(|c: char| c.is_whitespace() || ",;()".contains(c)).unwrap_or(text.len());
    let version = &text[..end];
    let hash = version.len() >= 7
        && version.chars().all(|c| c.is_ascii_hexdigit())
        && version.contains(|c: char| c.is_ascii_alphabetic());
    let date = digits(version).len() == 4
        && version[4..].strip_prefix('-').is_some_and(|month| digits(month).len() == 2);
    let readable = !digits(version).is_empty()
        && digits(version).parse::<u64>().is_ok()
        && !version.contains([':', '/', '<', '>', '=']);
    (readable && !hash && !date).then_some(version)
}

/// `text` when it names exactly one version. Refuses `1.0-1.5`, `1.0+` and anything with spaces.
fn one_version(text: &str) -> Option<&str> {
    let version = leading_version(text)?;
    if version.len() != text.trim().trim_start_matches(['v', 'V']).len() {
        return None;
    }
    let number = version.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(version.len());
    let (number, suffix) = version.split_at(number);
    let mut rest = suffix.chars();
    let joined = matches!((rest.next(), rest.next()), (Some('-' | '~' | '–'), Some(c)) if c.is_ascii_digit());
    (!number.ends_with('.') && !joined && !suffix.ends_with('+') && !suffix.contains('.')).then_some(version)
}

/// `5.10` and the next series `5.11`, for `5.10.*` or `5.10.x`.
fn series(text: &str) -> Option<(String, String)> {
    let text = text.trim().trim_start_matches(['v', 'V']);
    let base = [".*", ".x", ".X"].iter().find_map(|end| text.strip_suffix(end))?;
    if !base.split('.').all(|p| !p.is_empty() && digits(p) == p) {
        return None;
    }
    let (head, last) = base.rsplit_once('.').map_or(("", base), |(h, l)| (h, l));
    let next = last.parse::<u64>().ok()?.checked_add(1)?;
    let dot = if head.is_empty() { "" } else { "." };
    Some((base.to_string(), format!("{head}{dot}{next}")))
}

/// The exclusive bound for an upper limit, or none where the text gives no usable one.
fn upper(text: &str, inclusive: bool) -> Option<String> {
    let (text, inclusive) = match text.trim() {
        t if t.starts_with("<=") => (&t[2..], true),
        t if t.starts_with('<') => (&t[1..], false),
        t => (t, inclusive),
    };
    if is_any(text) {
        return None;
    }
    if let Some((_, next)) = series(text) {
        return Some(next);
    }
    let version = leading_version(text)?;
    Some(if inclusive { last_affected(version) } else { version.to_string() })
}

/// A range that reads as empty is widened: `(x, x)` means "before x" (Chrome writes it so), and
/// otherwise the ends differ only in text no reader compares, such as dates.
fn sound(introduced: String, bound: Option<String>) -> Range {
    match bound {
        Some(b) if introduced == b => ("0".to_string(), Some(b)),
        Some(b) if compare(&introduced, &b).is_ge() => (introduced, None),
        bound => (introduced, bound),
    }
}

/// `>= 1.0, < 1.4, = 2.0`, as GitHub writes ranges. None if any part cannot be read.
fn constraints(text: &str) -> Option<Vec<Range>> {
    let mut ranges = Vec::new();
    let mut introduced: Option<String> = None;
    let mut rest = text.trim();
    while !rest.is_empty() {
        let op_len = rest.find(|c| !"<>=".contains(c))?;
        let (op, tail) = rest.split_at(op_len);
        let end = tail.find(['<', '>', '=']).unwrap_or(tail.len());
        let version = one_version(tail[..end].trim().trim_end_matches(',').trim_end())?;
        match op {
            ">" | ">=" => {
                if let Some(open) = introduced.replace(version.to_string()) {
                    ranges.push((open, None));
                }
            }
            "<" | "<=" => {
                let from = introduced.take().unwrap_or_else(|| "0".to_string());
                ranges.push(sound(from, upper(version, op == "<=")));
            }
            "=" | "==" => ranges.push((version.to_string(), Some(last_affected(version)))),
            _ => return None,
        }
        rest = &tail[end..];
    }
    ranges.extend(introduced.map(|open| (open, None)));
    Some(ranges)
}

/// A version of numbers and dots only. As an upper limit, any other ending can hide versions:
/// readers skip it, so `2.0-alpha` would not be before `2.0-rc1`, nor `5.9` within `5*`.
fn plain_version(text: &str) -> Option<&str> {
    one_version(text).filter(|v| v.chars().all(|c| c.is_ascii_digit() || c == '.'))
}

/// `5.7.21 and prior`, `before 9.0.2`, `4.3 to 4.6.2`, `5.6 before 5.6.3`, `All versions < V4.8`.
/// None if any other word is left over, since it may change the meaning.
fn worded(text: &str) -> Option<Vec<Range>> {
    if !text.is_ascii() {
        return None; // dates and ranges typed with other hyphens would read as one number
    }
    let lower = text.trim().to_ascii_lowercase();
    let strip = |t: &'_ str| -> String {
        let lead = ["all versions ", "versions ", "version "].iter().find_map(|w| t.strip_prefix(w));
        lead.unwrap_or(t).trim().to_string()
    };
    let text = strip(&lower);
    if text.starts_with(['<', '>', '=']) {
        let numbers = text.chars().all(|c| c.is_ascii_digit() || ".v<>=, ".contains(c));
        return constraints(&text).filter(|_| numbers);
    }
    let below = |bound: &str, inclusive| Some(vec![("0".to_string(), Some(upper(plain_version(bound)?, inclusive)?))]);
    for lead in ["before ", "prior to ", "below ", "earlier than ", "lower than "] {
        if let Some(bound) = text.strip_prefix(lead) {
            return below(&strip(bound), false);
        }
    }
    let plain = text.strip_suffix(" versions").unwrap_or(&text);
    for (joint, side) in ["and", "or"].iter().flat_map(|j| ["prior", "earlier", "below", "lower", "older"].map(|s| (j, s))) {
        if let Some(bound) = plain.strip_suffix(&format!(" {joint} {side}")) {
            return below(bound, true);
        }
    }
    for (word, inclusive) in [(" to ", true), (" through ", true), (" - ", true), (" before ", false), (" prior to ", false)] {
        let Some((from, to)) = text.split_once(word) else { continue };
        let from = series(from).map(|(base, _)| base).or_else(|| one_version(from).map(str::to_owned))?;
        let to = upper(plain_version(&strip(to))?, inclusive)?;
        // The wrong way round, it says something else than it seems to.
        return compare(&from, &to).is_lt().then(|| vec![(from, Some(to))]);
    }
    None
}

struct Entry<'a> {
    version: &'a str,
    /// Upper limit, and whether it is itself included.
    limit: Option<(&'a str, bool)>,
}

/// The affected ranges of one `affected` product. The flag is set if some entry could not be read;
/// a caller left with no range must then assume every version.
pub fn affected_ranges(product: &Value) -> (Vec<Range>, bool) {
    let field = |v: &Value, key: &str| v.get(key).and_then(Value::as_str).map(str::to_owned);
    let default_affected = field(product, "defaultStatus").as_deref() == Some("affected");
    let mut unread = false;
    let (mut affected, mut unaffected) = (Vec::new(), Vec::new());
    for v in product.get("versions").and_then(Value::as_array).into_iter().flatten() {
        let text = |key: &str| v.get(key).and_then(Value::as_str);
        if text("versionType") == Some("git") {
            unread = true; // commits have no order a version check can use
            continue;
        }
        let entry = Entry {
            version: text("version").unwrap_or(""),
            limit: text("lessThan").map(|t| (t, false)).or_else(|| text("lessThanOrEqual").map(|t| (t, true))),
        };
        match text("status") {
            Some("affected") => affected.push(entry),
            Some("unaffected") => unaffected.push(entry),
            _ => unread = true,
        }
    }
    // Nothing is listed as affected, and the record does not say the rest is unaffected.
    if affected.is_empty() && field(product, "defaultStatus").as_deref() != Some("unaffected") {
        unread = true;
    }
    let ranges = if default_affected && !unaffected.is_empty() {
        all_except(&unaffected)
    } else {
        affected.iter().flat_map(|e| listed(e, default_affected)).collect()
    };
    (ranges, unread)
}

/// The ranges one affected entry stands for.
fn listed(entry: &Entry, default_affected: bool) -> Vec<Range> {
    let everything = || vec![("0".to_string(), None)];
    if let Some((limit, inclusive)) = entry.limit {
        let introduced = series(entry.version)
            .map(|(base, _)| base)
            .or_else(|| one_version(entry.version).map(str::to_owned))
            .unwrap_or_else(|| "0".to_string());
        return vec![sound(introduced, upper(limit, inclusive))];
    }
    // Versions not listed are affected too, so one listed version limits nothing.
    if default_affected || is_any(entry.version) {
        return everything();
    }
    if let Some((base, next)) = series(entry.version) {
        return vec![(base, Some(next))];
    }
    if let Some(version) = one_version(entry.version) {
        return vec![(version.to_string(), Some(last_affected(version)))];
    }
    constraints(entry.version).or_else(|| worded(entry.version)).unwrap_or_else(everything)
}

/// Everything outside the unaffected entries: how the Linux kernel and distributions list fixes.
/// An unaffected entry that cannot be read protects nothing.
fn all_except(unaffected: &[Entry]) -> Vec<Range> {
    // Alone, unaffected versions are the fixed releases, so later ones are unaffected too.
    let only_fixes = unaffected.iter().all(|e| e.limit.is_none());
    let mut safe: Vec<Range> = unaffected
        .iter()
        .filter_map(|e| {
            let from = if is_any(e.version) { "0" } else { leading_version(e.version)? };
            let to = match e.limit {
                None if only_fixes => None,
                None => Some(last_affected(from)),
                Some((limit, _)) if limit.trim() == "*" => None,
                Some((limit, inclusive)) => Some(upper(limit, inclusive)?),
            };
            Some((from.to_string(), to))
        })
        .collect();
    if only_fixes {
        // Several fixes without ranges: only the newest is sure to have them all behind it.
        let newest = safe.into_iter().max_by(|a, b| compare(&a.0, &b.0));
        safe = newest.into_iter().collect();
    }
    safe.sort_by(|a, b| compare(&a.0, &b.0).then_with(|| a.cmp(b)));

    let mut ranges = Vec::new();
    let mut start = "0".to_string();
    for (from, to) in safe {
        if compare(&start, &from).is_lt() {
            ranges.push((start.clone(), Some(from)));
        }
        match to {
            None => return ranges,
            Some(to) if compare(&start, &to).is_lt() => start = to,
            Some(_) => {}
        }
    }
    ranges.push((start, None));
    ranges
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The rule every reader applies.
    fn hit(version: &str, ranges: &[Range]) -> bool {
        ranges.iter().any(|(from, to)| {
            compare(version, from).is_ge() && to.as_deref().is_none_or(|to| compare(version, to).is_lt())
        })
    }

    fn read(default: &str, versions: Value) -> Vec<Range> {
        affected_ranges(&json!({ "defaultStatus": default, "versions": versions })).0
    }

    fn affected(version: &str) -> Vec<Range> {
        read("unaffected", json!([{ "status": "affected", "version": version }]))
    }

    fn check(ranges: &[Range], hits: &[&str], misses: &[&str]) {
        for v in hits {
            assert!(hit(v, ranges), "{v} should be affected by {ranges:?}");
        }
        for v in misses {
            assert!(!hit(v, ranges), "{v} should not be affected by {ranges:?}");
        }
    }

    #[test]
    fn last_affected_version_is_affected_and_the_next_is_not() {
        let r = read("unaffected", json!([{ "status": "affected", "version": "4.0", "lessThanOrEqual": "5.0" }]));
        check(&r, &["4.0", "4.9", "5.0", "5.0.0"], &["3.9", "5.0.1", "5.1"]);
    }

    #[test]
    fn a_single_version_affects_only_itself() {
        check(&affected("1.4.2"), &["1.4.2"], &["1.4.1", "1.4.3", "2.0"]);
        check(&affected("V5.07"), &["5.7"], &["0.1", "6.0"]);
    }

    #[test]
    fn no_upper_limit_means_every_version() {
        for limit in ["*", "unspecified", "latest", "https://aka.ms/OfficeSecurityReleases"] {
            for key in ["lessThan", "lessThanOrEqual"] {
                let mut v = json!({ "status": "affected", "version": "0" });
                v[key] = json!(limit);
                check(&read("unaffected", json!([v])), &["0.1", "99.0"], &[]);
            }
        }
    }

    #[test]
    fn equal_ends_mean_before() {
        let v = json!([{ "status": "affected", "version": "149.0.7827.53", "lessThan": "149.0.7827.53" }]);
        check(&read("unaffected", v), &["148.0", "149.0.7827.52"], &["149.0.7827.53", "150.0"]);
    }

    #[test]
    fn github_style_constraints() {
        check(&affected(">= 11.1.4, < 12.3.5"), &["11.1.4", "12.3.4"], &["11.1.3", "12.3.5", "15.0"]);
        check(&affected("<= 5.50"), &["0.1", "5.50"], &["5.51"]);
        check(&affected(">= 1.0, < 1.2, >= 2.0, < 2.3"), &["1.1", "2.2"], &["1.2", "2.3"]);
        check(&affected("= 3.1.0"), &["3.1.0"], &["3.1.1"]);
        check(&affected("> 7.0"), &["7.1", "8.0"], &["6.9"]);
    }

    #[test]
    fn ranges_in_words() {
        for text in ["5.7.21 and prior", "5.7.21 and earlier", "v5.7.21 or below", "5.7.21 and prior versions",
            "Version 5.7.21 and earlier"] {
            check(&affected(text), &["0.1", "5.6.50", "5.7.21"], &["5.7.22", "8.0"]);
        }
        for text in ["before 9.0.2", "prior to 9.0.2", "Versions below 9.0.2", "All versions prior to 9.0.2",
            "before version 9.0.2", "All versions < V9.0.2"] {
            check(&affected(text), &["0.1", "9.0.1"], &["9.0.2", "10.0"]);
        }
        for text in ["4.3 to 4.6.2", "4.3 - 4.6.2", "4.3 through 4.6.2"] {
            check(&affected(text), &["4.3", "4.6.2"], &["4.2.9", "4.6.3"]);
        }
        check(&affected("8.2.x before 8.2.7"), &["8.2", "8.2.6"], &["8.1", "8.2.7"]);
        check(&affected("5.0 before 5.6.3"), &["5.0", "5.6.2"], &["4.9", "5.6.3"]);
    }

    #[test]
    fn unreadable_text_never_hides_a_version() {
        for text in ["2.13 and earlier (MTP 2)", "SM8550", "before 5.6.12 and 6.4.1",
            "before the 2.0 release", "4.6 to 4.3", "10 Version 1607 for x64-based Systems", "LTS 2.150.1 and earlier",
            "All versions < V4.8 only with option X", "5.0 to 5.*", "1.0 and later", "prior to", "to", "before 2.0.0-rc1", "1.0 before 2.0.0-rc1",
            "All versions < V2.0-rc1", "5* and prior", "5x and prior", "4.3 to 5*", "1.1.1k and earlier", "before 2025‑12‑01", "1.0-1.5", "1.0+", "6142d3b5",
            ">= 1.0, < next", "unspecified", ""] {
            check(&affected(text), &["0.1", "1.2", "99.0"], &[]);
        }
        let dates = json!([{ "status": "affected", "version": "2026-04-06", "lessThan": "2026-05-26" }]);
        check(&read("unaffected", dates), &["2026-04-10"], &[]);
        assert_eq!(affected_ranges(&json!({})), (vec![], true));
        let only_unaffected = json!({ "defaultStatus": "unaffected", "versions": [{ "status": "unaffected", "version": "2.0" }] });
        assert_eq!(affected_ranges(&only_unaffected), (vec![], false));
    }

    #[test]
    fn version_series() {
        check(&affected("4.8.*"), &["4.8", "4.8.7"], &["4.7", "4.9"]);
        let r = read("unaffected", json!([{ "status": "affected", "version": "7.0", "lessThanOrEqual": "7.3.x" }]));
        check(&r, &["7.3.9"], &["7.4"]);
    }

    #[test]
    fn linux_kernel_fixes_per_series() {
        let r = read("affected", json!([
            { "status": "affected", "version": "2.6.24" },
            { "status": "unaffected", "version": "0", "lessThan": "2.6.24" },
            { "status": "unaffected", "version": "6.1.164", "lessThanOrEqual": "6.1.*" },
            { "status": "unaffected", "version": "5.10.252", "lessThanOrEqual": "5.10.*" },
            { "status": "unaffected", "version": "7.0", "lessThanOrEqual": "*" }
        ]));
        check(&r, &["2.6.24", "5.10.251", "5.11", "6.1.163", "6.2"], &["2.6.23", "5.10.252", "5.10.300", "6.1.164", "7.0", "8.0"]);
    }

    #[test]
    fn unaffected_versions_alone_are_fixes() {
        let one = json!([{ "status": "unaffected", "version": "5.0.5" }]);
        check(&read("affected", one), &["5.0.4"], &["5.0.5", "6.0"]);
        let none = json!([{ "status": "unaffected", "version": "No fix planned" }]);
        check(&read("affected", none), &["0.1", "99.0"], &[]);
    }

    #[test]
    fn commits_are_left_to_the_other_entries() {
        let v = json!({ "versions": [{ "status": "affected", "version": "1da177e4c3f4", "lessThan": "6142d3b5", "versionType": "git" }] });
        assert_eq!(affected_ranges(&v), (vec![], true));
    }
}
