pub mod cvelistv5;
pub mod epss;
pub mod kev;
pub mod exploitdb;
pub mod poc_github;
pub mod nuclei;
pub mod attack;
pub mod osv;
pub mod capec;
pub mod cwe_attack;
pub mod ranges;
pub mod sigma;
pub mod ghsa;
pub mod deps_dev;
pub mod unlisted;

use std::path::{Path, PathBuf};

/// Walk directory recursively, calling callback on each `.json` file.
pub fn walk_json_files(dir: &Path, callback: &mut dyn FnMut(&Path)) {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk_json_files(&path, callback);
        } else if path.extension().is_some_and(|e| e == "json") {
            callback(&path);
        }
    }
}

/// Walk directory recursively, calling callback on each `.yaml`/`.yml` file.
pub fn walk_yaml_files(dir: &Path, callback: &mut dyn FnMut(&Path)) {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk_yaml_files(&path, callback);
        } else if path.extension().is_some_and(|e| e == "yaml" || e == "yml") {
            callback(&path);
        }
    }
}

/// Whether a source file is there with something in it. A failed download can leave a zero-byte file.
pub fn has_data(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.len() > 0)
}

/// The newest `cwec_v<version>.xml` in `dir`. MITRE puts the version in the name, so a fixed name
/// stops matching at the next CWE release.
pub fn find_cwe_xml(dir: &Path) -> Option<PathBuf> {
    std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let version = name.strip_prefix("cwec_v")?.strip_suffix(".xml")?;
            let parts: Vec<u32> = version.split('.').map(|p| p.parse().ok()).collect::<Option<_>>()?;
            Some((parts, e.path()))
        })
        .max()
        .map(|(_, path)| path)
}

/// The `CWE-<number>` that `text` is or starts with. Refuses placeholders such as `CWE-noinfo`.
pub fn cwe_id(text: &str) -> Option<String> {
    let digits: String = text
        .trim_start_matches(|c: char| c.is_whitespace() || c == '(')
        .strip_prefix("CWE-")?
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    (!digits.is_empty()).then(|| format!("CWE-{digits}"))
}

/// Parse ISO8601 "YYYY-MM-DDTHH:MM:SS..." to Unix epoch seconds.
pub fn parse_iso8601_to_epoch(s: &str) -> Option<u64> {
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

/// The start of `text`, at most 512 bytes, to keep the blob compact.
pub fn capped(text: &str) -> &str {
    let mut end = text.len().min(512);
    while !text.is_char_boundary(end) { end -= 1; }
    &text[..end]
}

/// Get file/dir modification time as ISO 8601 string.
pub fn source_mtime(path: &Path) -> String {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| format_epoch_secs(d.as_secs()))
        .unwrap_or_else(|| "unknown".to_string())
}

/// Format epoch seconds as an ISO 8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_epoch_secs(secs: u64) -> String {
    let days = secs / 86400;
    let mut year = 1970u64;
    let mut remaining = days;
    loop {
        let diy = if (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400) { 366 } else { 365 };
        if remaining < diy { break; }
        remaining -= diy;
        year += 1;
    }
    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let dim: [u64; 12] = if leap {
        [31,29,31,30,31,30,31,31,30,31,30,31]
    } else {
        [31,28,31,30,31,30,31,31,30,31,30,31]
    };
    let mut month = 1u64;
    for &d in &dim {
        if remaining < d { break; }
        remaining -= d;
        month += 1;
    }
    let day = remaining + 1;
    let hh = (secs % 86400) / 3600;
    let mm = (secs % 3600) / 60;
    let ss = secs % 60;
    format!("{year:04}-{month:02}-{day:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Get file/dir modification time as epoch seconds (0 if unavailable).
pub fn source_mtime_secs(path: &Path) -> u64 {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Version range entry per package per CVE: (introduced, fixed).
pub type VersionRanges = std::collections::HashMap<String, std::collections::HashMap<String, Vec<(String, Option<String>)>>>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_zero_byte_file_has_no_data() {
        let file = tempfile::NamedTempFile::new().unwrap();
        assert!(!has_data(file.path()) && !has_data(Path::new("/nonexistent")));
        std::fs::write(file.path(), "{}").unwrap();
        assert!(has_data(file.path()));
    }

    #[test]
    fn newest_cwe_file_wins_by_number_not_text() {
        let dir = tempfile::TempDir::new().unwrap();
        assert_eq!(find_cwe_xml(dir.path()), None);
        for f in ["cwec_v4.9.xml", "cwec_v4.19.1.xml", "cwec_latest.xml.zip", "cwec_vnext.xml"] {
            std::fs::write(dir.path().join(f), "").unwrap();
        }
        assert_eq!(find_cwe_xml(dir.path()), Some(dir.path().join("cwec_v4.19.1.xml")));
        std::fs::write(dir.path().join("cwec_v5.1.xml"), "").unwrap();
        assert_eq!(find_cwe_xml(dir.path()), Some(dir.path().join("cwec_v5.1.xml")));
    }

    #[test]
    fn a_date_is_read_as_the_second_it_names() {
        for (text, secs) in [
            ("1970-01-01T00:00:01", 1),
            ("2000-02-29T23:59:59.123Z", 951_868_799),
            ("2024-03-01T00:00:00Z", 1_709_251_200),
            ("2026-12-28T06:07:08Z", 1_798_438_028),
        ] {
            assert_eq!(parse_iso8601_to_epoch(text), Some(secs), "{text}");
        }
        for text in ["1970-01-01T00:00:00Z", "2026-12-28", "", "not a date, not at all"] {
            assert_eq!(parse_iso8601_to_epoch(text), None, "{text}");
        }
    }

    #[test]
    fn a_long_text_is_cut_between_characters() {
        assert_eq!(capped("short"), "short");
        assert_eq!(capped(&"a".repeat(600)).len(), 512);
        assert_eq!(capped(&format!("a{}", "é".repeat(300))).len(), 511);
    }

    #[test]
    fn cwe_ids_are_read_and_placeholders_refused() {
        assert_eq!(cwe_id("CWE-79").as_deref(), Some("CWE-79"));
        assert_eq!(cwe_id(" (CWE-79) Cross-site Scripting").as_deref(), Some("CWE-79"));
        assert_eq!(cwe_id("CWE-noinfo"), None);
        assert_eq!(cwe_id("Relates to CWE-79"), None);
    }
}
