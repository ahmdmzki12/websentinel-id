use unicode_normalization::UnicodeNormalization;

/// Normalize text for obfuscation-tolerant lexicon matching per FR-4.8:
/// - Unicode NFKC (turns mathematical bold `𝗦𝗟𝗢𝗧` into `SLOT`)
/// - Strip zero-width & soft-hyphen characters
/// - Lowercase
/// - Map Cyrillic/Greek homoglyphs & leetspeak (`0->o`, `1->i/l`, `3->e`, `4->a`, `5->s`, `7->t`, `@->a`, `$->s`)
/// - Collapse separator-spaced single letters (`s.l.o.t` -> `slot`)
/// - Collapse repeated letters (`gaaacor` -> `gacor`)
/// - Strip trailing numeric suffixes on alphanumeric tokens (`slot88` -> `slot`)
pub fn normalize_for_lexicon(input: &str) -> String {
    let nfkc: String = input
        .nfkc()
        .filter(|&c| !matches!(c, '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}' | '\u{00AD}' | '\u{2060}'))
        .collect();

    let lowered = nfkc.to_lowercase();
    let mapped_chars: String = lowered.chars().map(map_homoglyph).collect();

    // First pass: collapse separator-obfuscated tokens like "s.l.o.t" or "g-a-c-o-r"
    let unseparated = collapse_spaced_letters(&mapped_chars);

    let mut out_tokens = Vec::new();
    for raw_tok in unseparated.split(|c: char| !c.is_alphanumeric() && c != '@' && c != '$') {
        if raw_tok.is_empty() {
            continue;
        }
        // Keep pure numeric tokens untouched (e.g. "5000", "4d" handled carefully)
        let has_alpha = raw_tok.chars().any(|c| c.is_ascii_alphabetic() || c == '@' || c == '$');
        if !has_alpha {
            out_tokens.push(raw_tok.to_string());
            continue;
        }
        // Preserve known short game codes like 4d, 3d, 2d, s128, sv388, cq9
        if matches!(raw_tok, "4d" | "3d" | "2d" | "s128" | "sv388" | "cq9") {
            out_tokens.push(raw_tok.to_string());
            continue;
        }

        // Strip trailing digits (`slot88` -> `slot`, `gacor777` -> `gacor`) before leetspeak pass
        let trimmed_digits = raw_tok.trim_end_matches(|c: char| c.is_ascii_digit());
        let base = if trimmed_digits.len() >= 2 {
            trimmed_digits
        } else {
            raw_tok
        };

        let deleet = decode_leetspeak(base);
        let collapsed = collapse_repeated_chars(&deleet);
        if !collapsed.is_empty() {
            out_tokens.push(collapsed);
        }
    }

    out_tokens.join(" ")
}

fn map_homoglyph(c: char) -> char {
    match c {
        'а' | 'α' => 'a',
        'в' => 'b',
        'с' => 'c',
        'е' | 'ε' => 'e',
        'н' => 'h',
        'і' | 'ι' => 'i',
        'к' | 'κ' => 'k',
        'м' => 'm',
        'о' | 'ο' => 'o',
        'р' | 'ρ' => 'p',
        'т' | 'τ' => 't',
        'х' | 'χ' => 'x',
        'у' => 'y',
        other => other,
    }
}

fn decode_leetspeak(tok: &str) -> String {
    let chars: Vec<char> = tok.chars().collect();
    let mut out = String::with_capacity(tok.len());
    for (idx, &c) in chars.iter().enumerate() {
        let mapped = match c {
            '0' => 'o',
            '3' => 'e',
            '4' | '@' => 'a',
            '5' | '$' => 's',
            '7' => 't',
            '1' => {
                // Contextual 1 -> 'l' in words like s1ot, otherwise 'i'
                let prev = idx.checked_sub(1).and_then(|i| chars.get(i)).copied();
                let next = chars.get(idx + 1).copied();
                if matches!((prev, next), (Some('s'), Some('o' | '0'))) {
                    'l'
                } else {
                    'i'
                }
            }
            other => other,
        };
        out.push(mapped);
    }
    out
}

fn collapse_repeated_chars(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev: Option<char> = None;
    let mut run = 0usize;
    for c in s.chars() {
        if prev == Some(c) {
            run += 1;
            // Allow at most 1 repeated letter for normal spelling ("free", "sweet", "slot") unless >2 repeats
            if run <= 1 {
                out.push(c);
            }
        } else {
            prev = Some(c);
            run = 0;
            out.push(c);
        }
    }
    // Collapse double vowels produced by elongation like `gaaacor` -> `gaacor` -> `gacor`
    // Specifically collapse 3+ runs down to 1 char when original had >= 3 identical chars
    let mut strict = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        let mut j = i + 1;
        while j < chars.len() && chars[j] == ch {
            j += 1;
        }
        let len = j - i;
        if len >= 3 {
            strict.push(ch);
        } else {
            for _ in 0..len {
                strict.push(ch);
            }
        }
        i = j;
    }
    if strict.len() < out.len() {
        strict
    } else {
        out
    }
}

/// Joins sequences of 3+ single-character tokens separated by `.`, `-`, `_`, `*` within a word,
/// or space-separated single letters (`s l o t` -> `slot`), while preserving spaces between words like `s.l.o.t g.a.c.o.r`.
fn collapse_spaced_letters(s: &str) -> String {
    let is_single_alpha = |t: &str| {
        let mut chars = t.chars();
        matches!((chars.next(), chars.next()), (Some(c), None) if c.is_alphanumeric() || c == '@' || c == '$')
    };

    // First collapse intra-word punctuation-separated letters (`s.l.o.t` -> `slot`)
    let words: Vec<String> = s
        .split_whitespace()
        .map(|word| {
            if word.contains(['.', '-', '_', '*']) {
                let parts: Vec<&str> = word
                    .split(['.', '-', '_', '*'])
                    .filter(|p| !p.is_empty())
                    .collect();
                if parts.len() >= 3 && parts.iter().all(|p| is_single_alpha(p)) {
                    return parts.concat();
                }
            }
            word.to_string()
        })
        .collect();

    // Then collapse space-separated single-letter runs (`s l o t` -> `slot`)
    let mut out = Vec::with_capacity(words.len());
    let mut i = 0;
    while i < words.len() {
        if is_single_alpha(&words[i]) {
            let mut j = i;
            let mut merged = String::new();
            while j < words.len() && is_single_alpha(&words[j]) {
                merged.push_str(&words[j]);
                j += 1;
            }
            if j - i >= 3 {
                out.push(merged);
            } else {
                for tok in &words[i..j] {
                    out.push(tok.clone());
                }
            }
            i = j;
        } else {
            out.push(words[i].clone());
            i += 1;
        }
    }
    out.join(" ")
}

/// Extract a verbatim snippet (<= 200 chars) around `needle` from original text.
pub fn extract_excerpt(original: &str, needle: &str) -> String {
    let mut used = Vec::new();
    extract_excerpt_distinct(original, needle, &mut used)
}

/// Extract a verbatim snippet (<= 200 chars) around a distinct occurrence of `needle`,
/// preferring offsets not already quoted by previous signals in `used_offsets`.
pub fn extract_excerpt_distinct(
    original: &str,
    needle: &str,
    used_offsets: &mut Vec<usize>,
) -> String {
    let positions = find_case_insensitive_positions(original, needle);
    if !positions.is_empty() {
        let chosen = positions
            .iter()
            .copied()
            .find(|&pos| used_offsets.iter().all(|&u| pos.abs_diff(u) >= 90))
            .unwrap_or(positions[0]);
        let start = floor_char_boundary(original, chosen.saturating_sub(55));
        let end = ceil_char_boundary(original, (chosen + needle.len() + 85).min(original.len()));
        used_offsets.push(chosen);
        return truncate_chars(original[start..end].trim(), 200);
    }
    truncate_chars(original.trim(), 200)
}

fn find_case_insensitive_positions(original: &str, needle: &str) -> Vec<usize> {
    if needle.is_empty() || original.is_empty() {
        return Vec::new();
    }
    let lower_orig = original.to_lowercase();
    let lower_needle = needle.to_lowercase();
    let mut positions = Vec::new();
    if lower_orig.len() == original.len() {
        for (pos, _) in lower_orig.match_indices(&lower_needle) {
            if original.is_char_boundary(pos) {
                positions.push(pos);
            }
        }
    } else if let Some(pos) = lower_orig.find(&lower_needle) {
        let char_idx = lower_orig[..pos].chars().count();
        if let Some((orig_byte, _)) = original.char_indices().nth(char_idx) {
            positions.push(orig_byte);
        }
    }
    positions
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DocumentLocation {
    pub line_number: Option<usize>,
    pub char_offset: Option<usize>,
    pub dom_selector: Option<String>,
    pub verified_in_snapshot: bool,
}

/// Locate an excerpt inside the stored raw HTML (preferred, giving exact 1-based line number & DOM tag)
/// or fallback to extracted `text_content`.
pub fn locate_in_document(raw_html: &str, text_content: &str, excerpt: &str) -> DocumentLocation {
    let trimmed = excerpt.trim();
    if trimmed.is_empty() {
        return DocumentLocation::default();
    }

    // Build candidate needles: full trimmed excerpt first, then multi-word middle/slice phrases if long
    let mut candidates: Vec<String> = vec![trimmed.to_string()];
    let words: Vec<&str> = trimmed.split_whitespace().collect();
    if words.len() >= 4 {
        for len in [5usize, 4, 3] {
            if words.len() >= len {
                let mid = words.len() / 2;
                let start = mid.saturating_sub(len / 2);
                if start + len <= words.len() {
                    candidates.push(words[start..start + len].join(" "));
                }
                candidates.push(words[words.len() - len..].join(" "));
                candidates.push(words[..len].join(" "));
            }
        }
    }

    if !raw_html.is_empty() {
        let mut line_char_offset = 0usize;
        for (idx, line) in raw_html.lines().enumerate() {
            let line_lower = line.to_lowercase();
            for cand in &candidates {
                let cand_lower = cand.to_lowercase();
                if cand_lower.chars().count() < 4 {
                    continue;
                }
                if let Some(byte_in_lower) = line_lower.find(&cand_lower) {
                    let chars_in_line = line_lower[..byte_in_lower].chars().count();
                    let safe_byte = line
                        .char_indices()
                        .nth(chars_in_line)
                        .map(|(b, _)| b)
                        .unwrap_or(0);
                    return DocumentLocation {
                        line_number: Some(idx + 1),
                        char_offset: Some(line_char_offset + chars_in_line),
                        dom_selector: detect_enclosing_tag(line, safe_byte),
                        verified_in_snapshot: true,
                    };
                }
            }

            // Second pass per line: strip tags so `<b>Slot</b> <span>Gacor</span>` still resolves to this line
            if line.contains('<') {
                let stripped = strip_tags_preserving_spaces(line);
                let stripped_lower = stripped.to_lowercase();
                for cand in &candidates {
                    let cand_lower = cand.to_lowercase();
                    if cand_lower.chars().count() < 5 {
                        continue;
                    }
                    if let Some(pos) = stripped_lower.find(&cand_lower) {
                        let chars_in_stripped = stripped_lower[..pos].chars().count();
                        return DocumentLocation {
                            line_number: Some(idx + 1),
                            char_offset: Some(line_char_offset + chars_in_stripped),
                            dom_selector: detect_primary_tag_in_line(line),
                            verified_in_snapshot: true,
                        };
                    }
                }
            }

            line_char_offset += line.chars().count() + 1;
        }
    }

    // Fallback: verify against extracted visible text_content
    if !text_content.is_empty() {
        let text_lower = text_content.to_lowercase();
        for cand in &candidates {
            let cand_lower = cand.to_lowercase();
            if cand_lower.chars().count() < 4 {
                continue;
            }
            if let Some(pos) = text_lower.find(&cand_lower) {
                let char_off = text_lower[..pos].chars().count();
                return DocumentLocation {
                    line_number: None,
                    char_offset: Some(char_off),
                    dom_selector: Some("text_content".to_string()),
                    verified_in_snapshot: true,
                };
            }
        }
    }

    DocumentLocation::default()
}

/// Populate `line_number`, `char_offset`, `dom_selector`, and `verified_in_snapshot` on reasons.
pub fn enrich_reasons_with_locations(
    reasons: &mut [websentinel_core::Reason],
    raw_html: &str,
    text_content: &str,
) {
    for r in reasons.iter_mut() {
        // Skip synthetic host/age/audit meta descriptions unless already verified or containing URLs
        let target_excerpt = if r.excerpt.starts_with("Tautan APK eksternal: ") {
            r.excerpt.trim_start_matches("Tautan APK eksternal: ")
        } else if r.excerpt.starts_with("Form mengirimkan data ke domain berbeda: ") {
            r.excerpt
                .trim_start_matches("Form mengirimkan data ke domain berbeda: ")
                .trim_end_matches('.')
        } else {
            r.excerpt.as_str()
        };

        let loc = locate_in_document(raw_html, text_content, target_excerpt);
        if loc.verified_in_snapshot {
            r.line_number = loc.line_number.or(r.line_number);
            r.char_offset = loc.char_offset.or(r.char_offset);
            r.dom_selector = loc.dom_selector.or(r.dom_selector.clone());
            r.verified_in_snapshot = true;
        }
    }
}

fn strip_tags_preserving_spaces(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_tag = false;
    let mut last_space = true;
    for ch in line.chars() {
        if ch == '<' {
            in_tag = true;
            if !last_space {
                out.push(' ');
                last_space = true;
            }
            continue;
        }
        if ch == '>' {
            in_tag = false;
            continue;
        }
        if !in_tag {
            if ch.is_whitespace() {
                if !last_space {
                    out.push(' ');
                    last_space = true;
                }
            } else {
                out.push(ch);
                last_space = false;
            }
        }
    }
    out.trim().to_string()
}

fn detect_enclosing_tag(line: &str, match_byte: usize) -> Option<String> {
    let prefix = &line[..match_byte.min(line.len())];
    if let Some(open_lt) = prefix.rfind('<') {
        let rest = &prefix[open_lt + 1..];
        if !rest.starts_with('/') && !rest.starts_with('!') {
            let tag_name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .collect::<String>()
                .to_ascii_lowercase();
            if !tag_name.is_empty() {
                if tag_name == "meta" {
                    return Some("meta[content]".to_string());
                }
                if tag_name == "a" {
                    return Some("a[href]".to_string());
                }
                return Some(tag_name);
            }
        }
    }
    detect_primary_tag_in_line(line)
}

fn detect_primary_tag_in_line(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    for (needle, label) in [
        ("<title", "title"),
        ("<meta", "meta[content]"),
        ("<h1", "h1"),
        ("<h2", "h2"),
        ("<h3", "h3"),
        ("<a ", "a[href]"),
        ("<button", "button"),
        ("<form", "form"),
        ("<p", "p"),
        ("<li", "li"),
        ("<span", "span"),
        ("<div", "div"),
        ("<script", "script"),
    ] {
        if lower.contains(needle) {
            return Some(label.to_string());
        }
    }
    None
}

pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    s.chars().take(max_chars).collect()
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn ceil_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_math_bold_leetspeak_zero_width_and_elongation() {
        assert_eq!(normalize_for_lexicon("𝗦𝗟𝗢𝗧 g4cor"), "slot gacor");
        assert_eq!(normalize_for_lexicon("s1ot gaaacor"), "slot gacor");
        assert_eq!(normalize_for_lexicon("s\u{200B}l\u{200C}o\u{200D}t88"), "slot");
        assert_eq!(normalize_for_lexicon("s.l.o.t g.a.c.o.r"), "slot gacor");
    }

    #[test]
    fn locates_excerpt_line_number_and_dom_tag() {
        let html = "<!doctype html>\n<html>\n<head>\n<title>Camar4444 Portal Resmi</title>\n</head>\n<body>\n  <p>Daftar sekarang dan klaim bonus deposit slot gacor maxwin hari ini.</p>\n</body>\n</html>";
        let loc = locate_in_document(html, "Camar4444 Portal Resmi Daftar sekarang dan klaim bonus deposit slot gacor maxwin hari ini.", "deposit slot gacor maxwin");
        assert!(loc.verified_in_snapshot);
        assert_eq!(loc.line_number, Some(7));
        assert_eq!(loc.dom_selector.as_deref(), Some("p"));
    }

    #[test]
    fn distinct_excerpt_avoids_repeating_opening_title() {
        let filler = "x ".repeat(110);
        let combined = format!("Slot Gacor Judul Utama {filler}Promo Mahjong Ways deposit slot gacor terpercaya.");
        let mut used = Vec::new();
        let first = extract_excerpt_distinct(&combined, "slot gacor", &mut used);
        let second = extract_excerpt_distinct(&combined, "slot gacor", &mut used);
        assert_ne!(first, second);
        assert!(second.contains("Promo Mahjong Ways"));
    }
}
