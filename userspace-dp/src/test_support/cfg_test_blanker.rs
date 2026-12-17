//! #20751: shared `#[cfg(test)]` item blanker for production static-analysis
//! gates (`#16187` unsafe ratchet, `#17201` lock-poison scan).

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn match_keyword(src: &str, at: usize, kw: &str) -> Option<usize> {
    if !src[at..].starts_with(kw) {
        return None;
    }
    let end = at + kw.len();
    if src.as_bytes().get(end).is_some_and(|&b| is_ident_byte(b)) {
        return None;
    }
    Some(end)
}

fn is_test_only_cfg_predicate(pred: &str) -> bool {
    let trimmed = pred.trim();
    if trimmed == "test" {
        return true;
    }
    let Some(inner) = trimmed
        .strip_prefix("all(")
        .and_then(|s| s.strip_suffix(')'))
    else {
        return false;
    };
    let bytes = inner.as_bytes();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                if inner[start..idx].trim() == "test" {
                    return true;
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    inner[start..].trim() == "test"
}

fn find_next_test_cfg_attribute(src: &str, mut from: usize) -> Option<(usize, usize)> {
    let bytes = src.as_bytes();
    while let Some(rel) = src[from..].find("#[cfg(") {
        let attr_start = from + rel;
        let pred_start = attr_start + "#[cfg(".len();
        let mut cursor = pred_start;
        let mut paren_depth = 1usize;
        while cursor < bytes.len() && paren_depth > 0 {
            match bytes[cursor] {
                b'(' => paren_depth += 1,
                b')' => paren_depth -= 1,
                _ => {}
            }
            cursor += 1;
        }
        if paren_depth != 0 {
            return None;
        }
        let pred_end = cursor - 1;
        let mut close = cursor;
        while close < bytes.len() && bytes[close].is_ascii_whitespace() {
            close += 1;
        }
        if bytes.get(close) == Some(&b']') {
            let attr_end = close + 1;
            if is_test_only_cfg_predicate(&src[pred_start..pred_end]) {
                return Some((attr_start, attr_end));
            }
            from = attr_end;
        } else {
            from = pred_start;
        }
    }
    None
}

fn match_macro_invocation(src: &str, cursor: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    let mut pos = cursor;
    loop {
        if src[pos..].starts_with("::") {
            pos += 2;
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
        }
        let ident_start = pos;
        while pos < bytes.len() && is_ident_byte(bytes[pos]) {
            pos += 1;
        }
        if pos == ident_start {
            return None;
        }
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if !src[pos..].starts_with("::") {
            break;
        }
    }
    if bytes.get(pos) != Some(&b'!') {
        return None;
    }
    pos += 1;
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    // Optional macro identifier for `macro_rules! name { ... }`.
    let name_start = pos;
    while pos < bytes.len() && is_ident_byte(bytes[pos]) {
        pos += 1;
    }
    if pos > name_start {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
    }
    let (open, close, allow_semi) = match bytes.get(pos) {
        Some(&b'{') => (b'{', b'}', false),
        Some(&b'(') => (b'(', b')', true),
        Some(&b'[') => (b'[', b']', true),
        _ => return None,
    };
    let mut depth = 1usize;
    let mut end = pos + 1;
    while end < bytes.len() && depth > 0 {
        if bytes[end] == open {
            depth += 1;
        } else if bytes[end] == close {
            depth -= 1;
        }
        end += 1;
    }
    if depth != 0 {
        return None;
    }
    if allow_semi {
        let mut semi = end;
        while semi < bytes.len() && bytes[semi].is_ascii_whitespace() {
            semi += 1;
        }
        if bytes.get(semi) == Some(&b';') {
            return Some(semi + 1);
        }
    }
    Some(end)
}

/// #20751: blank ALL strictly test-gated Rust items (`#[cfg(test)]` and
/// `#[cfg(all(test, ...))]` modules, free functions, `impl` methods, `impl`
/// blocks, structs/enums/traits/consts/statics/types/uses, blocks, control-flow
/// statements, and macro invocations) after comments and string literals have
/// already been blanked (`blank_comments_and_strings`).
///
/// Preserves:
/// - adjacent live items in the same file or `impl` block;
/// - `#[cfg(any(test, ...))]` items (which compile into production when the
///   sibling predicate holds);
/// - struct fields gated by `#[cfg(test)]` (does not swallow enclosing braces).
pub(crate) fn blank_cfg_test_items(src: &str) -> String {
    let mut out = src.as_bytes().to_vec();
    let bytes = src.as_bytes();
    let mut search = 0usize;

    while let Some((attr_start, attr_end)) = find_next_test_cfg_attribute(src, search) {
        let mut cursor = attr_end;
        // Skip whitespace and any additional outer attributes `#[...]`.
        loop {
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if src[cursor..].starts_with("#[") {
                let mut depth = 1usize;
                cursor += 2;
                while cursor < bytes.len() && depth > 0 {
                    match bytes[cursor] {
                        b'[' => depth += 1,
                        b']' => depth -= 1,
                        _ => {}
                    }
                    cursor += 1;
                }
                continue;
            }
            break;
        }

        // Optional visibility: `pub` or `pub(...)`.
        if let Some(after_pub) = match_keyword(src, cursor, "pub") {
            cursor = after_pub;
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if bytes.get(cursor) == Some(&b'(') {
                let mut depth = 1usize;
                cursor += 1;
                while cursor < bytes.len() && depth > 0 {
                    match bytes[cursor] {
                        b'(' => depth += 1,
                        b')' => depth -= 1,
                        _ => {}
                    }
                    cursor += 1;
                }
            }
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
        }

        // Optional item qualifiers (`default`, `async`, `unsafe`, `extern`, or
        // `const` when preceding `fn`/`unsafe`).
        loop {
            let mut advanced = false;
            for kw in ["default", "async", "unsafe", "extern"] {
                if let Some(next) = match_keyword(src, cursor, kw) {
                    cursor = next;
                    while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                        cursor += 1;
                    }
                    advanced = true;
                    break;
                }
            }
            if !advanced {
                if let Some(after_const) = match_keyword(src, cursor, "const") {
                    let mut peek = after_const;
                    while peek < bytes.len() && bytes[peek].is_ascii_whitespace() {
                        peek += 1;
                    }
                    if match_keyword(src, peek, "fn").is_some()
                        || match_keyword(src, peek, "unsafe").is_some()
                    {
                        cursor = peek;
                        advanced = true;
                    }
                }
            }
            if !advanced {
                break;
            }
        }

        let brace_or_semi_item = ["mod", "fn", "impl", "struct", "enum", "trait", "union"]
            .iter()
            .find_map(|kw| match_keyword(src, cursor, kw));
        let semi_only_item = ["const", "static", "type", "use"]
            .iter()
            .find_map(|kw| match_keyword(src, cursor, kw));
        let stmt_block_kw = ["if", "while", "for", "match", "loop"]
            .iter()
            .find_map(|kw| match_keyword(src, cursor, kw));

        let blank_end = if bytes.get(cursor) == Some(&b'{') {
            // `#[cfg(test)] { ... }` block statement/expression.
            let mut brace = 1usize;
            let mut end = cursor + 1;
            while end < bytes.len() && brace > 0 {
                match bytes[end] {
                    b'{' => brace += 1,
                    b'}' => brace -= 1,
                    _ => {}
                }
                end += 1;
            }
            (brace == 0).then_some(end)
        } else if let Some(mut pos) = brace_or_semi_item {
            let mut paren = 0usize;
            let mut bracket = 0usize;
            let mut end_pos = None;
            while pos < bytes.len() {
                match bytes[pos] {
                    b'(' => paren += 1,
                    b')' => paren = paren.saturating_sub(1),
                    b'[' => bracket += 1,
                    b']' => bracket = bracket.saturating_sub(1),
                    b';' if paren == 0 && bracket == 0 => {
                        end_pos = Some(pos + 1);
                        break;
                    }
                    b'{' if paren == 0 && bracket == 0 => {
                        let mut brace = 1usize;
                        let mut end = pos + 1;
                        while end < bytes.len() && brace > 0 {
                            match bytes[end] {
                                b'{' => brace += 1,
                                b'}' => brace -= 1,
                                _ => {}
                            }
                            end += 1;
                        }
                        if brace == 0 {
                            end_pos = Some(end);
                        }
                        break;
                    }
                    _ => {}
                }
                pos += 1;
            }
            end_pos
        } else if let Some(mut pos) = semi_only_item {
            let mut paren = 0usize;
            let mut bracket = 0usize;
            let mut brace = 0usize;
            let mut end_pos = None;
            while pos < bytes.len() {
                match bytes[pos] {
                    b'(' => paren += 1,
                    b')' => paren = paren.saturating_sub(1),
                    b'[' => bracket += 1,
                    b']' => bracket = bracket.saturating_sub(1),
                    b'{' => brace += 1,
                    b'}' => brace = brace.saturating_sub(1),
                    b';' if paren == 0 && bracket == 0 && brace == 0 => {
                        end_pos = Some(pos + 1);
                        break;
                    }
                    _ => {}
                }
                pos += 1;
            }
            end_pos
        } else if let Some(mut pos) = stmt_block_kw {
            // `#[cfg(test)] if/while/for/match/loop ... { ... }` (including
            // any chained `else { ... }` / `else if ... { ... }` arms).
            let mut end_pos = None;
            loop {
                let mut paren = 0usize;
                let mut bracket = 0usize;
                let mut found_brace = None;
                while pos < bytes.len() {
                    match bytes[pos] {
                        b'(' => paren += 1,
                        b')' => paren = paren.saturating_sub(1),
                        b'[' => bracket += 1,
                        b']' => bracket = bracket.saturating_sub(1),
                        b'{' if paren == 0 && bracket == 0 => {
                            let mut brace = 1usize;
                            let mut end = pos + 1;
                            while end < bytes.len() && brace > 0 {
                                match bytes[end] {
                                    b'{' => brace += 1,
                                    b'}' => brace -= 1,
                                    _ => {}
                                }
                                end += 1;
                            }
                            if brace == 0 {
                                found_brace = Some(end);
                            }
                            break;
                        }
                        _ => {}
                    }
                    pos += 1;
                }
                let Some(block_end) = found_brace else {
                    break;
                };
                end_pos = Some(block_end);
                let mut peek = block_end;
                while peek < bytes.len() && bytes[peek].is_ascii_whitespace() {
                    peek += 1;
                }
                if let Some(after_else) = match_keyword(src, peek, "else") {
                    pos = after_else;
                    continue;
                }
                break;
            }
            end_pos
        } else if let Some(macro_end) = match_macro_invocation(src, cursor) {
            // Brace-delimited macro invocations (`#[cfg(test)] thread_local! { ... }`)
            // end at `}` without a trailing `;`, so handle them before the
            // `;`-terminated statement fallback.
            Some(macro_end)
        } else {
            // Single `#[cfg(test)]` statement terminated by `;` before any
            // depth-0 `,` or `}` (so struct fields `#[cfg(test)] field: T,`
            // and enum variants are left intact without swallowing braces).
            let mut pos = cursor;
            let mut paren = 0usize;
            let mut bracket = 0usize;
            let mut brace = 0usize;
            let mut end_pos = None;
            while pos < bytes.len() {
                match bytes[pos] {
                    b'(' => paren += 1,
                    b')' => paren = paren.saturating_sub(1),
                    b'[' => bracket += 1,
                    b']' => bracket = bracket.saturating_sub(1),
                    b'{' => brace += 1,
                    b'}' if brace > 0 => brace -= 1,
                    b',' | b'}' if paren == 0 && bracket == 0 && brace == 0 => break,
                    b';' if paren == 0 && bracket == 0 && brace == 0 => {
                        end_pos = Some(pos + 1);
                        break;
                    }
                    _ => {}
                }
                pos += 1;
            }
            end_pos
        };

        if let Some(end) = blank_end {
            for byte in &mut out[attr_start..end] {
                if *byte != b'\n' {
                    *byte = b' ';
                }
            }
            search = end;
        } else {
            search = attr_end;
        }
    }
    String::from_utf8(out).expect("blanking preserves UTF-8 boundaries")
}
