//! Hiding values that look like secrets before code leaves the terminal.
//!
//! A `.onopen` report carries a few lines of each file a finding is in, so the
//! viewer can show the code without the repository. Those lines are exactly
//! where repositories keep tokens: the `env` block of an MCP server, an
//! `Authorization` header, a URL with a password in it. Every line goes
//! through here first, and a value that looks like a secret comes out as
//! [`MASK`].
//!
//! The rules prefer hiding too much over too little:
//!
//! - **Named secrets.** `key: value` and `key = value` (quoted or not, also
//!   `--token value`) when the key's name says it is a secret: `token`,
//!   `secret`, `password`, `apiKey`, `Authorization`, `auth`, `key`…
//!   `Bearer`/`Basic`/`Token` schemes keep the scheme word and hide the rest.
//! - **Environment blocks.** Every value inside an `env`-like block is hidden
//!   whatever its name: JSON `"env": { … }`, YAML `env:` with indented lines
//!   under it, TOML `[….env]` tables and inline `env = { … }`.
//! - **URL credentials.** The password in `scheme://user:password@host`.
//! - **Known token shapes** (`ghp_`, `github_pat_`, `sk-`, `xoxb-`, `AKIA`,
//!   `glpat-`, `npm_`, `eyJ`…) and **long high-entropy strings** (24+
//!   characters mixing upper case, lower case and digits, about 4 bits of
//!   entropy per character or more). Pure hexadecimal is left alone: it is
//!   almost always a hash or a commit, which a reviewer needs to see.
//!
//! References to a secret kept elsewhere (`$TOKEN`, `${{ secrets.X }}`,
//! `%TOKEN%`) are not secrets and stay readable.

/// What a hidden value is replaced with.
pub const MASK: &str = "••••••";

/// Key names containing one of these are secrets.
const SECRET_PARTS: &[&str] = &[
    "token",
    "secret",
    "passw",
    "passphrase",
    "apikey",
    "credential",
    "privatekey",
    "accesskey",
    "authorization",
];

/// Key names with one of these as a whole word are secrets.
const SECRET_WORDS: &[&str] = &[
    "key",
    "pwd",
    "pass",
    "auth",
    "dsn",
    "cookie",
    "session",
    "signature",
    "bearer",
];

/// Prefixes of well-known credential formats.
const KNOWN_PREFIXES: &[&str] = &[
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "sk-",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxs-",
    "xapp-",
    "AKIA",
    "ASIA",
    "npm_",
    "pypi-",
    "hf_",
    "AIza",
    "eyJ",
];

/// Shortest run that can be called a high-entropy secret.
const MIN_ENTROPY_LEN: usize = 24;
/// Bits per character a run needs to be called random.
const MIN_ENTROPY_BITS: f64 = 4.0;

/// Mask one line on its own, with no knowledge of the lines around it.
pub fn mask_line(line: &str) -> String {
    finish(&pairs(line, false))
}

/// Mask a file's lines in order, so a block that opens on one line (`"env": {`)
/// hides the values on the lines that follow it.
pub fn mask_lines<S: AsRef<str>>(lines: &[S]) -> Vec<String> {
    let mut block = Block::None;
    let mut out = Vec::with_capacity(lines.len());
    for line in lines {
        let line = line.as_ref();
        let masked = match block {
            Block::Json(depth) => {
                let depth = depth + brace_balance(line);
                block = if depth > 0 {
                    Block::Json(depth)
                } else {
                    Block::None
                };
                Some(pairs(line, true))
            }
            Block::Yaml(indent) if line.trim().is_empty() => {
                block = Block::Yaml(indent);
                Some(line.to_string())
            }
            Block::Yaml(indent) if leading_spaces(line) > indent => Some(pairs(line, true)),
            Block::Toml if !line.trim_start().starts_with('[') => Some(pairs(line, true)),
            _ => {
                block = Block::None;
                None
            }
        };
        let masked = masked.unwrap_or_else(|| {
            let (masked, opened) = open_block(line);
            block = opened;
            masked
        });
        out.push(finish(&masked));
    }
    out
}

#[derive(Clone, Copy)]
enum Block {
    None,
    /// Inside a JSON object, with this many braces still open.
    Json(i64),
    /// Inside a YAML mapping whose key was indented this far.
    Yaml(usize),
    /// Inside a TOML table, until the next header.
    Toml,
}

/// Mask a line that is not inside a block, and say whether it opens one.
fn open_block(line: &str) -> (String, Block) {
    let trimmed = line.trim();
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        let name = trimmed.trim_matches(|c| c == '[' || c == ']').trim();
        let last = name.rsplit('.').next().unwrap_or_default();
        let block = if is_env_name(last.trim_matches(|c| c == '"' || c == '\'')) {
            Block::Toml
        } else {
            Block::None
        };
        return (pairs(line, false), block);
    }

    let chars: Vec<char> = line.chars().collect();
    if let Some((after_sep, sep)) = env_key(&chars) {
        let mut v = after_sep;
        while v < chars.len() && (chars[v] == ' ' || chars[v] == '\t') {
            v += 1;
        }
        if v < chars.len() && chars[v] == '{' {
            let head: String = chars[..=v].iter().collect();
            let rest: String = chars[v + 1..].iter().collect();
            if let Some(close) = closing_brace(&rest) {
                // `"env": { … }` on one line: only what is inside is hidden.
                let (inner, after) = rest.split_at(close);
                return (
                    format!(
                        "{}{}{}",
                        pairs(&head, false),
                        pairs(inner, true),
                        pairs(after, false)
                    ),
                    Block::None,
                );
            }
            let depth = 1 + brace_balance(&rest);
            let block = if depth > 0 {
                Block::Json(depth)
            } else {
                Block::None
            };
            return (
                format!("{}{}", pairs(&head, false), pairs(&rest, true)),
                block,
            );
        }
        let rest: String = chars[v..].iter().collect();
        if sep == ':' && (rest.trim().is_empty() || rest.trim_start().starts_with('#')) {
            return (pairs(line, false), Block::Yaml(leading_spaces(line)));
        }
    }
    (pairs(line, false), Block::None)
}

/// The first `env`-like key on the line, as (index after its separator, separator).
fn env_key(chars: &[char]) -> Option<(usize, char)> {
    let mut i = 0;
    while i < chars.len() {
        if is_ident(chars[i]) && (i == 0 || !is_ident(chars[i - 1])) {
            let end = ident_end(chars, i);
            let key: String = chars[i..end].iter().collect();
            if is_env_name(&key) {
                if let Some(sep) = separator(chars, end) {
                    return Some((sep + 1, chars[sep]));
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
    None
}

fn is_env_name(key: &str) -> bool {
    let key = key.to_ascii_lowercase().replace(['_', '-'], "");
    key == "env"
        || key.ends_with("env")
        || key == "envs"
        || key == "environment"
        || key == "environmentvariables"
}

/// Whether a key's name says its value is a secret.
pub fn is_secret_key(key: &str) -> bool {
    let joined: String = key
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase();
    if SECRET_PARTS.iter().any(|p| joined.contains(p)) {
        return true;
    }
    words(key)
        .iter()
        .any(|w| SECRET_WORDS.contains(&w.as_str()))
}

/// Split `apiKey`, `API_KEY` and `api-key` alike into lowercase words.
fn words(key: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut prev_lower = false;
    for c in key.chars() {
        if !c.is_ascii_alphanumeric() {
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
            prev_lower = false;
            continue;
        }
        if c.is_ascii_uppercase() && prev_lower && !current.is_empty() {
            out.push(std::mem::take(&mut current));
        }
        prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
        current.push(c.to_ascii_lowercase());
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

fn is_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.'
}

fn ident_end(chars: &[char], start: usize) -> usize {
    let mut end = start;
    while end < chars.len() && is_ident(chars[end]) {
        end += 1;
    }
    end
}

/// After a key ending at `end`: an optional closing quote, spaces and `:` or
/// `=`, but not `://`, `==` or `=>`. Returns the separator's index.
fn separator(chars: &[char], end: usize) -> Option<usize> {
    let mut k = end;
    if k < chars.len() && (chars[k] == '"' || chars[k] == '\'') {
        k += 1;
    }
    while k < chars.len() && (chars[k] == ' ' || chars[k] == '\t') {
        k += 1;
    }
    let c = *chars.get(k)?;
    let next = chars.get(k + 1).copied();
    match c {
        ':' if next == Some('/') => None,
        ':' => Some(k),
        '=' if next == Some('=') || next == Some('>') => None,
        '=' => Some(k),
        _ => None,
    }
}

/// Where a value starting at `v` ends, and where its text starts and ends.
fn value_span(chars: &[char], v: usize) -> Option<(usize, usize)> {
    let c = *chars.get(v)?;
    if c == '"' || c == '\'' {
        let mut e = v + 1;
        while e < chars.len() && chars[e] != c {
            if chars[e] == '\\' {
                e += 1;
            }
            e += 1;
        }
        return Some((v + 1, e.min(chars.len())));
    }
    if c == '{' || c == '[' {
        return None;
    }
    let mut e = v;
    while e < chars.len() && !ends_bare_value(chars[e]) {
        e += 1;
    }
    Some((v, e))
}

fn ends_bare_value(c: char) -> bool {
    c.is_whitespace() || matches!(c, ',' | ';' | '}' | ')' | ']' | '"' | '\'')
}

fn is_reference(value: &str) -> bool {
    value.starts_with('$') || value.starts_with('%') || value.starts_with("{{") || value == MASK
}

/// Hide the value of every secret-named pair on the line, or of every pair
/// when `all` (inside an environment block).
fn pairs(line: &str, all: bool) -> String {
    let chars: Vec<char> = line.chars().collect();
    let n = chars.len();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < n {
        let c = chars[i];
        let flag = i >= 1
            && chars[i - 1] == '-'
            && (i == 1 || chars[i - 2] == '-' || chars[i - 2].is_whitespace());
        let starts_key =
            (c.is_ascii_alphanumeric() || c == '_') && (i == 0 || !is_ident(chars[i - 1]) || flag);
        if !starts_key {
            out.push(c);
            i += 1;
            continue;
        }

        let end = ident_end(&chars, i);
        let key: String = chars[i..end].iter().collect();
        let secret = all || is_secret_key(&key);

        if secret {
            if let Some(sep) = separator(&chars, end) {
                let mut v = sep + 1;
                while v < n && (chars[v] == ' ' || chars[v] == '\t') {
                    v += 1;
                }
                if let Some((vs, ve)) = value_span(&chars, v) {
                    if let Some(masked_to) = mask_value(&chars, vs, ve, &mut out, i) {
                        i = masked_to;
                        continue;
                    }
                }
            } else if flag && end < n && chars[end] == ' ' {
                // `--token value`
                let mut v = end;
                while v < n && chars[v] == ' ' {
                    v += 1;
                }
                if v < n && chars[v] != '-' {
                    if let Some((vs, ve)) = value_span(&chars, v) {
                        if let Some(masked_to) = mask_value(&chars, vs, ve, &mut out, i) {
                            i = masked_to;
                            continue;
                        }
                    }
                }
            }
        }
        out.extend(&chars[i..end]);
        i = end;
    }
    out
}

/// Write `chars[from..vs]`, then the mask in place of the value `vs..ve`.
/// Returns where to carry on, or `None` when there is nothing to hide.
fn mask_value(
    chars: &[char],
    vs: usize,
    ve: usize,
    out: &mut String,
    from: usize,
) -> Option<usize> {
    if ve <= vs {
        return None;
    }
    let value: String = chars[vs..ve].iter().collect();
    if is_reference(&value) {
        return None;
    }
    let scheme = value.to_ascii_lowercase();
    let quoted = vs > 0 && (chars[vs - 1] == '"' || chars[vs - 1] == '\'');
    if !quoted && matches!(scheme.as_str(), "bearer" | "basic" | "token") {
        // `Authorization: Bearer abc`: keep the scheme, hide what follows.
        let mut t = ve;
        while t < chars.len() && chars[t] == ' ' {
            t += 1;
        }
        let mut te = t;
        while te < chars.len() && !ends_bare_value(chars[te]) {
            te += 1;
        }
        if te > t {
            out.extend(&chars[from..t]);
            out.push_str(MASK);
            return Some(te);
        }
        return None;
    }
    // A quoted value with a scheme inside: `"Bearer abc"`.
    if let Some(space) = value.find(' ') {
        let word = value[..space].to_ascii_lowercase();
        if matches!(word.as_str(), "bearer" | "basic" | "token") {
            out.extend(&chars[from..vs]);
            out.push_str(&value[..=space]);
            out.push_str(MASK);
            return Some(ve);
        }
    }
    out.extend(&chars[from..vs]);
    out.push_str(MASK);
    Some(ve)
}

/// The passes that need no knowledge of keys: URL passwords and token shapes.
fn finish(line: &str) -> String {
    tokens(&url_credentials(line))
}

fn url_credentials(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(at) = rest.find("://") {
        let (head, tail) = rest.split_at(at + 3);
        out.push_str(head);
        let end = tail
            .find(|c: char| {
                c == '/' || c == '?' || c == '#' || c == '"' || c == '\'' || c.is_whitespace()
            })
            .unwrap_or(tail.len());
        let authority = &tail[..end];
        match authority.rfind('@') {
            Some(at) => {
                let userinfo = &authority[..at];
                match userinfo.find(':') {
                    Some(colon) if colon + 1 < userinfo.len() => {
                        out.push_str(&userinfo[..=colon]);
                        out.push_str(MASK);
                    }
                    _ if userinfo.chars().count() >= 16 => out.push_str(MASK),
                    _ => out.push_str(userinfo),
                }
                out.push_str(&authority[at..]);
            }
            None => out.push_str(authority),
        }
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '+'
}

fn tokens(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < chars.len() {
        if !is_token_char(chars[i]) {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        let mut end = i;
        while end < chars.len() && is_token_char(chars[end]) {
            end += 1;
        }
        // Base64 padding belongs to the token.
        while end < chars.len() && chars[end] == '=' {
            if chars.get(end + 1).is_some_and(|c| is_token_char(*c)) {
                break;
            }
            end += 1;
        }
        let run: String = chars[i..end].iter().collect();
        if looks_secret(&run) {
            out.push_str(MASK);
        } else {
            out.push_str(&run);
        }
        i = end;
    }
    out
}

/// Whether a run of token characters looks like a credential by its shape.
pub fn looks_secret(run: &str) -> bool {
    let core = run.trim_end_matches('=');
    if KNOWN_PREFIXES
        .iter()
        .any(|p| core.starts_with(p) && core.len() >= p.len() + 12)
    {
        return true;
    }
    if core.len() < MIN_ENTROPY_LEN || core.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
        return false;
    }
    let upper = core.chars().any(|c| c.is_ascii_uppercase());
    let lower = core.chars().any(|c| c.is_ascii_lowercase());
    let digit = core.chars().any(|c| c.is_ascii_digit());
    upper && lower && digit && entropy(core) >= MIN_ENTROPY_BITS
}

/// Shannon entropy in bits per character.
fn entropy(s: &str) -> f64 {
    let mut counts = [0u32; 128];
    let mut total = 0u32;
    for b in s.bytes().filter(u8::is_ascii) {
        counts[b as usize] += 1;
        total += 1;
    }
    if total == 0 {
        return 0.0;
    }
    let total = f64::from(total);
    counts
        .iter()
        .filter(|&&n| n > 0)
        .map(|&n| {
            let p = f64::from(n) / total;
            -p * p.log2()
        })
        .sum()
}

/// Braces opened minus braces closed, outside double-quoted strings.
fn brace_balance(line: &str) -> i64 {
    let mut depth = 0i64;
    let mut in_string = false;
    let mut escaped = false;
    for c in line.chars() {
        if in_string {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        match c {
            '"' => in_string = true,
            '{' => depth += 1,
            '}' => depth -= 1,
            _ => {}
        }
    }
    depth
}

/// Byte index of the `}` that closes a brace opened just before `rest`.
fn closing_brace(rest: &str) -> Option<usize> {
    let mut depth = 1i64;
    let mut in_string = false;
    let mut escaped = false;
    for (i, c) in rest.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        match c {
            '"' => in_string = true,
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

fn leading_spaces(line: &str) -> usize {
    line.chars().take_while(|c| *c == ' ' || *c == '\t').count()
}

#[cfg(test)]
mod tests {
    use super::*;

    const GH: &str = "ghp_0123456789abcdefghijABCDEFGHIJ0123";

    #[test]
    fn named_secrets_are_hidden_keys_stay() {
        assert_eq!(
            mask_line(r#"  "apiKey": "hunter2","#),
            format!(r#"  "apiKey": "{MASK}","#)
        );
        assert_eq!(
            mask_line("password = 'pw1'"),
            format!("password = '{MASK}'")
        );
        assert_eq!(
            mask_line("export DB_PASSWORD=pw1"),
            format!("export DB_PASSWORD={MASK}")
        );
        assert_eq!(
            mask_line("curl -H Authorization: Bearer abc.def https://x.example"),
            format!("curl -H Authorization: Bearer {MASK} https://x.example")
        );
        assert_eq!(
            mask_line(r#""Authorization": "Bearer abc""#),
            format!(r#""Authorization": "Bearer {MASK}""#)
        );
        assert_eq!(
            mask_line("tool --token abc123 --x"),
            format!("tool --token {MASK} --x")
        );
        assert_eq!(
            mask_line("tool --api-key=abc123"),
            format!("tool --api-key={MASK}")
        );
    }

    #[test]
    fn ordinary_keys_and_references_stay_readable() {
        for line in [
            r#""command": "npm run build","#,
            r#""author": "Ada","#,
            "token: ${{ secrets.NPM_TOKEN }}",
            "GITHUB_TOKEN=$GITHUB_TOKEN",
            "if [ \"$a\" == \"b\" ]; then",
            "https://example.com/install.sh",
            "\"integrity\": \"0f3a9c1b2d4e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4\"",
        ] {
            assert_eq!(mask_line(line), line, "{line}");
        }
    }

    #[test]
    fn url_passwords_and_token_shapes_are_hidden() {
        assert_eq!(
            mask_line("git clone https://bob:s3cret@host.example/r.git"),
            format!("git clone https://bob:{MASK}@host.example/r.git")
        );
        assert_eq!(mask_line(&format!("echo {GH}")), format!("echo {MASK}"));
        assert_eq!(
            mask_line("x aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC2 y"),
            format!("x {MASK} y")
        );
        assert_eq!(
            mask_line("node_modules/some-very-long-package-name-here"),
            "node_modules/some-very-long-package-name-here"
        );
    }

    #[test]
    fn env_blocks_hide_every_value() {
        let json = [
            r#"  "mcpServers": { "gh": {"#,
            r#"    "command": "npx","#,
            r#"    "env": {"#,
            r#"      "OWNER": "acme","#,
            r#"      "NESTED": { "A": "b" }"#,
            r#"    },"#,
            r#"    "args": ["-y"]"#,
        ];
        let out = mask_lines(&json);
        assert_eq!(out[1], json[1]);
        assert_eq!(out[3], format!(r#"      "OWNER": "{MASK}","#));
        assert_eq!(out[4], format!(r#"      "NESTED": {{ "A": "{MASK}" }}"#));
        assert_eq!(out[6], json[6], "the block closed");

        let inline = mask_lines(&[r#""env": {"A": "1", "B": "2"}, "x": "y""#]);
        assert_eq!(
            inline[0],
            format!(r#""env": {{"A": "{MASK}", "B": "{MASK}"}}, "x": "y""#)
        );

        let yaml = ["env:", "  REGION: eu", "", "  - NAME=v", "run: x"];
        let out = mask_lines(&yaml);
        assert_eq!(out[1], format!("  REGION: {MASK}"));
        assert_eq!(out[3], format!("  - NAME={MASK}"));
        assert_eq!(out[4], "run: x");

        let toml = [
            "[tasks.build.env]",
            "REGION = \"eu\"",
            "[tasks.x]",
            "run = \"y\"",
        ];
        let out = mask_lines(&toml);
        assert_eq!(out[1], format!("REGION = \"{MASK}\""));
        assert_eq!(out[3], toml[3]);
    }

    #[test]
    fn secret_key_names() {
        for key in [
            "GITHUB_TOKEN",
            "apiKey",
            "api-key",
            "client_secret",
            "Authorization",
            "PGPASSWORD",
            "key",
            "auth",
        ] {
            assert!(is_secret_key(key), "{key}");
        }
        for key in ["author", "command", "keybindings", "monkey", "args", "url"] {
            assert!(!is_secret_key(key), "{key}");
        }
    }
}
