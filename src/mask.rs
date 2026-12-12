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
//! - **Values on the next line**: `"--token",` in a list of arguments, a JSON
//!   key alone on its line, a YAML `password: |` block, and private keys in
//!   PEM form from `BEGIN` to `END`.
//! - **`-u user:password`** as curl takes it.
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
    let mut carry = Carry::None;
    let mut out = Vec::with_capacity(lines.len());
    for line in lines {
        let raw = line.as_ref();
        let blank = raw.trim().is_empty();
        let mut rewritten = None;
        match carry {
            Carry::Pem if raw.contains(PEM_END) => {
                out.push(finish(&pairs(raw, false)));
                carry = Carry::None;
                continue;
            }
            Carry::Pem => {
                out.push(MASK.to_string());
                continue;
            }
            Carry::Literal(_) | Carry::Value if blank => {
                out.push(raw.to_string());
                continue;
            }
            Carry::Literal(indent) if leading_spaces(raw) > indent => {
                let spaces: String = raw.chars().take(leading_spaces(raw)).collect();
                out.push(format!("{spaces}{MASK}"));
                continue;
            }
            Carry::Value => rewritten = mask_carried_value(raw),
            _ => {}
        }
        let in_env = matches!(block, Block::Yaml(indent) if leading_spaces(raw) > indent);
        carry = carries(raw, in_env);
        let line = rewritten.as_deref().unwrap_or(raw);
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

/// What a line says about the lines after it, beyond environment blocks.
#[derive(Clone, Copy)]
enum Carry {
    None,
    /// The next line with text on it starts with a secret value.
    Value,
    /// Every deeper line is the text of a YAML `key: |` whose value is secret.
    Literal(usize),
    /// Inside a private key, until its `END` line.
    Pem,
}

const PEM_BEGIN: &str = "PRIVATE KEY-----";
const PEM_END: &str = "-----END";

fn carries(line: &str, in_env: bool) -> Carry {
    if let Some(at) = line.find(PEM_BEGIN) {
        if line[..at].contains("BEGIN") && !line[at..].contains(PEM_END) {
            return Carry::Pem;
        }
    }
    let quote = |c: char| c == '"' || c == '\'';
    let mut text = line.trim();
    while let Some(rest) = text.strip_prefix("- ") {
        text = rest.trim_start();
    }

    // `password: |`, also with `>` and the indicators `-`, `+` and a digit.
    if let Some((key, value)) = text.rsplit_once(':') {
        let key = key.trim().trim_matches(quote);
        let mut marks = value.trim().chars();
        if matches!(marks.next(), Some('|' | '>'))
            && marks.all(|c| c == '-' || c == '+' || c.is_ascii_digit())
            && (in_env || is_env_name(key) || is_secret_key(key))
        {
            return Carry::Literal(leading_spaces(line));
        }
        // `"password":` with its value on the next line.
        if value.is_empty() && text[..text.len() - 1].trim_end().ends_with(quote) {
            return match key.rsplit(quote).next() {
                Some(key) if is_secret_key(key) => Carry::Value,
                _ => Carry::None,
            };
        }
    }

    // `"--token",` or `- --token` or `--token \`, alone or last on its line.
    let last = text
        .trim_end_matches(|c: char| c == ',' || c == '\\' || c.is_whitespace())
        .trim_end_matches(quote);
    let word = last
        .rsplit(|c: char| quote(c) || c.is_whitespace())
        .next()
        .unwrap_or_default();
    if word.starts_with('-') && word.chars().all(is_ident) && is_secret_key(word) {
        return Carry::Value;
    }
    Carry::None
}

/// Hide the value a line starts with, which the line before announced. `None`
/// when there is none: another flag, a bracket, a comment or a reference.
fn mask_carried_value(line: &str) -> Option<String> {
    let chars: Vec<char> = line.chars().collect();
    let mut v = leading_spaces(line);
    while chars.get(v) == Some(&'-') && chars.get(v + 1) == Some(&' ') {
        v += 2;
    }
    let first = *chars.get(v)?;
    if matches!(first, '[' | ']' | '{' | '}' | ',' | '#' | '/') {
        return None;
    }
    let (start, mut end) = value_span(&chars, v)?;
    if start == v {
        // Not quoted: the value is the rest of the line.
        end = chars.len();
    }
    let value: String = chars[start..end].iter().collect();
    if value.is_empty() || value.starts_with('-') || is_reference(value.trim()) {
        return None;
    }
    let head: String = chars[..start].iter().collect();
    let tail: String = chars[end..].iter().collect();
    Some(format!("{head}{MASK}{tail}"))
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
    let mut k = after_quote(chars, end);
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

/// Past a quote at `k`, escaped (`\"`) or not; `k` itself when there is none.
fn after_quote(chars: &[char], k: usize) -> usize {
    let mut q = k;
    while chars.get(q) == Some(&'\\') {
        q += 1;
    }
    match chars.get(q) {
        Some('"' | '\'') => q + 1,
        _ => k,
    }
}

/// Where a value starting at `v` ends, and where its text starts and ends.
fn value_span(chars: &[char], v: usize) -> Option<(usize, usize)> {
    let c = *chars.get(v)?;
    if c == '\\' {
        // `\"value\"`, quoted inside a string that is quoted itself.
        let start = after_quote(chars, v);
        if start > v {
            let quote = chars[start - 1];
            let mut e = start;
            while e < chars.len() && chars[e] != quote {
                e += 1;
            }
            while e > start && chars[e - 1] == '\\' {
                e -= 1;
            }
            return Some((start, e));
        }
    }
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
    if c == '$' && chars.get(v + 1) == Some(&'{') {
        // `${NAME}` is one value: its closing brace does not end it.
        let close = chars[v..]
            .iter()
            .position(|c| *c == '}' || c.is_whitespace());
        e += close.map_or(0, |at| if chars[v + at] == '}' { at + 1 } else { at });
    }
    while e < chars.len() && !ends_bare_value(chars[e]) {
        e += 1;
    }
    Some((v, e))
}

fn ends_bare_value(c: char) -> bool {
    c.is_whitespace() || matches!(c, ',' | ';' | '}' | ')' | ']' | '"' | '\'')
}

fn is_reference(value: &str) -> bool {
    let name = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':'))
    };
    if value == MASK || value.starts_with("{{") || value.starts_with("${{") {
        return true;
    }
    if let Some(rest) = value.strip_prefix('%') {
        return rest.strip_suffix('%').is_some_and(name);
    }
    let Some(rest) = value.strip_prefix('$') else {
        return false;
    };
    // `${NAME:-default}` carries a value of its own, so it is not let by.
    rest.starts_with('(')
        || name(rest)
        || rest
            .strip_prefix('{')
            .and_then(|r| r.strip_suffix('}'))
            .is_some_and(name)
}

/// [`value_span`], unless the value opens a command substitution or a
/// template: those are references, and finding where each one ends would read
/// a line of `token=$(token=$(…` to its end once per key.
fn secret_span(chars: &[char], v: usize) -> Option<(usize, usize)> {
    let opens = |text: &str| {
        text.chars()
            .enumerate()
            .all(|(k, c)| chars.get(v + k) == Some(&c))
    };
    if opens("$(") || opens("{{") || opens("${{") {
        return None;
    }
    value_span(chars, v)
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
                if let Some((vs, ve)) = secret_span(&chars, v) {
                    if let Some(masked_to) = mask_value(&chars, vs, ve, &mut out, i) {
                        i = masked_to;
                        continue;
                    }
                }
            } else if flag && end < n {
                // `--token value`, or `"--token", "value"` in a list.
                let mut v = after_quote(&chars, end);
                let listed = v > end;
                while v < n && (chars[v] == ' ' || (listed && chars[v] == ',')) {
                    v += 1;
                }
                let first = chars.get(after_quote(&chars, v));
                if v > end && first.is_some_and(|c| *c != '-') {
                    if let Some((vs, ve)) = secret_span(&chars, v) {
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
    tokens(&url_credentials(&user_option(&private_key(line))))
}

/// A private key written on one line, or the part of it that is on this one.
fn private_key(line: &str) -> String {
    let Some(at) = line.find(PEM_BEGIN) else {
        return line.to_string();
    };
    let (head, body) = line.split_at(at + PEM_BEGIN.len());
    if !head.contains("BEGIN") {
        return line.to_string();
    }
    let end = body.find(PEM_END).unwrap_or(body.len());
    if body[..end].trim().is_empty() {
        return line.to_string();
    }
    format!("{head}{MASK}{}", &body[end..])
}

/// `-u name:password` and `--user name:password`, the way curl takes them.
/// `-u 1000:1000` is a user and group id and stays.
fn user_option(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < chars.len() {
        let free = i == 0 || chars[i - 1].is_whitespace() || matches!(chars[i - 1], '"' | '\'');
        let option = ["--user", "-u"].into_iter().find(|o| {
            free && chars[i] == '-'
                && o.chars()
                    .enumerate()
                    .all(|(k, c)| chars.get(i + k) == Some(&c))
                && chars.get(i + o.len()).is_some_and(|c| !is_ident(*c))
        });
        let Some(option) = option else {
            out.push(chars[i]);
            i += 1;
            continue;
        };
        let mut v = i + option.len();
        while v < chars.len()
            && (chars[v].is_whitespace() || matches!(chars[v], '"' | '\'' | '\\' | ',' | '='))
        {
            v += 1;
        }
        let quote = Some(chars[v - 1]).filter(|c| matches!(c, '"' | '\''));
        let mut end = v;
        while end < chars.len()
            && match quote {
                Some(q) => chars[end] != q,
                None => !ends_bare_value(chars[end]),
            }
        {
            end += 1;
        }
        out.extend(&chars[i..v]);
        i = end;
        let value: String = chars[v..end].iter().collect();
        match value.split_once(':') {
            Some((name, password))
                if !password.is_empty()
                    && !is_reference(password)
                    && !password.chars().all(|c| c.is_ascii_digit()) =>
            {
                out.push_str(name);
                out.push(':');
                out.push_str(MASK);
            }
            _ => out.push_str(&value),
        }
    }
    out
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

    /// Red team 1.1: shapes a repository uses that the first version let by.
    #[test]
    fn secrets_in_awkward_shapes_are_hidden() {
        // A password may start with the characters of a reference.
        for line in [
            r#""password": "$hunter2!pw""#,
            "password: %hunter2pw",
            "DB_PASSWORD=${DB_PASSWORD:-hunter2}",
            // JSON or shell quoting inside a string.
            r#""run": "echo {\"password\": \"hunter2\", \"x\": 1}""#,
            r#""run": "PASSWORD=\"hunter2 pw\" ./go""#,
            // A flag and its value as separate arguments.
            r#""args": ["--token", "hunter2"],"#,
            "args = ['--api-key', 'hunter2']",
            // curl and friends.
            "curl -u bob:hunter2 https://x.example",
            "curl --user 'bob:hunter2' https://x.example",
            "-----BEGIN PRIVATE KEY-----hunter2/ab+cd-----END PRIVATE KEY-----",
        ] {
            let masked = mask_line(line);
            assert!(!masked.contains("hunter2"), "{line} -> {masked}");
            assert!(masked.contains(MASK), "{line} -> {masked}");
        }
        for line in [
            "docker run -u 1000:1000 image",
            r#""args": ["--token", "$TOKEN"],"#,
            "token: ${env:TOKEN}",
            "token = ${TOKEN}",
            "TOKEN=%TOKEN%",
            "token: $(cat /run/secret)",
            r#""args": ["--token", "--verbose"],"#,
        ] {
            assert_eq!(mask_line(line), line, "{line}");
        }
    }

    #[test]
    fn secrets_on_the_line_after_their_key_are_hidden() {
        let cases: [&[&str]; 6] = [
            &[r#"  "args": ["#, r#"    "--api-key","#, r#"    "hunter2","#],
            &["args:", "  - --token", "  - hunter2"],
            &[r#"  "password":"#, r#"    "hunter2","#],
            &["password: |", "  hunter2", "  and hunter2 again"],
            &["env:", "  CERT: |", "    hunter2 line", "  B: hunter2"],
            &[
                "-----BEGIN OPENSSH PRIVATE KEY-----",
                "hunter2/abc",
                "hunter2==",
                "-----END OPENSSH PRIVATE KEY-----",
            ],
        ];
        for lines in cases {
            let out = mask_lines(lines).join("\n");
            assert!(!out.contains("hunter2"), "{lines:?} -> {out}");
        }
        // What follows is readable again.
        let lines = [
            "password: |",
            "  hunter2",
            "",
            "run: x",
            "args:",
            "  - --token",
            "  - --v",
        ];
        let out = mask_lines(&lines);
        assert_eq!(&out[2..], &lines[2..]);
        let pem = [
            "-----BEGIN RSA PRIVATE KEY-----",
            "ab",
            "-----END RSA PRIVATE KEY-----",
            "run: x",
        ];
        assert_eq!(mask_lines(&pem)[3], "run: x");
    }

    /// Every command of a scan goes through here, so a line must cost what it
    /// is long: `token=$(` repeated was read to its end once per key.
    #[test]
    fn a_long_hostile_line_takes_linear_time() {
        let started = std::time::Instant::now();
        for piece in [
            "token=$(",
            "token=${{",
            "token=\"$(",
            "token=$a:",
            "token=bearer ",
            "--token,",
            "--token ",
            "-u ",
            "-u a:",
            "://a:b",
            "\\\"token\\\":",
            "env:{",
            "BEGIN PRIVATE KEY-----",
        ] {
            mask_line(&piece.repeat(200_000 / piece.len()));
            mask_lines(&[piece.repeat(200_000 / piece.len())]);
        }
        let took = started.elapsed();
        assert!(took.as_secs() < 30, "{took:?}");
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
