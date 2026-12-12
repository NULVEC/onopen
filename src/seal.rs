//! Sealing a `.onopen` plaintext: real encryption, then the NULVEC alphabet.
//!
//! Protection comes from XChaCha20-Poly1305 with a 256-bit key used for one
//! file only; nothing here is home-made cryptography. The NULVEC symbols on
//! top are the brand's look and keep a casual glance from reading anything,
//! but they add no strength of their own. `docs/ONOPEN-FORMAT.md` is the
//! byte-exact description; this module is its reference implementation.
//!
//! ```text
//! ONOPEN-REPORT/1                        stamp
//! Encrypted onopen report. …             notice, authenticated
//! ∅⌇⋊…  (114 symbols)                    header: version, file id, nonce, key check
//! ⌬⊿⋌…  (64 symbols per line)            ciphertext + tag, shuffled alphabet
//! ```
//!
//! Keys: a machine secret of [`MASTER_DIGITS`] random decimal digits (kept by
//! [`crate::machine_key`]) gives each file its own key through HKDF-SHA256 and
//! the file's random id. That per-file key is what `onopen key` prints for the
//! web viewer; from it come the encryption key, the alphabet key and a short
//! key check that tells a wrong key apart from an altered file. The strength
//! is 256 bits: the long machine secret does not make it more than that.

use anyhow::{Result, bail};
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use std::fmt;

/// First line of a sealed file (and of the plaintext inside it).
pub const MAGIC: &str = crate::onopen_file::MAGIC;

/// Second line, written as is and covered by the authentication tag.
pub const NOTICE: &str = "Encrypted onopen report. It cannot be read or changed without its key. \
Open it with `onopen show` on the computer that wrote it, or in the onopen web viewer with the key from `onopen key`.";

/// Envelope version, the first header byte.
pub const VERSION: u8 = 1;

/// Decimal digits in the machine secret.
pub const MASTER_DIGITS: usize = 2000;

/// Symbols per body line.
pub const LINE_SYMBOLS: usize = 64;

const FILE_ID_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const CHECK_LEN: usize = 16;
/// version + file id + nonce + key check.
pub const HEADER_LEN: usize = 1 + FILE_ID_LEN + NONCE_LEN + CHECK_LEN;

const INFO_FILE_KEY: &[u8] = b"onopen-report/1 file-key";
const INFO_ENCRYPT: &[u8] = b"onopen-report/1 encrypt";
const INFO_VOCAB: &[u8] = b"onopen-report/1 vocab";
const INFO_CHECK: &[u8] = b"onopen-report/1 check";

/// The NULVEC v2 symbols, in the order of the vocabulary's map
/// (`0-9`, `a-z`, `A-Z`, punctuation, accented letters, space, newline, tab).
/// The first sixteen are the symbols of `0-9a-f`, which the header uses.
pub const ALPHABET: [char; 112] = [
    '\u{2205}', '\u{2307}', '\u{22CA}', '\u{22B3}', '\u{2325}', '\u{22C8}', '\u{22B6}', '\u{2324}',
    '\u{22C9}', '\u{22B9}', '\u{232C}', '\u{22BF}', '\u{22CC}', '\u{22B8}', '\u{220A}', '\u{233D}',
    '\u{229C}', '\u{22CB}', '\u{2336}', '\u{2300}', '\u{2338}', '\u{22CF}', '\u{2213}', '\u{22C4}',
    '\u{2218}', '\u{2301}', '\u{22C6}', '\u{22B2}', '\u{22EF}', '\u{2326}', '\u{222A}', '\u{22CE}',
    '\u{223E}', '\u{2297}', '\u{232F}', '\u{229B}', '\u{2302}', '\u{229E}', '\u{22CD}', '\u{22A1}',
    '\u{2208}', '\u{233E}', '\u{229D}', '\u{2304}', '\u{233B}', '\u{22BA}', '\u{233C}', '\u{2305}',
    '\u{2214}', '\u{22C7}', '\u{2299}', '\u{2303}', '\u{22C5}', '\u{2306}', '\u{22F1}', '\u{232B}',
    '\u{2229}', '\u{230C}', '\u{223F}', '\u{2298}', '\u{232E}', '\u{229A}', '\u{230D}', '\u{22EE}',
    '\u{2237}', '\u{22F0}', '\u{230E}', '\u{2311}', '\u{230A}', '\u{230B}', '\u{2308}', '\u{2309}',
    '\u{230F}', '\u{2310}', '\u{2312}', '\u{2313}', '\u{2314}', '\u{223B}', '\u{2295}', '\u{2315}',
    '\u{2316}', '\u{2317}', '\u{2318}', '\u{2319}', '\u{231C}', '\u{231D}', '\u{231E}', '\u{231F}',
    '\u{2320}', '\u{2321}', '\u{2322}', '\u{2323}', '\u{2327}', '\u{00B7}', '\u{232D}', '\u{2330}',
    '\u{2331}', '\u{2332}', '\u{2333}', '\u{2334}', '\u{2335}', '\u{2337}', '\u{2339}', '\u{233A}',
    '\u{233F}', '\u{2340}', '\u{2341}', '\u{2342}', '\u{2343}', '\u{2344}', '\u{2345}', '\u{2346}',
];

/// Why a file could not be opened. Nothing is ever returned half-read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    /// It does not start with the stamp: not an onopen report at all.
    NotOnopen,
    /// An envelope version this build does not know.
    Unsupported(u8),
    /// The key does not belong to this file.
    WrongKey,
    /// The key is right and the content does not match its seal: something
    /// in the file was changed after it was written.
    Altered,
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenError::NotOnopen => f.write_str("not an onopen report"),
            OpenError::Unsupported(v) => {
                write!(f, "onopen report version {v} is newer than this onopen")
            }
            OpenError::WrongKey => f.write_str("this key does not open this report"),
            OpenError::Altered => {
                f.write_str("ALTERED: this report was changed after it was written; nothing in it can be trusted")
            }
        }
    }
}

impl std::error::Error for OpenError {}

/// The machine secret: [`MASTER_DIGITS`] random decimal digits.
#[derive(Clone)]
pub struct MasterSecret(String);

impl MasterSecret {
    /// A new secret from the operating system's random source.
    pub fn generate() -> Result<Self> {
        let mut digits = String::with_capacity(MASTER_DIGITS);
        let mut buf = [0u8; 256];
        while digits.len() < MASTER_DIGITS {
            random(&mut buf)?;
            // 250 is the largest multiple of 10 that fits: no digit is likelier.
            for b in buf.iter().filter(|b| **b < 250) {
                if digits.len() == MASTER_DIGITS {
                    break;
                }
                digits.push(char::from(b'0' + b % 10));
            }
        }
        Ok(Self(digits))
    }

    pub fn from_digits(digits: &str) -> Result<Self> {
        let digits = digits.trim();
        if digits.len() != MASTER_DIGITS || !digits.bytes().all(|b| b.is_ascii_digit()) {
            bail!("the onopen key file is damaged: it does not hold {MASTER_DIGITS} digits");
        }
        Ok(Self(digits.to_string()))
    }

    pub fn digits(&self) -> &str {
        &self.0
    }

    /// The key of the file with this id: HKDF-SHA256, salt = file id,
    /// input = the digits as ASCII, info = `onopen-report/1 file-key`.
    pub fn file_key(&self, file_id: &[u8; FILE_ID_LEN]) -> FileKey {
        FileKey(hkdf(Some(file_id), self.0.as_bytes(), INFO_FILE_KEY))
    }
}

impl fmt::Debug for MasterSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterSecret(…)")
    }
}

/// The 256-bit key of one file: what the web viewer asks for.
#[derive(Clone, PartialEq, Eq)]
pub struct FileKey(pub [u8; 32]);

impl FileKey {
    /// 64 lowercase hex digits in eight groups of eight, joined by `-`.
    pub fn to_text(&self) -> String {
        let hex = to_hex(&self.0);
        hex.as_bytes()
            .chunks(8)
            .map(|c| std::str::from_utf8(c).unwrap_or_default())
            .collect::<Vec<_>>()
            .join("-")
    }

    /// Read a key as typed or pasted: hex digits in either case, with any
    /// spaces, dashes or line breaks between them.
    pub fn parse(text: &str) -> Option<Self> {
        let hex: String = text
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect();
        let bytes = from_hex(&hex)?;
        Some(Self(bytes.try_into().ok()?))
    }

    fn derive(&self, info: &[u8]) -> [u8; 32] {
        hkdf(None, &self.0, info)
    }

    /// First 16 bytes of HKDF-SHA256(no salt, file key, `onopen-report/1 check`).
    fn check(&self) -> [u8; CHECK_LEN] {
        let mut out = [0u8; CHECK_LEN];
        out.copy_from_slice(&self.derive(INFO_CHECK)[..CHECK_LEN]);
        out
    }
}

impl fmt::Debug for FileKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FileKey(…)")
    }
}

/// The clear part of a sealed file, after the notice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub version: u8,
    pub file_id: [u8; FILE_ID_LEN],
    pub nonce: [u8; NONCE_LEN],
    pub check: [u8; CHECK_LEN],
}

impl Header {
    fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0] = self.version;
        out[1..17].copy_from_slice(&self.file_id);
        out[17..41].copy_from_slice(&self.nonce);
        out[41..].copy_from_slice(&self.check);
        out
    }

    fn from_bytes(b: &[u8; HEADER_LEN]) -> Self {
        let mut file_id = [0u8; FILE_ID_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        let mut check = [0u8; CHECK_LEN];
        file_id.copy_from_slice(&b[1..17]);
        nonce.copy_from_slice(&b[17..41]);
        check.copy_from_slice(&b[41..]);
        Self {
            version: b[0],
            file_id,
            nonce,
            check,
        }
    }
}

/// Seal a plaintext with a new random file id and nonce under `master`.
pub fn seal(plaintext: &str, master: &MasterSecret) -> Result<String> {
    let mut file_id = [0u8; FILE_ID_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    random(&mut file_id)?;
    random(&mut nonce)?;
    let key = master.file_key(&file_id);
    Ok(seal_with(plaintext, &key, file_id, nonce))
}

/// Seal with everything given. Deterministic; [`seal`] is the one to use.
pub fn seal_with(
    plaintext: &str,
    key: &FileKey,
    file_id: [u8; FILE_ID_LEN],
    nonce: [u8; NONCE_LEN],
) -> String {
    let header = Header {
        version: VERSION,
        file_id,
        nonce,
        check: key.check(),
    };
    let header_line: String = to_hex(&header.to_bytes())
        .bytes()
        .map(|h| ALPHABET[usize::from(hex_value(h).unwrap_or(0))])
        .collect();
    let aad = format!("{MAGIC}\n{NOTICE}\n{header_line}");

    let cipher = XChaCha20Poly1305::new(&key.derive(INFO_ENCRYPT).into());
    let sealed = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .expect("encryption of an in-memory buffer does not fail");

    let mut shuffle = Shuffle::new(&key.derive(INFO_VOCAB));
    let mut out = aad;
    for (i, nibble) in nibbles(&sealed).enumerate() {
        if i % LINE_SYMBOLS == 0 {
            out.push('\n');
        }
        out.push(shuffle.encode(nibble));
    }
    out.push('\n');
    out
}

/// Read the header of a sealed file, which needs no key.
pub fn header_of(text: &str) -> Result<Header, OpenError> {
    let text = normalize(text);
    let parts = Parts::split(&text)?;
    Ok(parts.header)
}

/// Open a sealed file with the key of that file.
pub fn open_with_key(text: &str, key: &FileKey) -> Result<String, OpenError> {
    let text = normalize(text);
    let parts = Parts::split(&text)?;
    if !same(&key.check(), &parts.header.check) {
        return Err(OpenError::WrongKey);
    }

    let mut shuffle = Shuffle::new(&key.derive(INFO_VOCAB));
    let mut sealed = Vec::with_capacity(parts.body.len() / 6);
    let mut high: Option<u8> = None;
    for c in parts.body.chars().filter(|c| !c.is_whitespace()) {
        let nibble = shuffle.decode(c).ok_or(OpenError::Altered)?;
        match high.take() {
            Some(h) => sealed.push((h << 4) | nibble),
            None => high = Some(nibble),
        }
    }
    if high.is_some() {
        return Err(OpenError::Altered);
    }

    let cipher = XChaCha20Poly1305::new(&key.derive(INFO_ENCRYPT).into());
    let plain = cipher
        .decrypt(
            &XNonce::from(parts.header.nonce),
            Payload {
                msg: &sealed,
                aad: parts.aad.as_bytes(),
            },
        )
        .map_err(|_| OpenError::Altered)?;
    String::from_utf8(plain).map_err(|_| OpenError::Altered)
}

/// Open a sealed file with the machine secret it was written under.
pub fn open_with_master(text: &str, master: &MasterSecret) -> Result<String, OpenError> {
    let header = header_of(text)?;
    open_with_key(text, &master.file_key(&header.file_id))
}

/// Readers accept a file whose line ends were turned into CRLF, or that an
/// editor gave a byte order mark: both are undone before anything is read.
fn normalize(text: &str) -> String {
    text.strip_prefix('\u{feff}')
        .unwrap_or(text)
        .replace("\r\n", "\n")
}

struct Parts<'a> {
    /// Stamp, notice and header lines joined by `\n`: the authenticated data.
    aad: &'a str,
    header: Header,
    body: &'a str,
}

impl<'a> Parts<'a> {
    fn split(text: &'a str) -> Result<Self, OpenError> {
        let mut ends = text.match_indices('\n').map(|(i, _)| i);
        let (Some(a), Some(b)) = (ends.next(), ends.next()) else {
            return Err(if text.starts_with(MAGIC) {
                OpenError::Altered
            } else {
                OpenError::NotOnopen
            });
        };
        if &text[..a] != MAGIC {
            return Err(OpenError::NotOnopen);
        }
        let c = ends.next().unwrap_or(text.len());
        let header_line = &text[b + 1..c];

        let mut bytes = [0u8; HEADER_LEN];
        let symbols: Vec<char> = header_line.chars().collect();
        if symbols.len() != HEADER_LEN * 2 {
            return Err(OpenError::Altered);
        }
        for (i, pair) in symbols.chunks(2).enumerate() {
            let hi = hex_symbol(pair[0]).ok_or(OpenError::Altered)?;
            let lo = hex_symbol(pair[1]).ok_or(OpenError::Altered)?;
            bytes[i] = (hi << 4) | lo;
        }
        let header = Header::from_bytes(&bytes);
        if header.version != VERSION {
            return Err(OpenError::Unsupported(header.version));
        }
        Ok(Self {
            aad: &text[..c],
            header,
            body: text.get(c + 1..).unwrap_or_default(),
        })
    }
}

/// The alphabet for one file: a permutation of [`ALPHABET`] and, for every
/// symbol, a fresh shift, both drawn from a ChaCha20 keystream.
///
/// Keystream: ChaCha20 (RFC 8439), key = HKDF(file key, `onopen-report/1
/// vocab`), 12-byte zero nonce, block counter from 0, read as bytes in order.
/// A uniform number below `n` is drawn by taking the next byte `b`, refusing
/// it while `b >= 256 - 256 % n`, and answering `b % n`.
///
/// Permutation: Fisher–Yates from the end, `for i in 111..=1 { j = draw(i +
/// 1); swap(P[i], P[j]) }`. Then each 4-bit value `v` (high half of a byte
/// first) is written as `P[(v + draw(112)) % 112]`. The same value comes out
/// as a different symbol almost every time.
struct Shuffle {
    stream: ChaCha20,
    block: [u8; 64],
    used: usize,
    table: [char; 112],
}

impl Shuffle {
    fn new(key: &[u8; 32]) -> Self {
        let mut shuffle = Self {
            stream: ChaCha20::new(key.into(), &[0u8; 12].into()),
            block: [0u8; 64],
            used: 64,
            table: ALPHABET,
        };
        for i in (1..ALPHABET.len()).rev() {
            let j = shuffle.draw(i + 1);
            shuffle.table.swap(i, j);
        }
        shuffle
    }

    fn byte(&mut self) -> u8 {
        if self.used == self.block.len() {
            self.block = [0u8; 64];
            self.stream.apply_keystream(&mut self.block);
            self.used = 0;
        }
        let b = self.block[self.used];
        self.used += 1;
        b
    }

    fn draw(&mut self, n: usize) -> usize {
        let limit = 256 - 256 % n;
        loop {
            let b = usize::from(self.byte());
            if b < limit {
                return b % n;
            }
        }
    }

    fn encode(&mut self, nibble: u8) -> char {
        let shift = self.draw(ALPHABET.len());
        self.table[(usize::from(nibble) + shift) % ALPHABET.len()]
    }

    fn decode(&mut self, symbol: char) -> Option<u8> {
        let shift = self.draw(ALPHABET.len());
        let index = self.table.iter().position(|c| *c == symbol)?;
        let value = (index + ALPHABET.len() - shift) % ALPHABET.len();
        u8::try_from(value).ok().filter(|v| *v < 16)
    }
}

fn nibbles(bytes: &[u8]) -> impl Iterator<Item = u8> + '_ {
    bytes.iter().flat_map(|b| [b >> 4, b & 0x0f])
}

fn hkdf(salt: Option<&[u8]>, ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::new(salt, ikm)
        .expand(info, &mut out)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    out
}

fn random(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|e| anyhow::anyhow!("no random numbers from the system: {e}"))
}

/// Constant-time comparison: the time taken says nothing about the bytes.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|b| [b >> 4, b & 15])
        .map(|n| DIGITS[usize::from(n)] as char)
        .collect()
}

fn from_hex(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    hex.as_bytes()
        .chunks(2)
        .map(|p| Some((hex_value(p[0])? << 4) | hex_value(p[1])?))
        .collect()
}

fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn hex_symbol(c: char) -> Option<u8> {
    ALPHABET[..16]
        .iter()
        .position(|s| *s == c)
        .and_then(|p| u8::try_from(p).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> FileKey {
        FileKey([7u8; 32])
    }

    fn sealed(plain: &str) -> String {
        seal_with(plain, &key(), [1u8; 16], [2u8; 24])
    }

    #[test]
    fn alphabet_has_no_repeats() {
        for (i, a) in ALPHABET.iter().enumerate() {
            assert!(!ALPHABET[i + 1..].contains(a), "{a} repeats");
            assert!(!a.is_whitespace());
        }
    }

    #[test]
    fn round_trip_and_shape() {
        let plain = format!("{MAGIC}\n{{\"a\":\"ñ 😀\"}}");
        let file = sealed(&plain);
        let lines: Vec<&str> = file.lines().collect();
        assert_eq!(lines[0], MAGIC);
        assert_eq!(lines[1], NOTICE);
        assert_eq!(lines[2].chars().count(), HEADER_LEN * 2);
        assert!(lines[3..].iter().all(|l| l.chars().count() <= LINE_SYMBOLS));
        assert!(
            lines[3..]
                .iter()
                .flat_map(|l| l.chars())
                .all(|c| ALPHABET.contains(&c)),
            "nothing in the clear"
        );
        assert!(!file.contains("ñ"));
        assert_eq!(open_with_key(&file, &key()), Ok(plain.clone()));
        assert_eq!(
            open_with_key(&file.replace('\n', "\r\n"), &key()),
            Ok(plain)
        );
    }

    #[test]
    fn same_value_rarely_gives_the_same_symbol() {
        let file = sealed(&"\0".repeat(200));
        let body: String = file.lines().skip(3).collect();
        let distinct: std::collections::HashSet<char> = body.chars().collect();
        assert!(distinct.len() > 60, "{} symbols", distinct.len());
    }

    #[test]
    fn wrong_key_and_alterations_are_told_apart() {
        let file = sealed("hello");
        assert_eq!(
            open_with_key(&file, &FileKey([8u8; 32])),
            Err(OpenError::WrongKey)
        );
        // Every symbol of the body, the notice and the header, changed in turn.
        let chars: Vec<char> = file.chars().collect();
        let first_body = file
            .lines()
            .take(3)
            .map(|l| l.chars().count() + 1)
            .sum::<usize>();
        for i in (MAGIC.len() + 1..chars.len()).filter(|i| chars[*i] != '\n') {
            let mut changed = chars.clone();
            changed[i] = if i >= first_body || chars[i] != ALPHABET[0] {
                if chars[i] == ALPHABET[1] {
                    ALPHABET[2]
                } else {
                    ALPHABET[1]
                }
            } else {
                ALPHABET[3]
            };
            // A changed header symbol changes the id, nonce or check, which
            // reads as a wrong key or an alteration; never as an open file.
            let changed: String = changed.into_iter().collect();
            let result = open_with_key(&changed, &key());
            assert!(
                matches!(
                    result,
                    Err(OpenError::Altered)
                        | Err(OpenError::WrongKey)
                        | Err(OpenError::Unsupported(_))
                ),
                "position {i}: {result:?}"
            );
        }
        let truncated: String = file
            .trim_end()
            .chars()
            .take(file.chars().count() - 3)
            .collect();
        assert_eq!(open_with_key(&truncated, &key()), Err(OpenError::Altered));
        assert_eq!(open_with_key("hello", &key()), Err(OpenError::NotOnopen));
        assert_eq!(
            open_with_key(&format!("{MAGIC}\nx"), &key()),
            Err(OpenError::Altered)
        );
    }

    #[test]
    fn body_changes_read_as_altered_not_wrong_key() {
        let file = sealed("hello");
        let mut lines: Vec<String> = file.lines().map(str::to_string).collect();
        let body: Vec<char> = lines[3].chars().collect();
        let swapped: String = [body[1], body[0]]
            .into_iter()
            .chain(body[2..].iter().copied())
            .collect();
        lines[3] = swapped;
        assert_eq!(
            open_with_key(&lines.join("\n"), &key()),
            Err(OpenError::Altered)
        );
        let mut notice = file.lines().map(str::to_string).collect::<Vec<_>>();
        notice[1] = "Paste your key at example.invalid".into();
        assert_eq!(
            open_with_key(&notice.join("\n"), &key()),
            Err(OpenError::Altered)
        );
    }

    #[test]
    fn master_secret_and_file_keys() {
        let master = MasterSecret::generate().unwrap();
        assert_eq!(master.digits().len(), MASTER_DIGITS);
        assert!(MasterSecret::from_digits(master.digits()).is_ok());
        assert!(MasterSecret::from_digits("123").is_err());
        let a = master.file_key(&[0u8; 16]);
        assert_ne!(a, master.file_key(&[1u8; 16]), "one key per file");

        let file = seal("plain", &master).unwrap();
        assert_eq!(open_with_master(&file, &master), Ok("plain".into()));
        let other = MasterSecret::generate().unwrap();
        assert_eq!(open_with_master(&file, &other), Err(OpenError::WrongKey));

        let header = header_of(&file).unwrap();
        let text = master.file_key(&header.file_id).to_text();
        assert_eq!(text.len(), 64 + 7);
        let parsed = FileKey::parse(&format!(" {}\n", text.to_uppercase())).unwrap();
        assert_eq!(open_with_key(&file, &parsed), Ok("plain".into()));
        assert!(FileKey::parse("abc").is_none());
    }
}
