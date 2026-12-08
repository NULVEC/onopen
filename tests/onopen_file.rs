//! The `.onopen` file: the document, its masking, the seal and the test vector
//! the web viewer has to open byte for byte the same way.
//!
//! `tests/fixtures/onopen-vector/` holds `report.onopen`, `key.txt` (the file
//! key, as `onopen key` prints it) and `plaintext.txt` (what opening it must
//! give). Regenerate with `ONOPEN_WRITE_VECTOR=1 cargo test --test
//! onopen_file` only when the format itself changes.

use onopen::onopen_file::{self, Document, MAGIC};
use onopen::report::Report;
use onopen::seal::{self, FileKey, MasterSecret, OpenError};
use onopen::{ScanOptions, scan};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn document_of(root: &Path) -> Document {
    let mut unit = scan(root, &ScanOptions::default()).unwrap();
    let projects = std::mem::take(&mut unit.projects);
    let report = Report::build(root.display().to_string(), unit);
    Document::build(&report, root, &projects, "2026-12-06T04:05:06Z".into())
}

fn temp_repo(files: &[(&str, &str)]) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "onopen-file-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    for (path, body) in files {
        let path = dir.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }
    dir
}

#[test]
fn document_carries_excerpts_and_no_absolute_path() {
    let root = fixture("trapped");
    let doc = document_of(&root);
    assert_eq!(doc.root, "trapped");
    assert_eq!(doc.format, onopen_file::FORMAT_VERSION);
    assert!(!doc.findings.is_empty());
    assert_eq!(doc.sections[0].id, "editor");
    let counted: usize = doc
        .sections
        .iter()
        .map(|s| s.immediate + s.deferred + s.note)
        .sum();
    assert_eq!(counted, doc.findings.len());

    for f in &doc.findings {
        let Some(line) = f.line else { continue };
        assert!(
            f.excerpt.iter().any(|l| l.line == line),
            "{} {}:{line} has no excerpt",
            f.rule,
            f.file
        );
        assert!(f.excerpt.len() <= 5);
    }

    let plain = doc.to_plaintext();
    assert!(plain.starts_with(&format!("{MAGIC}\n")));
    let absolute = root.canonicalize().unwrap();
    for form in [
        root.display().to_string(),
        absolute.display().to_string(),
        absolute.display().to_string().replace('\\', "/"),
        absolute.display().to_string().replace('\\', "\\\\"),
    ] {
        assert!(!plain.contains(&form), "absolute path {form} leaked");
    }
    assert_eq!(Document::from_plaintext(&plain).unwrap(), doc);
    assert_eq!(doc.default_file_name(), "trapped-2026-12-06.onopen");
}

#[test]
fn secrets_in_excerpts_are_masked() {
    let token = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
    let mcp = format!(
        r#"{{
  "mcpServers": {{
    "gh": {{
      "command": "npx",
      "args": ["-y", "some-server"],
      "env": {{
        "GITHUB_TOKEN": "{token}",
        "REGION": "eu-west-1"
      }}
    }}
  }}
}}
"#
    );
    let root = temp_repo(&[(".mcp.json", &mcp)]);
    let doc = document_of(&root);
    let plain = doc.to_plaintext();
    assert!(
        doc.findings.iter().any(|f| !f.excerpt.is_empty()),
        "{plain}"
    );
    assert!(!plain.contains(token), "token leaked");
    assert!(!plain.contains("eu-west-1"), "env value leaked");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn sealed_document_round_trips_and_refuses_changes() {
    let doc = document_of(&fixture("trapped"));
    let master = MasterSecret::generate().unwrap();
    let file = onopen_file::seal_document(&doc, &master).unwrap();
    assert!(!file.contains("vscode/"), "nothing readable in the body");
    assert_eq!(
        onopen_file::open_document_with_master(&file, &master).unwrap(),
        doc
    );

    let header = seal::header_of(&file).unwrap();
    let key = FileKey::parse(&master.file_key(&header.file_id).to_text()).unwrap();
    assert_eq!(onopen_file::open_document(&file, &key).unwrap(), doc);

    // One symbol of the body changed.
    let mut lines: Vec<String> = file.lines().map(str::to_string).collect();
    let last = lines.len() - 1;
    let mut symbols: Vec<char> = lines[last].chars().collect();
    symbols[0] = if symbols[0] == seal::ALPHABET[5] {
        seal::ALPHABET[6]
    } else {
        seal::ALPHABET[5]
    };
    lines[last] = symbols.into_iter().collect();
    let err = onopen_file::open_document(&lines.join("\n"), &key).unwrap_err();
    assert_eq!(err.downcast_ref::<OpenError>(), Some(&OpenError::Altered));

    let err = onopen_file::open_document(&file, &FileKey([0u8; 32])).unwrap_err();
    assert_eq!(err.downcast_ref::<OpenError>(), Some(&OpenError::WrongKey));
}

#[test]
fn test_vector_opens_with_its_key() {
    let dir = fixture("onopen-vector");
    let key_file = FileKey([0x42; 32]);
    let file_id = [0x11; 16];
    let nonce = [0x22; 24];

    if std::env::var_os("ONOPEN_WRITE_VECTOR").is_some() {
        let plain = document_of(&fixture("trapped")).to_plaintext();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("plaintext.txt"), &plain).unwrap();
        std::fs::write(dir.join("key.txt"), format!("{}\n", key_file.to_text())).unwrap();
        std::fs::write(
            dir.join("report.onopen"),
            seal::seal_with(&plain, &key_file, file_id, nonce),
        )
        .unwrap();
    }

    let plain = std::fs::read_to_string(dir.join("plaintext.txt")).unwrap();
    let key = FileKey::parse(&std::fs::read_to_string(dir.join("key.txt")).unwrap()).unwrap();
    assert!(key == key_file);
    let file = std::fs::read_to_string(dir.join("report.onopen")).unwrap();

    assert_eq!(seal::open_with_key(&file, &key).unwrap(), plain);
    assert_eq!(
        seal::seal_with(&plain, &key, file_id, nonce),
        file,
        "sealing is deterministic given key, id and nonce"
    );
    Document::from_plaintext(&plain).expect("the vector's plaintext is a document");
}

#[test]
fn schema_names_every_field_the_document_writes() {
    let schema: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/schema/onopen-report-v1.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let doc = serde_json::to_value(document_of(&fixture("trapped"))).unwrap();
    let check = |value: &serde_json::Value, schema: &serde_json::Value, at: &str| {
        let props = schema["properties"].as_object().unwrap();
        for key in value.as_object().unwrap().keys() {
            assert!(
                props.contains_key(key),
                "{at}.{key} missing from the schema"
            );
        }
        for req in schema["required"].as_array().unwrap() {
            assert!(
                value.get(req.as_str().unwrap()).is_some(),
                "{at}.{req} required but not written"
            );
        }
    };
    check(&doc, &schema, "document");
    check(&doc["summary"], &schema["properties"]["summary"], "summary");
    let finding = &schema["properties"]["findings"]["items"];
    for f in doc["findings"].as_array().unwrap() {
        check(f, finding, "finding");
    }
    for s in doc["sections"].as_array().unwrap() {
        check(s, &schema["properties"]["sections"]["items"], "section");
    }
}
