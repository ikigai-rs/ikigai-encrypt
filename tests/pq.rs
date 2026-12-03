//! The post-quantum hybrid recipient, `mlkem768x25519` (ledger #4702), and the files every
//! older release wrote.
//!
//! The vectors in `tests/vectors/` were made ONCE, outside CI, by the commands in
//! `tests/vectors/README.md`: the age 1.3.2 Go CLI (`age-keygen -pq`, `age -R`), this
//! crate (`writes_the_crate_vectors`, ignored), and the published ikigai-encrypt 0.6.0.
//! CI has no age CLI, so the CLI's side of each interop check is the checked-in file;
//! `the_age_cli_opens_what_this_crate_seals` reruns it live when `AGE_CLI_DIR` names a
//! directory holding `age` and `age-keygen`.
//!
//! Runs in every build: the binary half under `--no-default-features`, the armored half
//! only when `armor` is on.

use std::str::FromStr;

use ikigai_encrypt::age::{
    open, open_dyn, parse_identities, parse_recipients, seal, seal_dyn, DynIdentity, DynRecipient,
    Error, ExposeSecret, Identity, Recipient, RecipientKind,
};

const CLI_KEY: &str = include_str!("vectors/cli-pq.key");
const CLI_PUB: &str = include_str!("vectors/cli-pq.pub");
const CLI_TO_PQ: &[u8] = include_bytes!("vectors/cli-to-pq.age");
const CLI_PLAINTEXT: &[u8] = b"sealed by the age 1.3.2 CLI to an mlkem768x25519 recipient\n";

const CRATE_KEY: &str = include_str!("vectors/crate-pq.key");
const CRATE_KEY_CLI_PUB: &str = include_str!("vectors/crate-pq.cli.pub");
const CRATE_TO_PQ: &[u8] = include_bytes!("vectors/crate-to-pq.age");
const CRATE_TO_PQ_CLI_OUT: &[u8] = include_bytes!("vectors/crate-to-pq.cli.out");
const CRATE_PLAINTEXT: &[u8] = b"sealed by ikigai-encrypt to an mlkem768x25519 recipient\n";

const V060_KEY: &str = include_str!("vectors/v0.6.0-x25519.key");
const V060_FILE: &[u8] = include_bytes!("vectors/v0.6.0-x25519.age");
const V060_PLAINTEXT: &[u8] =
    b"sealed by the published ikigai-encrypt 0.6.0 to an X25519 recipient\n";

/// The recipient stanza types in an age header, in order. The `…-grease` stanzas the Rust
/// age crate adds at random (to keep parsers tolerant of unknown types) are left out: they
/// are not recipients.
fn stanza_types(file: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(file);
    text.lines()
        .take_while(|l| !l.starts_with("---"))
        .filter_map(|l| l.strip_prefix("-> "))
        .map(|l| l.split(' ').next().unwrap_or_default().to_string())
        .filter(|t| !t.ends_with("-grease"))
        .collect()
}

// Step 2: a post-quantum recipient and identity parse wherever an X25519 one does.

#[test]
fn an_age1pq1_recipient_parses() {
    let recipients = parse_recipients(CLI_PUB).unwrap();
    assert_eq!(recipients.len(), 1);
    assert!(recipients[0].is_post_quantum());
    assert!(matches!(recipients[0], Recipient::Pq(_)));
    assert_eq!(recipients[0].to_string(), CLI_PUB.trim());
}

#[test]
fn a_pq_identity_file_from_age_keygen_parses() {
    let identities = parse_identities(CLI_KEY).unwrap();
    assert_eq!(identities.len(), 1);
    assert!(identities[0].is_post_quantum());
    assert_eq!(identities[0].to_public().to_string(), CLI_PUB.trim());
}

#[test]
fn one_identity_file_may_hold_both_kinds() {
    let classical = Identity::generate();
    let text = format!(
        "# old laptop\n{}\n# new laptop\n{}",
        classical.to_string().expose_secret(),
        CLI_KEY
    );
    let identities = parse_identities(&text).unwrap();
    assert_eq!(identities.len(), 2);
    assert!(!identities[0].is_post_quantum());
    assert!(identities[1].is_post_quantum());
}

#[test]
fn a_bad_pq_line_is_named_by_number_and_never_echoed() {
    // A real recipient with its last character changed: the checksum no longer holds.
    let mut broken = CLI_PUB.trim().to_string();
    let last = broken.pop().unwrap();
    broken.push(if last == 'q' { 'p' } else { 'q' });
    let err = parse_recipients(&format!("# mine\n{broken}\n")).unwrap_err();
    assert!(matches!(err, Error::BadKey { line: 2, .. }), "{err:?}");
    assert!(!err.to_string().contains(&broken[10..40]), "{err}");

    let key_line = CLI_KEY.lines().find(|l| l.starts_with("AGE-")).unwrap();
    let broken = format!("{}X", &key_line[..key_line.len() - 1]);
    let err = parse_identities(&broken).unwrap_err();
    assert!(matches!(err, Error::BadKey { line: 1, .. }), "{err:?}");
    assert!(!err.to_string().contains(&broken[20..50]), "{err}");
}

#[test]
fn recipient_and_identity_round_trip_through_from_str() {
    let r = Recipient::from_str(CLI_PUB.trim()).unwrap();
    assert!(r.is_post_quantum());
    let line = CLI_KEY.lines().find(|l| l.starts_with("AGE-")).unwrap();
    let i = Identity::from_str(line).unwrap();
    assert_eq!(i.to_string().expose_secret(), line);
    assert_eq!(i.to_public(), r);
}

// Step 2 and 5: the body of a file, both directions, against the age 1.3.2 CLI.

#[test]
fn a_file_the_age_cli_sealed_to_a_pq_recipient_opens() {
    assert_eq!(stanza_types(CLI_TO_PQ), ["mlkem768x25519"]);
    let identities = parse_identities(CLI_KEY).unwrap();
    assert_eq!(open(CLI_TO_PQ, &identities).unwrap(), CLI_PLAINTEXT);
}

#[cfg(feature = "armor")]
#[test]
fn an_armored_file_the_age_cli_sealed_to_a_pq_recipient_opens() {
    let armored = include_bytes!("vectors/cli-to-pq.age.asc");
    assert!(armored.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----"));
    let identities = parse_identities(CLI_KEY).unwrap();
    assert_eq!(open(armored, &identities).unwrap(), CLI_PLAINTEXT);
}

/// The file this crate sealed is the one the CLI opened: the CLI's recorded output is the
/// plaintext, and the file is a whole pq-only age file this crate opens too.
#[test]
fn the_age_cli_opened_the_file_this_crate_sealed() {
    assert_eq!(CRATE_TO_PQ_CLI_OUT, CRATE_PLAINTEXT);
    assert_eq!(stanza_types(CRATE_TO_PQ), ["mlkem768x25519"]);
    let identities = parse_identities(CLI_KEY).unwrap();
    assert_eq!(open(CRATE_TO_PQ, &identities).unwrap(), CRATE_PLAINTEXT);
}

/// A pq identity this crate minted is one the CLI reads: `age-keygen -y` on it gave the
/// same recipient this crate derives.
#[test]
fn the_age_cli_derives_the_same_recipient_from_a_pq_identity_this_crate_minted() {
    let identities = parse_identities(CRATE_KEY).unwrap();
    assert!(identities[0].is_post_quantum());
    assert_eq!(
        identities[0].to_public().to_string(),
        CRATE_KEY_CLI_PUB.trim()
    );
}

/// Runs the CLI live when it is available (never in CI, which has no age CLI). Set
/// `AGE_CLI_DIR` to a directory holding `age` and `age-keygen` from age 1.3 or later.
#[test]
fn the_age_cli_opens_what_this_crate_seals() {
    let Some(dir) = std::env::var_os("AGE_CLI_DIR") else {
        eprintln!("AGE_CLI_DIR is not set; the checked-in vectors stand in for the CLI");
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let work = std::env::temp_dir().join(format!("ikigai-encrypt-pq-{}", std::process::id()));
    std::fs::create_dir_all(&work).unwrap();

    // This crate seals to a fresh pq identity; the CLI opens it.
    let me = Identity::generate_pq();
    let key = work.join("me.key");
    std::fs::write(&key, format!("{}\n", me.to_string().expose_secret())).unwrap();
    let sealed = work.join("to-cli.age");
    std::fs::write(&sealed, seal(b"live", &[me.to_public()]).unwrap()).unwrap();
    let out = std::process::Command::new(dir.join("age"))
        .arg("-d")
        .arg("-i")
        .arg(&key)
        .arg(&sealed)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"live");

    // The CLI seals to the same recipient; this crate opens it.
    let out = std::process::Command::new(dir.join("age"))
        .arg("-r")
        .arg(me.to_public().to_string())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child.stdin.take().unwrap().write_all(b"back")?;
            child.wait_with_output()
        })
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(open(&out.stdout, &[me]).unwrap(), b"back");
    std::fs::remove_dir_all(&work).unwrap();
}

// Step 4: a hybrid identity is minted next to the X25519 one.

#[test]
fn generate_pq_mints_a_hybrid_identity_that_round_trips() {
    let me = Identity::generate_pq();
    assert!(me.is_post_quantum());
    let secret = me.to_string();
    assert!(secret.expose_secret().starts_with("AGE-SECRET-KEY-PQ-1"));
    let public = me.to_public().to_string();
    assert!(public.starts_with("age1pq1"), "{}", &public[..10]);
    assert!(public.len() > 1900, "{}", public.len());

    let identities = parse_identities(secret.expose_secret()).unwrap();
    let recipients = parse_recipients(&public).unwrap();
    let sealed = seal(b"hybrid", &recipients).unwrap();
    assert_eq!(stanza_types(&sealed), ["mlkem768x25519"]);
    assert_eq!(open(&sealed, &identities).unwrap(), b"hybrid");
    assert_eq!(
        open(&sealed, &[Identity::generate_pq()]).unwrap_err(),
        Error::NoMatchingKey
    );
    assert_eq!(
        open(&sealed, &[Identity::generate()]).unwrap_err(),
        Error::NoMatchingKey
    );
}

#[test]
fn generate_still_mints_an_x25519_identity() {
    let me = Identity::generate();
    assert!(!me.is_post_quantum());
    assert!(me
        .to_string()
        .expose_secret()
        .starts_with("AGE-SECRET-KEY-1"));
    assert!(!me.to_public().to_string().starts_with("age1pq1"));
}

#[test]
fn several_pq_recipients_seal_together() {
    let (a, b) = (Identity::generate_pq(), Identity::generate_pq());
    let sealed = seal(b"both", &[a.to_public(), b.to_public()]).unwrap();
    assert_eq!(open(&sealed, &[a]).unwrap(), b"both");
    assert_eq!(open(&sealed, &[b]).unwrap(), b"both");
}

// Step 3: age's rule on mixing recipient types, surfaced as a sentence.

#[test]
fn a_pq_and_an_x25519_recipient_are_refused_together_naming_both() {
    let classical = Identity::generate().to_public();
    let hybrid = Identity::generate_pq().to_public();

    let err = seal(b"x", &[hybrid.clone(), classical.clone()]).unwrap_err();
    assert_eq!(
        err,
        Error::IncompatibleRecipients {
            first: RecipientKind::PostQuantum,
            other: RecipientKind::Classical,
        }
    );
    let text = err.to_string();
    assert!(text.contains("post-quantum"), "{text}");
    assert!(text.contains("X25519"), "{text}");
    assert!(text.contains("age-keygen -pq"), "says what to do: {text}");
    assert!(
        !text.contains(&hybrid.to_string()[10..40]),
        "no key is echoed"
    );

    // Either order, and through the recipient list a caller parses.
    let list = format!("{classical}\n{hybrid}\n");
    let err = seal(b"x", &parse_recipients(&list).unwrap()).unwrap_err();
    assert_eq!(
        err,
        Error::IncompatibleRecipients {
            first: RecipientKind::Classical,
            other: RecipientKind::PostQuantum,
        }
    );
}

#[test]
fn seal_dyn_surfaces_the_same_refusal() {
    let classical = Identity::generate().to_public();
    let hybrid = Identity::generate_pq().to_public();
    let to: [&dyn DynRecipient; 2] = [&classical, &hybrid];
    assert!(matches!(
        seal_dyn(b"x", &to).unwrap_err(),
        Error::IncompatibleRecipients { .. }
    ));
}

#[test]
fn open_dyn_takes_a_pq_identity() {
    let me = Identity::generate_pq();
    let sealed = seal_dyn(b"dyn", &[&me.to_public() as &dyn DynRecipient]).unwrap();
    let with: [&dyn DynIdentity; 1] = [&me];
    assert_eq!(open_dyn(&sealed, &with).unwrap(), b"dyn");
}

// Upgrade: what every older release wrote still opens.

#[test]
fn a_file_the_published_0_6_0_sealed_to_x25519_still_opens() {
    assert_eq!(stanza_types(V060_FILE), ["X25519"]);
    let identities = parse_identities(V060_KEY).unwrap();
    assert!(!identities[0].is_post_quantum());
    assert_eq!(open(V060_FILE, &identities).unwrap(), V060_PLAINTEXT);
}

#[cfg(feature = "armor")]
#[test]
fn an_armored_file_the_published_0_6_0_sealed_still_opens() {
    let armored = include_bytes!("vectors/v0.6.0-x25519.age.asc");
    let identities = parse_identities(V060_KEY).unwrap();
    assert_eq!(open(armored, &identities).unwrap(), V060_PLAINTEXT);
}

/// Writes `crate-pq.key` and `crate-to-pq.age` (see `tests/vectors/README.md`). Ignored:
/// the vectors are fixed, and rerunning this replaces them.
#[test]
#[ignore = "writes the checked-in vectors; run by hand, see tests/vectors/README.md"]
fn writes_the_crate_vectors() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors");
    let mine = Identity::generate_pq();
    std::fs::write(
        dir.join("crate-pq.key"),
        format!(
            "# test vector only, never a real key\n{}\n",
            mine.to_string().expose_secret()
        ),
    )
    .unwrap();
    let to = parse_recipients(CLI_PUB).unwrap();
    std::fs::write(
        dir.join("crate-to-pq.age"),
        seal(CRATE_PLAINTEXT, &to).unwrap(),
    )
    .unwrap();
}
