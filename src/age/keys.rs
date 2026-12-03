//! The two native age key types this crate parses, as one [`Identity`] and one
//! [`Recipient`]: the post-quantum hybrid (`mlkem768x25519`, `age::pq`) and the classical
//! X25519 (`age::x25519`).
//!
//! age 0.13 deprecates X25519 SEALING (its recipient, and minting a new X25519 identity) in
//! favor of `age::pq`. It is kept here on purpose: every file and key in the field is
//! X25519, and a consumer decides when to start writing post-quantum files. That is the
//! one reason this module allows the deprecation.
#![allow(deprecated)]

use std::collections::HashSet;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

use ::age::secrecy::SecretString;
use ::age_core::format::{FileKey, Stanza};

/// The prefix that tells a post-quantum recipient from an X25519 one. `1` is outside the
/// Bech32 data alphabet, so no X25519 recipient (`age1` then data) can start with it.
const PQ_RECIPIENT: &str = "age1pq1";
/// The prefix that tells a post-quantum identity from an X25519 one, likewise unambiguous.
const PQ_IDENTITY: &str = "AGE-SECRET-KEY-PQ-1";

/// An age identity (a private key): the post-quantum hybrid kind (`AGE-SECRET-KEY-PQ-1…`)
/// or the classical X25519 kind (`AGE-SECRET-KEY-1…`).
///
/// **For anything new, use [`Identity::generate_pq`].** A hybrid identity combines
/// ML-KEM-768 with X25519, so a file sealed to it is never weaker than X25519 and stays
/// closed against a future quantum computer. [`Identity::generate`] still mints an X25519
/// identity, for a consumer that must keep writing the keys it wrote before; X25519
/// identities open every file older releases wrote, and always will.
///
/// Parse an identity file with [`parse_identities`](super::parse_identities), or one key
/// with [`str::parse`]. Its `Debug` never prints the key.
#[derive(Clone)]
#[non_exhaustive]
pub enum Identity {
    /// A post-quantum hybrid identity (`AGE-SECRET-KEY-PQ-1…`), ML-KEM-768 + X25519.
    Pq(::age::pq::Identity),
    /// A classical X25519 identity (`AGE-SECRET-KEY-1…`).
    X25519(::age::x25519::Identity),
}

impl Identity {
    /// Mint a new post-quantum hybrid identity: the one to choose for anything new. Its
    /// recipient is an `age1pq1…` key of about 2,000 characters.
    ///
    /// ```
    /// use ikigai_encrypt::age::{open, seal, ExposeSecret, Identity};
    /// let me = Identity::generate_pq();
    /// assert!(me.to_string().expose_secret().starts_with("AGE-SECRET-KEY-PQ-1"));
    /// assert!(me.to_public().to_string().starts_with("age1pq1"));
    /// let sealed = seal(b"hello", &[me.to_public()]).unwrap();
    /// assert_eq!(open(&sealed, &[me]).unwrap(), b"hello");
    /// ```
    pub fn generate_pq() -> Self {
        Identity::Pq(::age::pq::Identity::generate())
    }

    /// Mint a new classical X25519 identity, as every release before 0.7.0 did. Prefer
    /// [`Identity::generate_pq`] for anything new: a file sealed to X25519 alone could be
    /// opened by a future quantum computer.
    pub fn generate() -> Self {
        Identity::X25519(::age::x25519::Identity::generate())
    }

    /// The identity in age's text form (`AGE-SECRET-KEY-PQ-1…` or `AGE-SECRET-KEY-1…`),
    /// as a secret: read it with [`ExposeSecret`](super::ExposeSecret).
    pub fn to_string(&self) -> SecretString {
        match self {
            Identity::Pq(i) => i.to_string(),
            Identity::X25519(i) => i.to_string(),
        }
    }

    /// The recipient (public key) that files for this identity are sealed to.
    pub fn to_public(&self) -> Recipient {
        match self {
            Identity::Pq(i) => Recipient::Pq(i.to_public()),
            Identity::X25519(i) => Recipient::X25519(i.to_public()),
        }
    }

    /// Whether this is a post-quantum hybrid identity.
    pub fn is_post_quantum(&self) -> bool {
        matches!(self, Identity::Pq(_))
    }
}

impl FromStr for Identity {
    /// age's reason, which names no key.
    type Err = &'static str;

    /// Parse one identity: `AGE-SECRET-KEY-PQ-1…` as post-quantum, anything else as X25519.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.starts_with(PQ_IDENTITY) {
            ::age::pq::Identity::from_str(s).map(Identity::Pq)
        } else {
            ::age::x25519::Identity::from_str(s).map(Identity::X25519)
        }
    }
}

/// Names the kind and never the key.
impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Identity::Pq(_) => f.write_str("Identity::Pq(<secret>)"),
            Identity::X25519(_) => f.write_str("Identity::X25519(<secret>)"),
        }
    }
}

impl ::age::Identity for Identity {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, ::age::DecryptError>> {
        match self {
            Identity::Pq(i) => i.unwrap_stanza(stanza),
            Identity::X25519(i) => i.unwrap_stanza(stanza),
        }
    }

    fn unwrap_stanzas(&self, stanzas: &[Stanza]) -> Option<Result<FileKey, ::age::DecryptError>> {
        match self {
            Identity::Pq(i) => i.unwrap_stanzas(stanzas),
            Identity::X25519(i) => i.unwrap_stanzas(stanzas),
        }
    }
}

/// An age recipient (a public key): the post-quantum hybrid kind (`age1pq1…`) or the
/// classical X25519 kind (`age1…`).
///
/// age seals one file to recipients of ONE kind: a post-quantum file that was also sealed
/// to an X25519 recipient would be no stronger than X25519, so a mix is refused as
/// [`Error::IncompatibleRecipients`](super::Error::IncompatibleRecipients). Parse a list
/// with [`parse_recipients`](super::parse_recipients), which refuses a low-order X25519
/// point; [`str::parse`] does not.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Recipient {
    /// A post-quantum hybrid recipient (`age1pq1…`), ML-KEM-768 + X25519.
    Pq(::age::pq::Recipient),
    /// A classical X25519 recipient (`age1…`).
    X25519(::age::x25519::Recipient),
}

impl Recipient {
    /// Whether this is a post-quantum hybrid recipient.
    pub fn is_post_quantum(&self) -> bool {
        matches!(self, Recipient::Pq(_))
    }

    /// The kind age's mixing rule sees.
    pub fn kind(&self) -> RecipientKind {
        match self {
            Recipient::Pq(_) => RecipientKind::PostQuantum,
            Recipient::X25519(_) => RecipientKind::Classical,
        }
    }
}

impl FromStr for Recipient {
    /// age's reason, which names no key.
    type Err = &'static str;

    /// Parse one recipient: `age1pq1…` as post-quantum, anything else as X25519. No
    /// low-order check: use [`parse_recipients`](super::parse_recipients) for that.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.starts_with(PQ_RECIPIENT) {
            ::age::pq::Recipient::from_str(s).map(Recipient::Pq)
        } else {
            ::age::x25519::Recipient::from_str(s).map(Recipient::X25519)
        }
    }
}

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Recipient::Pq(r) => r.fmt(f),
            Recipient::X25519(r) => r.fmt(f),
        }
    }
}

impl fmt::Debug for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Hashes the text form, which equal recipients share (`age::pq::Recipient` is not `Hash`).
impl Hash for Recipient {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.to_string().hash(state)
    }
}

impl ::age::Recipient for Recipient {
    fn wrap_file_key(
        &self,
        file_key: &FileKey,
    ) -> Result<(Vec<Stanza>, HashSet<String>), ::age::EncryptError> {
        match self {
            Recipient::Pq(r) => r.wrap_file_key(file_key),
            Recipient::X25519(r) => r.wrap_file_key(file_key),
        }
    }
}

/// The kind of a recipient, as age's mixing rule sees it: by the LABELS its stanzas carry.
/// Recipients of different kinds cannot seal one file
/// ([`Error::IncompatibleRecipients`](super::Error::IncompatibleRecipients)).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecipientKind {
    /// Post-quantum (age's `postquantum` label): a hybrid `age1pq1…` recipient, or a
    /// plugin recipient that declares the label.
    PostQuantum,
    /// Classical (no labels): an X25519 `age1…` recipient, or a plugin recipient without
    /// post-quantum protection.
    Classical,
    /// Any other set of labels a plugin recipient declares, sorted.
    Labeled(Vec<String>),
}

impl RecipientKind {
    /// The kind of a recipient whose stanzas carry `labels`.
    pub(crate) fn from_labels(labels: &HashSet<String>) -> Self {
        if labels.is_empty() {
            RecipientKind::Classical
        } else if labels.len() == 1 && labels.contains("postquantum") {
            RecipientKind::PostQuantum
        } else {
            let mut labels: Vec<String> = labels.iter().cloned().collect();
            labels.sort();
            RecipientKind::Labeled(labels)
        }
    }
}

impl fmt::Display for RecipientKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecipientKind::PostQuantum => f.write_str("a post-quantum recipient (such as age1pq1…)"),
            RecipientKind::Classical => f.write_str(
                "a classical recipient (such as X25519 age1…, or a plugin key that is not post-quantum)",
            ),
            RecipientKind::Labeled(labels) => {
                write!(f, "a recipient with the labels {}", labels.join(", "))
            }
        }
    }
}
