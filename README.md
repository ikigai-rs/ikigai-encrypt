# ikigai-encrypt

Public-key encryption as an [ikigai](https://github.com/ikigai-rs) module — the
**dual of [`ikigai-sign`](https://github.com/ikigai-rs/ikigai-sign)**. Signing proves
*who*; encryption hides *what*. Two endpoints over the
[`age`](https://age-encryption.org) format (post-quantum hybrid `mlkem768x25519` or
X25519 recipients, ChaCha20-Poly1305, ASCII armor):

```text
# seal to a recipient's public key (OPEN — anyone may encrypt to a public key)
source urn:file:msg.txt | urn:encrypt:encrypt to=urn:secret:brian.pub   # -> armored age

# open it with the owner's identity (requires urn:cap:decrypt)
source urn:file:msg.age | urn:encrypt:decrypt key=urn:secret:brian      # -> plaintext
```

Plaintext is any bytes, not only text, and `decrypt` opens both the armored form this
module emits and the binary `.age` the `age` CLI writes by default.

## Why it's the dual of signing

`ikigai-sign` turns bytes + a key into a signature you can verify; `ikigai-encrypt`
turns bytes + a **recipient public key** into ciphertext only the holder of the
**identity** can open. Together they're the two halves of a message you can trust *and*
keep private — sign-then-encrypt: the sender signs (provenance), then encrypts to the
recipient (confidentiality); the recipient decrypts, then verifies.

## Capability model

- **`urn:encrypt:encrypt` is open.** Encrypting to a public key needs no secret, so it
  needs no capability — which is exactly the "untrusted dropper seals a request to an
  inbox owner" case.
- **`urn:encrypt:decrypt` requires `urn:cap:decrypt`.** It wields the private key. A
  wrong key or a tampered ciphertext is a typed `Denied`/error, never a panic.

## Multi-recipient (the inbox-across-devices case)

The `to` resource may list **several recipients, one per line**, all of one kind
(`age1pq1…` or `age1…`, see [Keys](#keys)). A message
encrypted to all of an owner's device keys can be opened by **any one** of them — so an
inbox hosted at a public edge can be sealed to your laptop *and* your desktop *and* your
phone, and you review it from wherever you are, while the edge only ever holds
ciphertext.

## Keys

Keys are `age` recipients and identities of two kinds, resolved **through the kernel**
(`to=`/`key=` are resource URIs — a `urn:file:` or a `urn:secret:*` — never the key by
value; an error never echoes what it was given). A host calling the kernel directly may
also pass either one as `ArgRef::Reference`, which resolves exactly like the by-name IRI.

| Kind | Recipient | Identity | Choose it for |
|---|---|---|---|
| **Post-quantum hybrid** (`mlkem768x25519`: ML-KEM-768 + X25519) | `age1pq1…` (about 2,000 characters) | `AGE-SECRET-KEY-PQ-1…` | **anything new** |
| Classical X25519 | `age1…` | `AGE-SECRET-KEY-1…` | keys you already have; every older file |

**Choose the hybrid for anything new.** A file sealed only to X25519 today can be opened
once a large quantum computer exists; a hybrid recipient adds ML-KEM-768 to X25519, so it is
never weaker than X25519 and stays closed against that. Mint one with
`age-keygen -pq -o key.txt` (age 1.3 or later) or `Identity::generate_pq()`. X25519 keys
keep working, for sealing and for opening every file an older release wrote.

Both resources use age's file formats. A **recipients** resource lists one recipient per
line; an **identity** resource is an age identity file, exactly as
`age-keygen -o key.txt` (or `age-keygen -pq -o key.txt`) writes it: `#` comment lines,
blank lines, and one or more identity lines of either kind, any one of which may open the
file. A recipient whose X25519 point has low order is refused (anyone could open a file
sealed to it). A bad line is reported by its line NUMBER, never echoed.

**One file, one kind of recipient.** age seals a file to recipients of one kind only: a
post-quantum file also sealed to an X25519 recipient would be no stronger than X25519, which
would defeat it. A `to` list naming both kinds is refused on `to`
(`Error::IncompatibleRecipients` in the library), naming both kinds and what to do: give
each X25519 device a hybrid key and list its `age1pq1…` recipient instead, or seal a
separate file to the X25519 one.

**The endpoints never mint keys** — generating and storing them is the secret module's
job, exactly as `ikigai-sign` leaves keygen to the secret module. The library has
`Identity::generate_pq()` (and `Identity::generate()` for X25519) for a host that keeps its
own keys.

## Caching

- **`urn:encrypt:encrypt` is never cacheable.** age mints a fresh ephemeral key per
  call, so two sealings of one plaintext to one recipient are different bytes; a
  cached ciphertext would be a function of nothing. Every encrypt is `Expiry::Always`.
- **`urn:encrypt:decrypt` is exactly as cacheable as its key.** A pure function of the
  ciphertext and the identity, marked cacheable, holding no key material and naming
  no thread of its own — the kernel folds the `key` resource's expiry and golden
  threads into the plaintext. Serve the identity under a thread (an `ikigai-fs`
  cacheable mount, `urn:file:`) and the plaintext is cached under that thread; serve
  it uncacheable (a secret backend read on every call, `urn:secret:*`) and every
  decryption recomputes. The cache keys on the capability fingerprint, so a caller
  without `urn:cap:decrypt` never sees a cached plaintext.
- **A cached plaintext outlives a key rotation until the cut.** This crate watches
  nothing: after the operator rotates an identity that was served under a thread, the
  plaintext opened with the OLD key is served from the cache — and the rotated key is
  not even read — until the keystore cuts the thread it declared (the key's own IRI).
  A `urn:secret:*` identity never has this window (it is live); a `urn:file:` one does,
  and closing it is the filesystem watcher's job, not this module's.

## Conformance

Passes [`ikigai-conformance`](https://github.com/ikigai-rs/ikigai-conformance)
(`tests/conformance.rs`): every check, no opt-outs, over both keystore kinds. Pinned
by hand beyond the suite: every encrypt is live (and declaring it cacheable draws the
finding), the rotation window above, a missing `in`/`to`/`key` is a typed
`MissingArgument` before any key is read, an ungranted caller is refused before the
identity is consulted, and no face — description, catalog, action manifold, `Meta`,
or any error text a caller can provoke (including passing the identity itself as
`key=`) — carries the private key.

## Changes

### 0.7.0

- **Post-quantum keys** (ledger #4702): `age` and `age-core` move from 0.11 to **0.13.0**,
  the first release with `age::pq`, the hybrid ML-KEM-768 + X25519 recipient
  (`mlkem768x25519`). `parse_recipients` accepts `age1pq1…` and `parse_identities` accepts
  `AGE-SECRET-KEY-PQ-1…` wherever they accepted X25519 keys, and so do both endpoints'
  `to` and `key` resources and the streamed encryptor. X25519 still seals and opens.
- `Identity::generate_pq()` mints a hybrid identity, the one to choose for anything new.
  `Identity::generate()` still mints X25519, so nothing a consumer persists changes shape
  until it chooses to.
- `Error::IncompatibleRecipients { first, other }`, with `RecipientKind`: age's refusal to
  seal one file to recipients of different kinds (a post-quantum one beside an X25519 one),
  as a sentence naming both kinds and saying what to do. `seal_dyn` returned this refusal
  as `Error::Seal` before; it is now this variant.
- Empty-key refusals from the endpoints now name both forms they expect
  (`age1pq1… or age1…`, `AGE-SECRET-KEY-PQ-1… or AGE-SECRET-KEY-1…`), and the endpoint
  descriptions name both kinds.
- The low-order X25519 check now decodes with `age_core::primitives::bech32_decode` and
  multiplies with x25519-dalek 3, the decoder and X25519 that age 0.13 itself runs; the
  direct `bech32` 0.9 dependency is gone.
- MSRV is now **Rust 1.88** (`rust-version`): age 0.13 asks 1.87, and its `sha2` 0.11
  asks 1.88.
- Interop vectors with the age 1.3.2 CLI, both directions, and a file written by the
  published 0.6.0, are checked in under `tests/vectors/` with the commands that made them.

**Breaking (minor bump under 0.x).** `age::Identity` and `age::Recipient` were re-exports
of `age::x25519::{Identity, Recipient}` from age 0.11; they are now this crate's own enums,
`Identity::{Pq, X25519}` and `Recipient::{Pq, X25519}`, which implement age 0.13's traits.
`DynIdentity`, `DynRecipient` and `ExposeSecret` are now age 0.13's. A consumer that passes
age 0.11 types in, or matches `Error::Seal` for the label refusal, needs a follow-up.
`Recipient` still implements `Hash` (now over its text form), and `Identity` gains a `Debug`
that names the kind and never the key.

Consumers that need a follow-up (a separate ledger item, not this release):
**ikigai-secret**, **ikigai-layers** and **ikigai-gonk**.

#### Upgrade from older versions

Every file an older release wrote (X25519 recipients) opens with this release, armored or
binary: `tests/pq.rs` opens files written by the published 0.6.0. Nothing persisted changes
shape: `Identity::generate()` still mints X25519, and a consumer decides when to start
writing post-quantum files (mint with `Identity::generate_pq()`, seal to `age1pq1…`). Code
that names `ikigai_encrypt::age::{Identity, Recipient}` and only calls `generate`,
`to_public`, `to_string`, `parse` and the seal/open functions compiles unchanged. Code that
built `age::x25519::Recipient` itself wraps it: `Recipient::X25519(r)`. A host that turns
on age features (`plugin`, say) moves its own `age` line to 0.13 with this one.

### 0.6.0

- The endpoints moved to ikigai-core 0.5.7, which enables clean reuse by default.
  Hosts using the endpoints must use core 0.5 types. The standalone age API is unchanged.
- The conformance tests now use ikigai-conformance 0.16.0 so they use the same core as
  the endpoints.

### 0.5.2

- **Plugin keys** (ledger #4515): `seal_dyn` and `seal_armored_dyn` seal to any mix of
  X25519 and plugin recipients; `open_dyn` opens with any identity, X25519 or plugin. Both
  take age's own traits, re-exported as `DynRecipient` and `DynIdentity`. The host builds
  the plugin identity or recipient (`age::plugin::*PluginV1`, which runs the
  `age-plugin-<name>` binary); this module never spawns it and does not turn on
  `age/plugin`.
- `Error::Identity`: an identity's own failure while unwrapping, such as a missing plugin
  or an absent device. It is not `is_corrupt`, so a caller does not treat an unplugged
  YubiKey as a damaged file. A malformed stanza stays `Rejected`.
- `seal`, `seal_armored` and `open` are unchanged and now call the `_dyn` forms.
- `age-core` 0.11 is a direct dependency for `FileKey` and `Stanza` in age's traits. It
  was already in the graph through `age`, so nothing new is compiled.
- Patch release: additive only. `Error` is `#[non_exhaustive]`, so the new variant is
  not breaking.

#### Upgrade from older versions

Nothing to change: `seal`, `seal_armored`, `open` and every existing error keep their
signatures and wording. To use plugin keys, turn on `age`'s `plugin` feature in the host,
build `age::plugin::RecipientPluginV1` / `IdentityPluginV1` there, and pass them to
`seal_dyn` / `open_dyn` with any X25519 keys, as `&dyn DynRecipient` / `&dyn DynIdentity`.
A caller that matches `age::Error` exhaustively already needs a `_` arm and gets
`Identity` there.

### 0.5.1

- A streamed decrypt bounds the age header at 1 MiB. age 0.11 holds the header in one
  growing buffer until it parses, so a streamed input whose header never ended was read
  and held whole, past the run's byte budget, and refused only at the end of input.
  It is now `OverBudget` at the bound, binary or armored, and the input is not read
  further. 1 MiB holds the stanzas of thousands of X25519 recipients.

### 0.5.0

- Move to `ikigai-core` 0.4.0 and `ikigai-conformance` 0.15.0, the core 0.4.0 cascade
  (scope opacity, structured denials; ledger #3893). Refusals are now core's
  `Denial`; every refusal message reads exactly as before. A key resource's refusal,
  passed up with its argument named, keeps the scopes core reports the caller lacked.
- Minor release because the endpoint API exposes core types. The library face with
  `default-features = false` does not link core and is unchanged.

### 0.4.0

- Move to `ikigai-core` 0.3.0 and `ikigai-conformance` 0.14.0 for the scoped
  content store (ledger #2965). Hosts must hold input content under the deliverer's
  capability; principal-less holds and `put` / `put_replay` are root-only.
- Minor release because the endpoint API exposes core types. Tests cover buffered
  and replay inputs held for the caller and refusal across principals.

### 0.3.1

- Input content IDs now resolve through `Invocation::content_body` when the kernel
  has a content store. `in` still takes precedence over piped `content`; key arguments
  still name resource IRIs.
- Both endpoints implement `invoke_body`. Streamed inputs pass through age's own
  `StreamWriter`/`StreamReader` and armor adapters with bounded transfer buffers, no
  whole-input collection, and no background producer. Dropping the output stops input
  reads. Encryption stays randomized and uncacheable.
- The body decrypt path refuses plaintext beyond the run's byte budget with
  `OverBudget`. Input failures, damaged payloads and truncated files end with an error,
  never a clean shorter answer. Already buffered decrypt inputs keep the existing
  buffered result and key-dependent caching, collected under the run's budget.
- Buffer fragmented armor lines with futures' line reader to avoid age 0.11 async
  armor bugs at short prefixes and `Pending` boundaries. Armor decoding remains in
  age; an unterminated transport line beyond 64 KiB is `OverBudget`. Delayed trailing
  garbage and upstream errors are checked before a clean end.
- Declare endpoint failure classes, including upstream stream failures. Tests cover
  content-store inputs, body/bytes equivalence (decrypt), equivalent plaintext and
  format (randomized encrypt), early stopping, an 8 MiB generated round trip, exact
  budget boundaries and terminal errors.
- Patch release: no public API was added. Core's minimum is now 0.2.1; the library
  face with `default-features = false` is unchanged. Conformance stays at 0.11.0
  because 0.12.0 was not available on crates.io when this change was made.

### 0.3.0

- **On `ikigai-core` 0.2.0**, the streams release (ledger #2261). The old `0.1.89` pin
  meant <0.2.0 under 0.x rules, so this is a deliberate move. Nothing in the crate
  changed to build on it.
- Tests run `ikigai-conformance` 0.11.0, which turns on FAILURES and DATATYPES by
  default: both run here and find nothing (no action states failure classes, and no face
  writes Turtle).
- Version call: **minor (0.3.0)**. Core's types are in the endpoints' API, so a host on
  core 0.1 cannot take this release. The library face (`default-features = false`) does
  not link core and is unchanged.

### 0.2.1

- **A library face, `ikigai_encrypt::age`** (ledger #2016): `seal` (binary age),
  `seal_armored` (behind `armor`), `open` (binary, and armored with `armor`),
  `parse_identities` and `parse_recipients` (the low-order refusal included), a typed
  `age::Error` that tells `NoMatchingKey` from the corrupt cases, and re-exports of
  `Identity`, `Recipient` and `ExposeSecret`, so a caller needs no `age` dependency of its
  own. The endpoints are now thin calls into it, with ONE function mapping its errors
  onto kernel errors, so the two faces cannot drift.
- **Features**: `endpoints` (default; the kernel endpoints, `ikigai-core`, implies
  `armor`) and `armor`. `default-features = false` is the kernel-free library. A default
  build is unchanged.
- Endpoint error kinds are unchanged; some texts are now the library's
  (`no identity matched any of the recipients` for a wrong key, `the payload did not
  open: …` for a damaged payload), and the "holds no age recipient" text lost a run of
  stray spaces.

### 0.2.0 (2026-10-09)

- **`space()` names itself `urn:iki:space:encrypt`** (`ikigai_encrypt::SPACE_ID`,
  ledger #987). It is configuration-free, so the name is a true cache claim: every
  call holds the same two doors. A host that binds more doors onto it gets an
  anonymous space (core 0.1.89).
- Floors: `ikigai-core` 0.1.89; tests run `ikigai-conformance` 0.6.0, which checks
  the name (SPACE-NAME).
- Version call: **minor (0.2.0)**. The Rust API only grows, but the name changes
  `answered_by`, `urn:kernel:topology` and cache partitioning for every host, so
  hosts adopt it deliberately.

### 0.1.2 (2026-10-07)

- **A low-order recipient is refused, never a panic** (ledger #853, bug 1). A
  syntactically valid `age1…` whose point has small order (u = 0, u = 1, the order-8
  points, and their non-canonical spellings) made `age` 0.11 panic inside
  `urn:encrypt:encrypt`, which needs no capability. Every recipient is now checked
  before age sees it, by the same X25519 function age runs, and a low-order one is a
  typed `InvalidArgument` on `to` that names the line and refuses the whole list. Any
  other panic inside the sealing or opening is contained in the endpoint and answered
  as an error, so a future upstream panic cannot take a host down
  (`tests/low_order.rs`).
- **The input is read as bytes, and `in` always wins** (bugs 2 and 3). A present `in`
  that was not UTF-8 used to fall through to `content`, so the module sealed or
  opened the WRONG bytes, silently; and binary plaintext or a binary `.age` file was
  refused as `MissingArgument("in")`. Now `in` (or, only when `in` is absent, the
  piped `content`) is read as bytes: any plaintext seals, and armored and binary
  ciphertext both open. Ciphertext that is not age at all is an `InvalidArgument` on
  `in`.
- **Identity files in age's format** (bug 4): comment lines and several identities,
  as `age-keygen` writes them, where only a bare key used to parse.
- **Errors name the argument that was wrong** (bugs 5 and 6). A present `key`/`to`
  that is not an IRI is an `InvalidArgument`, never `MissingArgument`; a key passed
  by reference resolves; a content-addressed argument is refused by name. A key
  resource's OWN failure is reported against `key`/`to` and names that resource,
  instead of passing up as if it were the outer call's (a key resource lacking its
  own `in` used to answer "missing `in`" to a caller who had passed one). `Denied`,
  `Timeout` and `Unavailable` keep their kind. An unparsable recipient or identity
  is now `InvalidArgument` (it was `Endpoint`), named by line.
- **Only Source is answered.** Both endpoints declare Source (and Meta, which the
  kernel answers); an `Exists`, `Sink` or `Delete` used to seal or open as if it were
  a Source, and is now refused (`tests/inputs.rs`).
- Version call: **patch (0.1.2)**. The Rust API is unchanged, and every change makes
  the endpoints do what their description and this README already said. The
  observable differences (error variants, refused verbs) correct contracts nobody
  could rely on, and a patch lets the crash fix reach every `ikigai-encrypt = "0.1.x"`
  consumer without a manifest change.

## As a library

The endpoints are one face; `ikigai_encrypt::age` is the other, with no kernel, for a host
that seals its own files. Take it without the defaults and nothing of the kernel is linked:

```toml
ikigai-encrypt = { version = "0.7.0", default-features = false }   # binary age only
```

```rust
use ikigai_encrypt::age::{open, parse_identities, parse_recipients, seal, Error, ExposeSecret, Identity};

let me = Identity::generate_pq(); // post-quantum hybrid: choose it for anything new
let identities = parse_identities(me.to_string().expose_secret()).unwrap();
let recipients = parse_recipients(&me.to_public().to_string()).unwrap(); // refuses low order

let sealed = seal(b"state", &recipients).unwrap(); // binary: starts `age-encryption.org/v1`
assert_eq!(open(&sealed, &identities).unwrap(), b"state");
assert_eq!(open(&sealed, &[Identity::generate_pq()]).unwrap_err(), Error::NoMatchingKey);
assert!(open(&sealed[..sealed.len() - 1], &identities).unwrap_err().is_corrupt());
```

With `armor` (on by default), `seal_armored` writes `-----BEGIN AGE ENCRYPTED FILE-----`
text and `open` reads either form. The module is named for the format, so another one (HPKE,
RFC 9180) would sit beside it as `ikigai_encrypt::hpke`.

### Plugin keys (Secure Enclave, YubiKey, TPM)

`seal_dyn`, `seal_armored_dyn` and `open_dyn` take age's own key traits, re-exported as
`DynRecipient` and `DynIdentity`: one seal can name any mix of native recipients and plugin
recipients that age allows in one file (`age1se1…`, `age1yubikey1…`, `age1tpm1…`, `age1tag1…`), and an open can use a
native identity or a plugin one, so a service reads its secrets with no unlock prompt.

```rust,ignore
// In the HOST, which turns on `age`'s `plugin` feature and may run `age-plugin-se`:
let enclave = age::plugin::RecipientPluginV1::new("se", &[recipient], &[], callbacks)?;
let laptop = parse_recipients(laptop_pub)?.remove(0);
let sealed = ikigai_encrypt::age::seal_dyn(bytes, &[&laptop, &enclave])?;

let identity = age::plugin::IdentityPluginV1::new("se", &[plugin_identity], callbacks)?;
let plain = ikigai_encrypt::age::open_dyn(&sealed, &[&identity])?;
```

This crate never runs a plugin. Building a plugin identity or recipient, and the
`age-plugin-<name>` process it spawns, is the host's: a host-role crate builds it and passes
it in, and this module only calls the trait method on the value it was handed. It does not
turn on `age/plugin` and names no plugin type. An identity that fails while unwrapping (its
plugin is missing, its device absent) is `Error::Identity`, which is not `is_corrupt`.
Identities are tried in order and the first that answers ends the search, as in age.

## Using it from a host

```rust,ignore
let space = ikigai_encrypt::space(); // binds urn:encrypt:encrypt + urn:encrypt:decrypt
// mount into your kernel alongside the other modules
```

The space names itself `urn:iki:space:encrypt` (`ikigai_encrypt::SPACE_ID`); a host
that binds more doors onto it gets an anonymous space and names its own composition.

Native-focused: the `age` stack runs on the edge and the owner's devices (encrypt on the
edge, decrypt on your laptops), not in the browser — so there is no wasm face.

## Accessibility

What people read from this crate is its refusals and errors, which name the argument and never
echo a key. [ACCESSIBILITY.md](ACCESSIBILITY.md) says what that text is, the rules it follows,
what is not tested, and how to report a barrier.

## License

MIT OR Apache-2.0
