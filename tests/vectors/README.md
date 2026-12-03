# Test vectors

Fixed files for `tests/pq.rs`. **Every key here is a test vector, never a real key**: it
is public, and nothing should ever be sealed to it.

CI has no age CLI, so these were made once, by hand, on 2026-12-02, and are checked in.
Rerunning any step replaces the file with a different one (age is randomized), and the
test that pins it must then be rerun the same way.

## From the age 1.3.2 Go CLI (`mlkem768x25519`)

The CLI was built with `GOBIN=/tmp/agecli/bin go install filippo.io/age/cmd/...@v1.3.2`
(go 1.27.2); `age --version` printed `v1.3.2`.

| File | Command |
|---|---|
| `cli-pq.key` | `age-keygen -pq -o cli-pq.key` |
| `cli-pq.pub` | `age-keygen -y cli-pq.key > cli-pq.pub` |
| `cli-to-pq.age` | `age -R cli-pq.pub -o cli-to-pq.age plaintext.txt` |
| `cli-to-pq.age.asc` | `age -a -R cli-pq.pub -o cli-to-pq.age.asc plaintext.txt` |

`plaintext.txt` held the line `sealed by the age 1.3.2 CLI to an mlkem768x25519 recipient`
and a newline.

## From this crate, opened by the same CLI

| File | Command |
|---|---|
| `crate-pq.key`, `crate-to-pq.age` | `cargo test --test pq -- --ignored writes_the_crate_vectors` (a pq identity minted by `Identity::generate_pq`, and a file sealed by `seal` to `cli-pq.pub`) |
| `crate-pq.cli.pub` | `age-keygen -y crate-pq.key > crate-pq.cli.pub` (the CLI derives the recipient of a key this crate minted) |
| `crate-to-pq.cli.out` | `age -d -i cli-pq.key -o crate-to-pq.cli.out crate-to-pq.age` (the CLI opens a file this crate sealed) |

`the_age_cli_opens_what_this_crate_seals` reruns both directions live when `AGE_CLI_DIR`
names a directory holding `age` and `age-keygen`:

```sh
AGE_CLI_DIR=/tmp/agecli/bin cargo test --test pq the_age_cli_opens_what_this_crate_seals
```

## From the published ikigai-encrypt 0.6.0 (X25519, the upgrade fixture)

`v0.6.0-x25519.key`, `v0.6.0-x25519.age` and `v0.6.0-x25519.age.asc` were written by a
throwaway binary depending on `ikigai-encrypt = { version = "=0.6.0",
default-features = false, features = ["armor"] }` from crates.io (it resolved `age`
0.11.5), run as `cargo run -- tests/vectors`:

```rust
use ikigai_encrypt::age::{parse_recipients, seal, seal_armored, ExposeSecret, Identity};
fn main() {
    let out = std::path::PathBuf::from(std::env::args().nth(1).expect("output dir"));
    let id = Identity::generate();
    let to = parse_recipients(&id.to_public().to_string()).unwrap();
    let pt = b"sealed by the published ikigai-encrypt 0.6.0 to an X25519 recipient\n";
    std::fs::write(out.join("v0.6.0-x25519.key"), format!("# test vector only, never a real key\n{}\n", id.to_string().expose_secret())).unwrap();
    std::fs::write(out.join("v0.6.0-x25519.age"), seal(pt, &to).unwrap()).unwrap();
    std::fs::write(out.join("v0.6.0-x25519.age.asc"), seal_armored(pt, &to).unwrap()).unwrap();
}
```

`age -d -i v0.6.0-x25519.key v0.6.0-x25519.age` (CLI 1.3.2) printed the same line.
