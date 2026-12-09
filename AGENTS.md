# earner-canary: notes for agents

- `src/` is the probe: Rust, std plus `libc`, a static musl binary on a `FROM scratch` image. It only
  tries to reach or see things. Never add exploit code, never send on a raw socket, never write to a
  Docker API beyond `GET /_ping`, never print a secret it finds. Keep it single-threaded: P7 forks.
- Every probe has a positive control (it must reach) and a negative control (it must be blocked) in
  `run.sh`. A "blocked" cell counts only when its positive control reached; `lab/verdict.py` enforces it
  and `.github/scripts/verdict-selftest.py` proves it. A new probe needs both controls and a self-test.
- `lab/` runs only in a throwaway VM or box. `lab/guard.sh` must stay the first thing applied, and every
  decoy stays inside a network namespace. Never point a probe at a real network, tailnet or metadata service.
- Public results name no third-party project. The one named stack is CashPilotClub, this author's own
  project and the subject of the comparison; its profile is `lab/stacks/A-cashpilotclub.sh`. Profiles
  of other projects' stacks stay out of this repo.
- Releases: bump `Cargo.toml`, add a `CHANGELOG.md` entry, tag `vX.Y.Z`. Images are semver only, never `latest`.
- Tests: `cargo test`, `cargo clippy -- -D warnings`, `shellcheck -x run.sh lab/*.sh`.
