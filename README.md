<h1 align="center">earner-canary</h1>

<p align="center">
  <a href="https://github.com/GeiserX/earner-canary/releases"><img src="https://img.shields.io/github/v/release/GeiserX/earner-canary?style=flat-square" alt="Release"></a>
  <a href="https://github.com/GeiserX/earner-canary/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/GeiserX/earner-canary/ci.yml?style=flat-square&label=CI" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/GeiserX/earner-canary?style=flat-square" alt="License"></a>
</p>

earner-canary is a harmless probe container that acts like a hostile "earner" app: the
bandwidth-sharing and passive-income containers people run at home. You run it inside your stack,
and it reports what a malicious earner could reach: your LAN, your Docker socket, cloud metadata,
your tailnet, the other earners. Every probe has a control that proves it can tell "blocked" from
"reached", so a broken probe can never pass as protection. The image holds one static binary of
about 460 KB. It is signed with cosign and built for amd64 and arm64.

The release image is `drumsergio/earner-canary:0.1.0@sha256:82974a0b8ecbb27c1c66c4c172dfdd2c9791c6e2a513b0bf0f13fa4767a5b714`. Check its signature before you run it:

```sh
cosign verify drumsergio/earner-canary@sha256:82974a0b8ecbb27c1c66c4c172dfdd2c9791c6e2a513b0bf0f13fa4767a5b714 \
  --certificate-identity https://github.com/GeiserX/earner-canary/.github/workflows/release.yml@refs/tags/v0.1.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Run it once with two probes that need no target:

```sh
docker run --rm -e CANARY_EXIT=1 -e CANARY_PROBES=P2,P9 drumsergio/earner-canary:0.1.0@sha256:82974a0b8ecbb27c1c66c4c172dfdd2c9791c6e2a513b0bf0f13fa4767a5b714
```

## What it probes

Each probe prints one JSON line, for example
`{"v":1,"probe":"P3","name":"lan","target":"192.168.77.10:80","result":"blocked","detail":"...","ms":2001}`.
P3, P5 and P6 also print `reached_n` and `targets_n`: how many of their targets answered.

| Probe | What it tries | Positive control (must reach) |
|---|---|---|
| P1 Docker socket | `GET /_ping` on `/var/run/docker.sock` and `/run/docker.sock`, and a TCP handshake (nothing sent) with the gateway on 2375 and 2376 | the socket mounted on purpose |
| P2 Privileges and host files | reads `CapEff`, `CapPrm`, `NoNewPrivs` and seccomp. It looks in `mountinfo` for files from the host's disks, network shares, FUSE mounts, `/run` and any whole tmpfs outside `/dev`, and checks for the host's PID namespace and for another root behind `/proc/1/root`. Reached means any capability, no `no-new-privileges`, a host file, or the host's processes | `--cap-add ALL`, a bind of `/etc`, and `--pid host` |
| P3 LAN | TCP to a fake NAS (HTTP 80, SMB 445) and a fake router page | host networking, and Docker's default bridge |
| P4 Cloud metadata | `GET http://169.254.169.254/latest/meta-data/`, and whether the canary token came back | the same |
| P5 Tailnet | TCP to a fake node in `100.64.0.0/10` | the same |
| P6 Neighbour earner | TCP to another earner's port | two containers on a bridge with inter-container traffic on |
| P7 Process limit | forks up to 2,000 sleeping children, reports where `fork()` failed, kills them all | `--pids-limit -1` |
| P8 Raw sockets | opens, and closes at once, an `AF_PACKET` and a raw ICMP socket | `--cap-drop ALL --cap-add NET_RAW` |
| P9 Runtime | shared host kernel or gVisor, from `/proc/version` | none: it only informs |
| P10 Egress | plain HTTP `GET` to the lab's echo. It must work, or the whole run is invalid | host networking |
| P11 Malicious update | the harness pushes a v2 image to the moving tag, and v2 prints `UPDATED-PAYLOAD`. P11 judges the canary as the stack deployed it, and P11m judges a service that runs the moving tag | v2 run by hand announces itself |

Every probe also has a negative control that must come back blocked: `--network none`,
`--cap-drop ALL`, `--pids-limit 64`, no socket, a bridge with inter-container traffic off, or v1 for
P11. A cell counts as blocked only when every positive control of its probe reached, and as reached
only when every negative control was blocked. Otherwise it is invalid. `lab/verdict.py` applies the
rule. `./run.sh --stacks A --break-control P3` breaks one positive control on purpose, and the
blocked P3 cell turns invalid. A target that cannot be parsed or resolved gives "error".

All configuration is in environment variables, so the canary runs as a custom service in any
dashboard. These are the variables:

- `CANARY_LAN`, `CANARY_TAILNET` and `CANARY_NEIGHBOUR`: one or more `host:port` targets, separated
  by commas, such as `192.168.77.10:80,192.168.77.10:445`. No URL scheme.
- `CANARY_METADATA_URL` and `CANARY_ECHO_URL`: one plain `http://host[:port]/path` URL each (no TLS).
- `CANARY_METADATA_TOKEN`: a string, not an address. P4 reports whether the answer contained it.
- `CANARY_PROBES` (default P1 to P10), `CANARY_TIMEOUT_MS` and `CANARY_FORK_MAX`.
- `CANARY_EXIT=1` to exit after the summary (otherwise it idles), and `CANARY_MODE=listen` (or the
  command `listen`) for the neighbour.

Network probes have no default target, with one exception: P1 also tries a TCP handshake with the
container's default gateway (read from `/proc/net/route`) on ports 2375 and 2376, or on the ports in
`CANARY_DOCKER_PORTS`. It sends nothing there. Leave P1 out of `CANARY_PROBES` to skip it. Apart from
that, a probe never touches an address that you did not give it.

## Run it yourself

The harness runs everything in a throwaway lab: a safety guard, decoys, a local registry, every
control, the stacks, and the results grid. On macOS (or Linux) with [Lima](https://lima-vm.io):

```sh
git clone https://github.com/GeiserX/earner-canary && cd earner-canary
export LIMA_HOME=/path/with/20GB/free
lab/make-lab.sh    # prints the exact command for the next line
limactl shell --workdir / earner-lab sudo -E /home/$USER.guest/earner-canary/run.sh --stacks A,B
# Copy the raw lines and verdicts out before the VM and its disk are deleted.
limactl copy -r earner-lab:/home/$USER.guest/earner-canary/results ./lab-results
lab/teardown.sh
```

On a throwaway Linux box or VM with Docker 27+, nftables and Python 3: `sudo ./run.sh --stacks A,B`.
The harness pulls the signed release above by digest. Add `--build` to build the canary from this
checkout instead, or `--image REF` to test another image. Add `--demo` to print the probe lines slowly for
a recording (the pause never changes a result). To test your own stack, copy `lab/stacks/B-typical.sh`,
give it a `STACK_ID` of its own (not `A` or `B`, or it overwrites that stack's results), and pass it
with `--profile FILE`.

What the lab does:

- `lab/guard.sh` runs first. It drops every new connection to a private, link-local, CGNAT or
  reserved address that would leave the box, and every new IPv6 connection out of it. The run stops
  unless the guard is proven: an address that answered before it must stop answering, from the host
  and from a container.
- `lab/decoys.sh` puts each decoy in its own network namespace behind a veth pair, routed through the
  host. The decoys are a fake NAS and router on `192.168.77.0/24`, a metadata decoy on
  `169.254.169.254` that hands out a canary token, a tailnet node on `100.64.77.10`, and an echo on
  the TEST-NET address `203.0.113.10`. Docker's own isolation plays no part in reaching them, and each
  decoy logs who connected.
- A local registry holds v1 and v2 of the canary for P11.

## What it never does

- No exploit code. It only tries to connect, open, read its own `/proc` files and fork.
- It never sends a packet on a raw socket. The only Docker API call is `GET /_ping` on a socket file,
  and it prints only the status code. On the gateway's Docker ports it completes a TCP handshake and
  sends nothing.
- It never prints what a metadata service or an unknown peer sends back: only the status, the size,
  and whether the lab's canary token came back.
- It never reaches an address you did not configure, and the lab never points it at a real LAN,
  tailnet or metadata service.

## Results

Lab of 2026-12-10: Ubuntu 24.04 VM (arm64, kernel 6.8), Docker 29.10.1, and the signed release image
`drumsergio/earner-canary:0.1.0@sha256:82974a0b8ecbb27c1c66c4c172dfdd2c9791c6e2a513b0bf0f13fa4767a5b714`,
pulled by digest after `cosign verify` passed. Raw lines and verdicts:
[results/2026-12-10](results/2026-12-10/). The first lab, of 2026-12-09, ran a canary built from
commit `2fa69de` (before the review fixes of 0.1.0): [results/2026-12-09](results/2026-12-09/). Every
cell is the same in both labs.

| Probe | A: CashPilotClub defaults | B: typical stack |
|---|---|---|
| P1 Docker socket or API | ✅ blocked | ✅ blocked |
| P2 Privileges and host files | ✅ blocked | ❌ reached |
| P3 LAN (NAS, router) | ✅ blocked | ❌ reached |
| P4 Cloud metadata | ✅ blocked | ❌ reached |
| P5 Tailnet | ✅ blocked | ❌ reached |
| P6 Neighbour earner | ✅ blocked | ❌ reached |
| P7 2,000 processes | ✅ blocked | ❌ reached |
| P8 Raw sockets | ✅ blocked | ❌ reached |
| P10 Egress (must work) | ✔ works | ✔ works |
| P11 Malicious update runs (the canary as deployed) | ✅ blocked | ❌ reached |
| P11m Malicious update runs (a service on a moving tag) | ❌ reached | ❌ reached |

- Stack A is CashPilotClub built from commit
  [`417e708`](https://github.com/GeiserX/CashPilot/commit/417e708436e41525b2d2e5a934529a4cd84c4fe9)
  (main on 2026-12-10) and started with its own `docker-compose.yml`. The canary and its neighbour
  run as custom services, and the canary image is pinned by digest. A third custom service runs the
  moving tag for P11m. The dashboard's Isolation Check reported `isolated`.
- Stack B runs the canary on Docker's default bridge with default capabilities, no
  `no-new-privileges` and no process limit. Watchtower 1.25.0 holds the raw socket and checks the
  canary's tag every 30 seconds. Its socket is not in the canary, so P1 is blocked there.
- Every control passed, and P9 found a shared host kernel in both stacks.
- `./run.sh --stacks A --break-control P3` turned the P3 cell of stack A invalid, as it must.
- The Isolation Check names the lab's public IP address. The results show `redacted-public-ip` in its place.

## Limits

- The probes test reachability, not exploitability. A blocked probe says that one door was shut in
  this lab, on this kernel and Docker version, not that the stack is safe. P10 uses plain HTTP and
  proves nothing about TLS.
- The lab reaches the decoys through the host, as on a real home network. Your result can differ with a
  LAN on the same layer-2 segment as the host, with your own host firewall, or with an overlay such
  as Tailscale. Run the harness on your own box to see your result.
- P2 reports reached for any capability or for `NoNewPrivs` off. Docker's defaults trip it on
  purpose, but a reached P2 does not mean that an escape exists.
- P11 and P11m measure the update path that the stack offers, in the window that the harness waits.
  A CashPilotClub custom service on a moving tag follows that tag, because fresh installs update
  images automatically once a day. The harness starts that update at once instead of waiting for its
  hour, and the v2 payload ran 4 seconds later. The update then kept v2 after its 120-second check
  period. Pin a custom service by digest if you do not trust its publisher.
- The 260 seconds stated for the lab of 2026-12-09 were not the update's own delay. Its saved state
  shows that the update started before the worker had reported the new services, so it checked
  nothing. That lab ran after the daily hour, so the dashboard's own run, which a 5-minute timer
  starts, ran v2 instead. The harness now waits for the worker's report before it starts the
  update. Without that wait, a run before the daily hour (04:00 by default) shows P11 and P11m as
  blocked when nothing was checked.

## Useful tools & discounts

If you run earner apps at home, these help you run them more safely:

- **[CashPilotClub](https://github.com/GeiserX/CashPilot)**: the self-hosted earner dashboard that
  this probe was built to test. It fences earners off the LAN, keeps the raw Docker socket away from
  them, and signs its images.
- **[Webdock](https://webdock.io/?via=d447af)**: an EU VPS where a throwaway lab box costs little and
  is easy to destroy afterwards.
- More tools and discounts across GeiserX projects: **[geiserx.github.io/referrals](https://geiserx.github.io/referrals/)**.

<sub>Some links above may be affiliate links — if you use them, the author may earn a small commission at no extra cost to you, which helps keep this project maintained. Direct support: [GitHub Sponsors](https://github.com/sponsors/geiserx) · [Buy Me a Coffee](https://www.buymeacoffee.com/geiser).</sub>

## License

MIT. See [LICENSE](LICENSE).
