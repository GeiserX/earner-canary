| Probe | A: CashPilotClub defaults | B: Typical stack (default bridge and caps, Watchtower with the raw socket) |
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

- A runtime (P9): shared host kernel 6.8.0-142-generic (runc or another shared-kernel runtime). Source: https://github.com/GeiserX/CashPilot/commit/b9ea4df631f0aa270acd1640784cc184e7370254 (images built from it; its docker-compose.yml)
- B runtime (P9): shared host kernel 6.8.0-142-generic (runc or another shared-kernel runtime). Source: docker run defaults; nickfedor/watchtower:1.25.0@sha256:319ead263bd498962c50c15fa7ba829cbbda002ca59a059847e72b3668c7f907 --interval 30
- Controls: all passed
