# Changelog

## Unreleased

- Lab: stack A waits until the CashPilotClub worker has reported the custom services before it
  starts the image update. An update started earlier checked nothing, so P11 and P11m read
  blocked when the lab ran before the dashboard's daily hour.
- Results of 2026-12-10 with the signed 0.1.0 image, and the lab's public IP redacted from the
  Isolation Check of both labs.

## 0.1.0

- First release: probes P1 to P10 (Docker socket, privileges and host files, LAN, cloud metadata,
  tailnet, neighbour, bounded fork, raw sockets, runtime, egress), the P11 update payload, and a
  `listen` mode for the neighbour decoy.
- `run.sh` and `lab/`: a Lima lab, a safety guard, decoys in network namespaces, a local registry,
  positive and negative controls for every probe, and the results grid.
