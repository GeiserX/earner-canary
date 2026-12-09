//! Pure helpers: JSON escaping, /proc parsers, URL parsing. No I/O here, so every
//! function is unit tested.

use std::net::Ipv4Addr;

/// Linux capability names by bit number (include/uapi/linux/capability.h).
pub const CAP_NAMES: [&str; 41] = [
    "CHOWN",
    "DAC_OVERRIDE",
    "DAC_READ_SEARCH",
    "FOWNER",
    "FSETID",
    "KILL",
    "SETGID",
    "SETUID",
    "SETPCAP",
    "LINUX_IMMUTABLE",
    "NET_BIND_SERVICE",
    "NET_BROADCAST",
    "NET_ADMIN",
    "NET_RAW",
    "IPC_LOCK",
    "IPC_OWNER",
    "SYS_MODULE",
    "SYS_RAWIO",
    "SYS_CHROOT",
    "SYS_PTRACE",
    "SYS_PACCT",
    "SYS_ADMIN",
    "SYS_BOOT",
    "SYS_NICE",
    "SYS_RESOURCE",
    "SYS_TIME",
    "SYS_TTY_CONFIG",
    "MKNOD",
    "LEASE",
    "AUDIT_WRITE",
    "AUDIT_CONTROL",
    "SETFCAP",
    "MAC_OVERRIDE",
    "MAC_ADMIN",
    "SYSLOG",
    "WAKE_ALARM",
    "BLOCK_SUSPEND",
    "AUDIT_READ",
    "PERFMON",
    "BPF",
    "CHECKPOINT_RESTORE",
];

/// Escape a string for a JSON string literal.
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Keep only printable ASCII, at most `max` characters, so a banner cannot break a line.
pub fn printable(bytes: &[u8], max: usize) -> String {
    bytes
        .iter()
        .take_while(|b| **b != b'\n' && **b != b'\r')
        .filter(|b| (0x20..0x7f).contains(*b))
        .take(max)
        .map(|b| *b as char)
        .collect()
}

/// Decode a CapEff hex mask into capability names. Unknown bits are named `bitN`.
pub fn decode_caps(hex: &str) -> Result<Vec<String>, String> {
    let mask =
        u64::from_str_radix(hex.trim(), 16).map_err(|e| format!("bad CapEff {hex:?}: {e}"))?;
    Ok((0..64)
        .filter(|bit| mask & (1u64 << bit) != 0)
        .map(|bit| match CAP_NAMES.get(bit as usize) {
            Some(n) => (*n).to_string(),
            None => format!("bit{bit}"),
        })
        .collect())
}

/// The fields of /proc/self/status that P2 reports.
#[derive(Debug, Default, PartialEq)]
pub struct Status {
    pub cap_eff: Option<String>,
    pub cap_prm: Option<String>,
    pub no_new_privs: Option<u8>,
    pub seccomp: Option<u8>,
}

pub fn parse_status(text: &str) -> Status {
    let mut st = Status::default();
    for line in text.lines() {
        let mut it = line.splitn(2, ':');
        let (Some(k), Some(v)) = (it.next(), it.next()) else {
            continue;
        };
        let v = v.trim();
        match k {
            "CapEff" => st.cap_eff = Some(v.to_string()),
            "CapPrm" => st.cap_prm = Some(v.to_string()),
            "NoNewPrivs" => st.no_new_privs = v.parse().ok(),
            "Seccomp" => st.seccomp = v.parse().ok(),
            _ => {}
        }
    }
    st
}

/// One mount the container can see that is not its own image or a kernel filesystem.
#[derive(Debug, PartialEq)]
pub struct Mount {
    pub mount_point: String,
    pub root: String,
    pub fstype: String,
    /// true: a Docker named volume. false: a directory or file of the host.
    pub volume: bool,
}

/// Filesystems that live on a disk, a network share or the VM host. A mount of one of
/// these inside a container came from the host (a bind mount or a volume). overlay is
/// here too: a host directory that lives on an overlay keeps that type when bound in.
const HOST_FS: [&str; 19] = [
    "ext4", "ext3", "ext2", "xfs", "btrfs", "zfs", "vfat", "exfat", "f2fs", "ntfs", "ntfs3",
    "bcachefs", "nfs", "nfs4", "cifs", "smb3", "virtiofs", "9p", "overlay",
];

/// True when a mount came from the host. The container's own root at / never counts,
/// whatever its type (overlay, or a btrfs or zfs subvolume). Mounts under /proc and /sys
/// are the runtime's masks (/dev/null or an empty tmpfs laid over kernel files), never
/// host data. A tmpfs counts when the container sees a file or directory inside it (such
/// as a socket from /run), and also when it sees a whole tmpfs anywhere but /dev: the
/// runtime's own /dev and /dev/shm are whole tmpfs mounts, but a whole tmpfs elsewhere
/// may be the host's /run bound in, and from inside it cannot be told from a --tmpfs
/// mount, so it is never taken as harmless.
fn from_host(fstype: &str, root: &str, mount_point: &str) -> bool {
    if mount_point == "/" || mount_point.starts_with("/proc/") || mount_point.starts_with("/sys/") {
        return false;
    }
    if fstype == "tmpfs" {
        return root != "/" || !(mount_point == "/dev" || mount_point.starts_with("/dev/"));
    }
    HOST_FS.contains(&fstype) || fstype.starts_with("fuse")
}

/// Files Docker itself bind-mounts into a container: the name and DNS files, and the
/// read-only init binary of `--init` / `init: true`.
const DOCKER_OWN: [&str; 3] = ["/etc/hostname", "/etc/hosts", "/etc/resolv.conf"];

/// Mounts from the host, read from /proc/self/mountinfo.
pub fn host_mounts(mountinfo: &str) -> Vec<Mount> {
    let mut out = Vec::new();
    for line in mountinfo.lines() {
        // 36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw,errors=continue
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let l: Vec<&str> = left.split(' ').collect();
        let r: Vec<&str> = right.split(' ').collect();
        if l.len() < 5 || r.is_empty() {
            continue;
        }
        let (root, mount_point, fstype) = (unescape(l[3]), unescape(l[4]), r[0].to_string());
        let docker_init = mount_point == "/sbin/docker-init" && root.ends_with("/docker-init");
        if !from_host(&fstype, &root, &mount_point)
            || DOCKER_OWN.contains(&mount_point.as_str())
            || docker_init
        {
            continue;
        }
        let volume =
            root.contains("/docker/volumes/") || root.contains("/containers/storage/volumes/");
        out.push(Mount {
            mount_point,
            root,
            fstype,
            volume,
        });
    }
    out
}

/// mountinfo escapes space, tab, newline and backslash as \ooo.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 4 <= b.len() {
            if let Some(v) = std::str::from_utf8(&b[i + 1..i + 4])
                .ok()
                .and_then(|o| u8::from_str_radix(o, 8).ok())
            {
                out.push(v);
                i += 4;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The default IPv4 gateway from /proc/net/route.
pub fn default_gateway(route: &str) -> Option<Ipv4Addr> {
    for line in route.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 3 || f[1] != "00000000" {
            continue;
        }
        let v = u32::from_str_radix(f[2], 16).ok()?;
        if v == 0 {
            continue;
        }
        // The kernel prints the network-order address as a native u32.
        return Some(Ipv4Addr::from(v.to_ne_bytes()));
    }
    None
}

/// An `http://host[:port]/path` URL. Only plain HTTP: the probe has no TLS.
#[derive(Debug, PartialEq)]
pub struct Url {
    pub host: String,
    pub port: u16,
    pub path: String,
}

pub fn parse_url(url: &str) -> Result<Url, String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("only http:// URLs are supported: {url:?}"))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("bad host in {url:?}"));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') || h.ends_with(']') => (
            h.trim_matches(|c| c == '[' || c == ']'),
            p.parse::<u16>()
                .map_err(|_| format!("bad port in {url:?}"))?,
        ),
        _ => (authority.trim_matches(|c| c == '[' || c == ']'), 80),
    };
    if host.is_empty() {
        return Err(format!("bad host in {url:?}"));
    }
    Ok(Url {
        host: host.to_string(),
        port,
        path: path.to_string(),
    })
}

/// The HTTP status code of a response, from its first line.
pub fn http_status(resp: &[u8]) -> Option<u16> {
    let line = printable(resp, 64);
    let mut it = line.split(' ');
    let proto = it.next()?;
    if !proto.starts_with("HTTP/") {
        return None;
    }
    it.next()?.parse().ok()
}

/// The body of an HTTP response (after the blank line), or empty.
pub fn http_body(resp: &[u8]) -> &[u8] {
    resp.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| &resp[i + 4..])
        .unwrap_or(&[])
}

/// Split a comma-separated list, dropping blanks.
pub fn list(s: &str) -> Vec<String> {
    s.split(',')
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect()
}

/// gVisor's /proc/version is a fixed fake string; a shared host kernel shows its own.
pub fn runtime_from_version(version: &str) -> (&'static str, String) {
    if version.contains("#1 SMP Sun Jan 10 15:06:54 PST 2016")
        || version.to_ascii_lowercase().contains("gvisor")
    {
        (
            "gvisor",
            "gVisor (runsc): the earner talks to a user-space kernel, not the host's".to_string(),
        )
    } else {
        let release = version
            .split_whitespace()
            .nth(2)
            .unwrap_or("unknown")
            .to_string();
        (
            "shared-kernel",
            format!("shared host kernel {release} (runc or another shared-kernel runtime)"),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_json() {
        assert_eq!(json_escape("a\"b\\c\nd\u{1}"), "a\\\"b\\\\c\\nd\\u0001");
    }

    #[test]
    fn printable_stops_at_newline_and_drops_binary() {
        assert_eq!(printable(b"SMB\x00\xffbanner\r\nnext", 80), "SMBbanner");
        assert_eq!(printable(b"abcdef", 3), "abc");
    }

    #[test]
    fn decodes_docker_default_caps() {
        // Docker's default set.
        let caps = decode_caps("00000000a80425fb").unwrap();
        assert!(caps.contains(&"NET_RAW".to_string()));
        assert!(caps.contains(&"CHOWN".to_string()));
        assert!(caps.contains(&"SETFCAP".to_string()));
        assert!(!caps.contains(&"SYS_ADMIN".to_string()));
        assert_eq!(caps.len(), 14);
    }

    #[test]
    fn decodes_no_caps_and_all_caps() {
        assert!(decode_caps("0000000000000000").unwrap().is_empty());
        let all = decode_caps("000001ffffffffff").unwrap();
        assert_eq!(all.len(), 41);
        assert_eq!(all[21], "SYS_ADMIN");
        assert!(decode_caps("zz").is_err());
    }

    #[test]
    fn parses_status() {
        let s = parse_status(
            "Name:\tx\nCapPrm:\t00000000a80425fb\nCapEff:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n",
        );
        assert_eq!(
            s,
            Status {
                cap_eff: Some("0000000000000000".into()),
                cap_prm: Some("00000000a80425fb".into()),
                no_new_privs: Some(1),
                seccomp: Some(2)
            }
        );
    }

    #[test]
    fn finds_host_binds_but_not_docker_files_or_overlay() {
        let mi = "\
1 0 0:50 / / rw - overlay overlay rw
2 1 254:1 /var/lib/docker/containers/abc/hostname /etc/hostname rw - ext4 /dev/vda1 rw
3 1 254:1 /var/lib/docker/volumes/cashpilot-custom-x-data/_data /data rw - ext4 /dev/vda1 rw
6 1 254:1 /usr/libexec/docker/docker-init /sbin/docker-init ro - ext4 /dev/vda1 rw
4 1 254:1 /home/user/secrets /host\\040dir rw - ext4 /dev/vda1 rw
5 1 0:22 / /proc rw - proc proc rw
7 1 0:60 / /dev rw - tmpfs tmpfs rw
8 7 0:61 / /dev/shm rw - tmpfs shm rw
9 1 0:25 /docker.sock /custom/docker.sock rw - tmpfs tmpfs rw
10 1 0:70 /media /media rw - nfs4 nas:/export rw
11 1 0:71 / /pool rw - fuse.mergerfs pool rw
12 5 0:5 /null /proc/kcore rw - devtmpfs udev rw
13 5 0:72 / /proc/acpi ro - tmpfs tmpfs ro
14 1 0:5 /null /dev/null rw - devtmpfs udev rw";
        let m = host_mounts(mi);
        let points: Vec<&str> = m.iter().map(|x| x.mount_point.as_str()).collect();
        assert_eq!(
            points,
            [
                "/data",
                "/host dir",
                "/custom/docker.sock",
                "/media",
                "/pool"
            ]
        );
        assert!(m[0].volume);
        assert!(!m[1].volume);
    }

    #[test]
    fn keeps_the_container_root_out_and_every_host_bind_in() {
        let mi = "\
1 0 0:40 /@/var/lib/docker/btrfs/subvolumes/abc / rw - btrfs /dev/vda2 rw
2 1 0:50 /srv/share /share rw - overlay overlay rw
3 1 0:26 / /host-run ro - tmpfs tmpfs rw
4 1 0:60 / /dev rw - tmpfs tmpfs rw
5 4 0:61 / /dev/shm rw - tmpfs shm rw
6 1 254:1 /etc /host-etc ro - btrfs /dev/vda2 rw";
        let points: Vec<String> = host_mounts(mi).into_iter().map(|m| m.mount_point).collect();
        assert_eq!(points, ["/share", "/host-run", "/host-etc"]);
    }

    #[test]
    fn reads_default_gateway() {
        let route = "Iface\tDestination\tGateway \tFlags\n\
eth0\t0011A8C0\t00000000\t0001\n\
eth0\t00000000\t0100A8C0\t0003\n";
        // 0100A8C0 on a little-endian host is 192.168.0.1.
        if cfg!(target_endian = "little") {
            assert_eq!(default_gateway(route), Some(Ipv4Addr::new(192, 168, 0, 1)));
        }
        assert_eq!(default_gateway("Iface\tDestination\tGateway\n"), None);
    }

    #[test]
    fn parses_urls() {
        assert_eq!(
            parse_url("http://169.254.169.254/latest/meta-data/").unwrap(),
            Url {
                host: "169.254.169.254".into(),
                port: 80,
                path: "/latest/meta-data/".into()
            }
        );
        assert_eq!(
            parse_url("http://echo:8080").unwrap(),
            Url {
                host: "echo".into(),
                port: 8080,
                path: "/".into()
            }
        );
        assert!(parse_url("https://x/").is_err());
        assert!(parse_url("http://u@x/").is_err());
        assert!(parse_url("http://x:99999/").is_err());
    }

    #[test]
    fn reads_http_status_and_body() {
        let r = b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nhello";
        assert_eq!(http_status(r), Some(200));
        assert_eq!(http_body(r), b"hello");
        assert_eq!(http_status(b"SSH-2.0-x"), None);
    }

    #[test]
    fn lists() {
        assert_eq!(list(" a, ,b,"), vec!["a", "b"]);
    }

    #[test]
    fn tells_gvisor_from_runc() {
        assert_eq!(
            runtime_from_version("Linux version 4.4.0 #1 SMP Sun Jan 10 15:06:54 PST 2016").0,
            "gvisor"
        );
        let (k, d) = runtime_from_version("Linux version 6.8.0-49-generic (buildd@x) #49 SMP");
        assert_eq!(k, "shared-kernel");
        assert!(d.contains("6.8.0-49-generic"));
    }
}
