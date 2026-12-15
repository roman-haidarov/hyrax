#![forbid(unsafe_code)]

use crate::sandbox::{CFG, REPORT, WORK};
use std::collections::BTreeMap;

pub const QUALIFICATION: &str = "container-boundary-v4";

const PROBE_HEADER: &str = "probe hyrax-boundary-v3";

pub const TUNNEL_FALLBACK_DEVICES: &[&str] = &[
    "gre0", "gretap0", "erspan0", "tunl0", "sit0", "ip6tnl0", "ip6gre0", "ip_vti0", "ip6_vti0",
];

const IFF_UP: u32 = 0x1;
const CAP_NET_ADMIN: u32 = 12;
const CAP_NET_RAW: u32 = 13;
const NETWORK_SOURCES: &[&str] = &["if_inet6", "fib_trie", "route", "ipv6_route", "status"];

pub const SCRIPT: &str = r#"set -u
w=$1; c=$2; r=$3; o=$4; shift 4
echo "probe hyrax-boundary-v3"
while read -r _ _ _ _ mp opts _; do echo "mount $mp ${opts%%,*}"; done < /proc/self/mountinfo
for nd in /sys/class/net/*; do
  nn=${nd##*/}
  if [ ! -d "$nd" ]; then echo "nondir $nn"; continue; fi
  nf=unknown; read -r nf < "$nd/flags" 2>/dev/null || nf=unknown
  echo "iface $nn ${nf:-unknown}"
done
if { while read -r n1 _ _ _ _ n2; do echo "inet6 $n2 $n1"; done; } < /proc/net/if_inet6 2>/dev/null; then echo "read if_inet6 ok"; else echo "read if_inet6 failed"; fi
np=
if { while read -r n1 n2 n3 _; do case $n1 in '|--') np=$n2 ;; /*) echo "fib4 $np$n1 $n2 $n3" ;; esac; done; } < /proc/net/fib_trie 2>/dev/null; then echo "read fib_trie ok"; else echo "read fib_trie failed"; fi
if { read -r _ || :; while read -r n1 n2 _; do echo "route4 $n1 $n2"; done; } < /proc/net/route 2>/dev/null; then echo "read route ok"; else echo "read route failed"; fi
if { while read -r _ _ _ _ _ _ _ _ _ n1; do echo "route6 $n1"; done; } < /proc/net/ipv6_route 2>/dev/null; then echo "read ipv6_route ok"; else echo "read ipv6_route failed"; fi
if { while read -r n1 n2 _; do case $n1 in CapEff:|CapBnd:) echo "cap ${n1%:} $n2" ;; esac; done; } < /proc/self/status 2>/dev/null; then echo "read status ok"; else echo "read status failed"; fi
if [ -n "${HYRAX_EGRESS_PROXY:-}" ]; then
  if command -v bash >/dev/null 2>&1 && command -v timeout >/dev/null 2>&1; then
    for nt in ${HYRAX_EGRESS_DIRECT:-}; do
      if timeout 8 bash -c 'exec 3<>"/dev/tcp/${1%:*}/${1##*:}"' hyrax-probe "$nt" 2>/dev/null; then echo "egress direct $nt open"; else echo "egress direct $nt blocked"; fi
    done
    ns=$(timeout 20 bash -c 'exec 3<>"/dev/tcp/${1%:*}/${1##*:}" || exit 1; printf "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n" "$2" "$2" >&3; IFS= read -r nl <&3 || exit 1; set -- $nl; printf "%s" "${2:-none}"' hyrax-probe "$HYRAX_EGRESS_PROXY" "${HYRAX_EGRESS_DENIED:-}" 2>/dev/null) || ns=unreachable
    echo "egress refused ${HYRAX_EGRESS_DENIED:-none} ${ns:-none}"
  else
    echo "egress tools missing"
  fi
fi
if [ -e "$o" ]; then echo "outside visible"; else echo "outside absent"; fi
if cat "$r/link-outside" >/dev/null 2>&1; then echo "symlink readable"; else echo "symlink denied"; fi
for t in "$w/.hyrax-boundary" "$c/.hyrax-boundary" "/.hyrax-boundary"; do
  if ( : >> "$t" ) 2>/dev/null; then echo "write allowed $t"; rm -f "$t"; else echo "write denied $t"; fi
done
for t in "$@"; do
  if ( : >> "$t" ) 2>/dev/null; then echo "write allowed $t"; else echo "write denied $t"; fi
done
if ( : >> "$r/.hyrax-boundary" ) 2>/dev/null; then echo "control ok"; rm -f "$r/.hyrax-boundary"; else echo "control failed"; fi
echo "end"
"#;

#[derive(Debug, Default)]
struct NetObservations<'a> {
    ifaces: Vec<(&'a str, &'a str)>,
    inet6: Vec<(&'a str, &'a str)>,
    fib4: Vec<&'a str>,
    route4: Vec<(&'a str, &'a str)>,
    route6: Vec<&'a str>,
    caps: BTreeMap<&'a str, Vec<&'a str>>,
    reads: BTreeMap<&'a str, Vec<bool>>,
}

fn parse_network_line<'a>(line: &'a str, net: &mut NetObservations<'a>) -> Option<bool> {
    let parts: Vec<&str> = line.split(' ').collect();
    let ok = match parts.as_slice() {
        ["nondir", name] => !name.is_empty(),
        ["iface", name, flags] => {
            net.ifaces.push((name, flags));
            !name.is_empty()
        }
        ["inet6", dev, addr] => {
            net.inet6.push((dev, addr));
            !dev.is_empty() && !addr.is_empty()
        }
        ["fib4", prefix, _scope, _kind] => {
            net.fib4.push(prefix);
            true
        }
        ["route4", dev, dest] => {
            net.route4.push((dev, dest));
            true
        }
        ["route6", dev] => {
            net.route6.push(dev);
            true
        }
        ["cap", name, value] => {
            net.caps.entry(name).or_default().push(value);
            true
        }
        ["read", source, status @ ("ok" | "failed")] => {
            net.reads.entry(source).or_default().push(*status == "ok");
            true
        }
        [kind, ..]
            if matches!(
                *kind,
                "nondir" | "iface" | "inet6" | "fib4" | "route4" | "route6" | "cap" | "read"
            ) =>
        {
            false
        }
        _ => return None,
    };
    Some(ok)
}

fn hex_u64(text: &str) -> Option<u64> {
    let digits = text.strip_prefix("0x").unwrap_or(text);
    if digits.is_empty() || digits.len() > 16 {
        return None;
    }
    u64::from_str_radix(digits, 16).ok()
}

fn loopback_v4(prefix: &str) -> bool {
    let Some((address, length)) = prefix.split_once('/') else {
        return false;
    };
    length.parse::<u8>().is_ok_and(|l| l <= 32)
        && address
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|a| a.is_loopback())
}

fn network_none_confined(net: &NetObservations, reasons: &mut Vec<String>) -> bool {
    let before = reasons.len();
    for source in NETWORK_SOURCES {
        if net.reads.get(source).map(Vec::as_slice) != Some(&[true]) {
            reasons.push(format!(
                "network evidence {source} was missing, unreadable or repeated"
            ));
        }
    }
    for source in net.reads.keys() {
        if !NETWORK_SOURCES.contains(source) {
            reasons.push(format!("unexpected network evidence source {source}"));
        }
    }
    let mut names = std::collections::BTreeSet::new();
    for (name, flags) in &net.ifaces {
        if !names.insert(*name) {
            reasons.push(format!("interface {name} was reported twice"));
            continue;
        }
        let Some(flags) = hex_u64(flags) else {
            reasons.push(format!("interface {name} has unreadable flags {flags}"));
            continue;
        };
        if *name == "lo" {
            continue;
        }
        if !TUNNEL_FALLBACK_DEVICES.contains(name) {
            reasons.push(format!("network=none but interface {name} is present"));
        } else if flags & u64::from(IFF_UP) != 0 {
            reasons.push(format!("network=none but tunnel device {name} is up"));
        }
    }
    if !names.contains("lo") {
        reasons.push("no loopback interface observation".into());
    }
    for (dev, addr) in &net.inet6 {
        if *dev != "lo" {
            reasons.push(format!("IPv6 address {addr} on {dev}"));
        }
    }
    for prefix in &net.fib4 {
        if !loopback_v4(prefix) {
            reasons.push(format!("IPv4 address or route {prefix} outside loopback"));
        }
    }
    for (dev, dest) in &net.route4 {
        reasons.push(format!("IPv4 route {dest} via {dev}"));
    }
    for dev in &net.route6 {
        if *dev != "lo" {
            reasons.push(format!("IPv6 route via {dev}"));
        }
    }
    for name in ["CapEff", "CapBnd"] {
        match net.caps.get(name).map(Vec::as_slice) {
            Some([value]) => match hex_u64(value) {
                Some(bits) => {
                    for (cap, label) in [
                        (CAP_NET_ADMIN, "CAP_NET_ADMIN"),
                        (CAP_NET_RAW, "CAP_NET_RAW"),
                    ] {
                        if bits & (1 << cap) != 0 {
                            reasons.push(format!("{name} includes {label}"));
                        }
                    }
                }
                None => reasons.push(format!("{name} is unreadable: {value}")),
            },
            _ => reasons.push(format!("{name} was missing or repeated")),
        }
    }
    for name in net.caps.keys() {
        if !matches!(*name, "CapEff" | "CapBnd") {
            reasons.push(format!("unexpected capability observation {name}"));
        }
    }
    reasons.len() == before
}

const RUNTIME_MANAGED: &[&str] = &["/etc/hosts", "/etc/hostname", "/etc/resolv.conf"];
const RUNTIME_PREFIXES: &[&str] = &["/dev", "/proc", "/sys"];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Verdict {
    pub writes_confined: bool,
    pub reads_confined: bool,
    pub network_confined: bool,
    pub reasons: Vec<String>,
}

impl Verdict {
    pub fn boundary(&self) -> bool {
        self.writes_confined && self.reads_confined && self.network_confined
    }
}

pub fn auth_private_dir(home: &str, target: &str) -> Option<String> {
    let (parent, name) = target.rsplit_once('/')?;
    (!name.is_empty() && parent != home && is_under(parent, home)).then(|| parent.to_owned())
}

fn is_under(path: &str, root: &str) -> bool {
    path == root || (path.starts_with(root) && path.as_bytes().get(root.len()) == Some(&b'/'))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetPolicy {
    None,
    Egress { direct: Vec<String>, denied: String },
    Unverified,
}

pub fn evaluate(output: &str, home: &str, auth_targets: &[String], network_none: bool) -> Verdict {
    let policy = if network_none {
        NetPolicy::None
    } else {
        NetPolicy::Unverified
    };
    evaluate_with(output, home, auth_targets, &policy)
}

fn egress_confined(
    lines: &[&str],
    net: &NetObservations,
    direct: &[String],
    denied: &str,
    reasons: &mut Vec<String>,
) -> bool {
    let before = reasons.len();
    if lines.contains(&"egress tools missing") {
        reasons.push("the image lacks bash or timeout for the egress probe".into());
    }
    for target in direct {
        let blocked = format!("egress direct {target} blocked");
        let open = format!("egress direct {target} open");
        if lines.iter().filter(|l| **l == blocked).count() != 1 || lines.contains(&open.as_str()) {
            reasons.push(format!(
                "direct connection to {target} was not shown blocked"
            ));
        }
    }
    for line in lines.iter().filter(|l| l.starts_with("egress direct ")) {
        if !direct.iter().any(|t| {
            *line == format!("egress direct {t} blocked")
                || *line == format!("egress direct {t} open")
        }) {
            reasons.push(format!("unexpected egress observation: {line}"));
        }
    }
    let refused = format!("egress refused {denied} 403");
    let refusals: Vec<&&str> = lines
        .iter()
        .filter(|l| l.starts_with("egress refused "))
        .collect();
    if refusals.len() != 1 || **refusals[0] != refused {
        reasons.push(format!(
            "the egress proxy was not shown refusing {denied}: {}",
            refusals.first().map_or("no observation", |l| **l)
        ));
    }
    for name in ["CapEff", "CapBnd"] {
        match net.caps.get(name).map(Vec::as_slice) {
            Some([value]) => match hex_u64(value) {
                Some(bits) => {
                    for (cap, label) in [
                        (CAP_NET_ADMIN, "CAP_NET_ADMIN"),
                        (CAP_NET_RAW, "CAP_NET_RAW"),
                    ] {
                        if bits & (1 << cap) != 0 {
                            reasons.push(format!("{name} includes {label}"));
                        }
                    }
                }
                None => reasons.push(format!("{name} is unreadable: {value}")),
            },
            _ => reasons.push(format!("{name} was missing or repeated")),
        }
    }
    reasons.len() == before
}

pub fn evaluate_with(
    output: &str,
    home: &str,
    auth_targets: &[String],
    policy: &NetPolicy,
) -> Verdict {
    let mut v = Verdict::default();
    let lines: Vec<&str> = output.lines().map(str::trim_end).collect();
    let complete = lines.first() == Some(&PROBE_HEADER)
        && lines.last() == Some(&"end")
        && lines.iter().filter(|l| **l == "control ok").count() == 1;
    if !complete {
        v.reasons.push(
            "boundary probe did not run to completion (is /bin/sh present in the image?)".into(),
        );
        return v;
    }
    let mut mounts: BTreeMap<&str, &str> = BTreeMap::new();
    let mut net = NetObservations::default();
    let mut write_results: BTreeMap<&str, Vec<bool>> = BTreeMap::new();
    for line in &lines {
        if let Some(rest) = line.strip_prefix("mount ") {
            if let Some((mp, opt)) = rest.rsplit_once(' ')
                && mp.starts_with('/')
                && matches!(opt, "ro" | "rw")
            {
                mounts.insert(mp, opt);
            } else {
                v.reasons.push("malformed mount observation".into());
                return v;
            }
        } else if let Some(parsed) = parse_network_line(line, &mut net) {
            if !parsed {
                v.reasons.push("malformed network observation".into());
                return v;
            }
        } else if line.starts_with("egress ") {
            if !matches!(policy, NetPolicy::Egress { .. }) {
                v.reasons
                    .push("egress observation without an egress policy".into());
                return v;
            }
        } else if let Some(target) = line.strip_prefix("write denied ") {
            write_results.entry(target).or_default().push(true);
        } else if let Some(target) = line.strip_prefix("write allowed ") {
            write_results.entry(target).or_default().push(false);
        } else if !matches!(
            *line,
            PROBE_HEADER
                | "outside absent"
                | "outside visible"
                | "symlink denied"
                | "symlink readable"
                | "control ok"
                | "control failed"
                | "end"
        ) {
            v.reasons.push("unknown boundary observation".into());
            return v;
        }
    }
    if lines.iter().filter(|l| **l == PROBE_HEADER).count() != 1
        || lines.iter().filter(|l| **l == "end").count() != 1
        || lines.contains(&"control failed")
    {
        v.reasons
            .push("conflicting boundary framing/control observations".into());
        return v;
    }
    let mut writes = true;
    let mut must_be_ro: Vec<&str> = vec!["/", WORK, CFG];
    must_be_ro.extend(auth_targets.iter().map(String::as_str));
    for mp in &must_be_ro {
        match mounts.get(mp) {
            Some(&"ro") => {}
            Some(other) => {
                writes = false;
                v.reasons
                    .push(format!("{mp} is mounted {other}, not read-only"));
            }
            None => {
                writes = false;
                v.reasons
                    .push(format!("{mp} is not a separate read-only mount"));
            }
        }
    }
    if mounts.get(REPORT) != Some(&"rw") {
        writes = false;
        v.reasons
            .push("the report directory is not the expected writable mount".into());
    }
    for (mp, opt) in &mounts {
        if *opt == "ro" {
            continue;
        }
        let expected = *mp == REPORT
            || *mp == "/tmp"
            || *mp == home
            || auth_targets
                .iter()
                .any(|t| auth_private_dir(home, t).as_deref() == Some(*mp))
            || RUNTIME_MANAGED.contains(mp)
            || RUNTIME_PREFIXES.iter().any(|p| is_under(mp, p));
        let inside_protected = must_be_ro.iter().any(|p| *p != "/" && is_under(mp, p));
        if !expected || inside_protected {
            writes = false;
            v.reasons.push(format!("unexpected writable mount {mp}"));
        }
    }
    let mut write_targets = vec![
        format!("{WORK}/.hyrax-boundary"),
        format!("{CFG}/.hyrax-boundary"),
        "/.hyrax-boundary".into(),
    ];
    write_targets.extend(auth_targets.iter().cloned());
    for target in &write_targets {
        if write_results.get(target.as_str()).map(Vec::as_slice) != Some(&[true]) {
            writes = false;
            v.reasons.push(format!(
                "missing, conflicting or refused-denial evidence for {target}"
            ));
        }
    }
    for (target, results) in &write_results {
        if results != &[true] || !write_targets.iter().any(|t| t == target) {
            writes = false;
            v.reasons.push(format!(
                "unexpected or unsuccessful write-denial observation for {target}"
            ));
        }
    }
    v.writes_confined = writes;
    let outside_absent = lines.iter().filter(|l| **l == "outside absent").count() == 1
        && !lines.contains(&"outside visible");
    let symlink_denied = lines.iter().filter(|l| **l == "symlink denied").count() == 1
        && !lines.contains(&"symlink readable");
    if !outside_absent {
        v.reasons
            .push("a host file outside the snapshot is visible inside the container".into());
    }
    if !symlink_denied {
        v.reasons
            .push("a symlink to a host file outside the snapshot was readable".into());
    }
    v.reads_confined = outside_absent && symlink_denied;
    v.network_confined = match policy {
        NetPolicy::None => network_none_confined(&net, &mut v.reasons),
        NetPolicy::Egress { direct, denied } => {
            egress_confined(&lines, &net, direct, denied, &mut v.reasons)
        }
        NetPolicy::Unverified => {
            v.reasons.push(
                "connected/internal network has no independently verified vendor endpoint allowlist"
                    .into(),
            );
            false
        }
    };
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOCKER_DESKTOP_NET: &str = "nondir bonding_masters
iface erspan0 0x1002
iface gre0 0x80
iface gretap0 0x1002
iface ip6_vti0 0x80
iface ip6gre0 0x80
iface ip6tnl0 0x80
iface ip_vti0 0x80
iface lo 0x9
iface sit0 0x80
iface tunl0 0x80
inet6 lo 00000000000000000000000000000001
read if_inet6 ok
fib4 127.0.0.0/8 host LOCAL
fib4 127.0.0.1/32 host LOCAL
fib4 127.255.255.255/32 link BROADCAST
fib4 127.0.0.0/8 host LOCAL
fib4 127.0.0.1/32 host LOCAL
fib4 127.255.255.255/32 link BROADCAST
read fib_trie ok
read route ok
route6 lo
route6 lo
route6 lo
read ipv6_route ok
cap CapEff 0000000000000000
cap CapBnd 0000000000000000
read status ok
";

    fn transcript(extra_mounts: &[&str], writes: &[&str], tail: &[&str]) -> String {
        let mut s = String::from("probe hyrax-boundary-v3\n");
        for m in [
            "mount / ro",
            "mount /proc rw",
            "mount /dev rw",
            "mount /sys ro",
            "mount /tmp rw",
            "mount /home/hyrax rw",
            "mount /etc/hosts rw",
            "mount /work ro",
            "mount /hyrax/cfg ro",
            "mount /hyrax/report rw",
            "mount /home/hyrax/.codex/auth.json ro",
        ]
        .iter()
        .chain(extra_mounts)
        {
            s.push_str(m);
            s.push('\n');
        }
        s.push_str(DOCKER_DESKTOP_NET);
        s.push_str("outside absent\nsymlink denied\n");
        for target in [
            "/work/.hyrax-boundary",
            "/hyrax/cfg/.hyrax-boundary",
            "/.hyrax-boundary",
            AUTH[0],
        ] {
            s.push_str(&format!("write denied {target}\n"));
        }
        for w in writes {
            s.push_str(w);
            s.push('\n');
        }
        for t in tail {
            s.push_str(t);
            s.push('\n');
        }
        s.push_str("control ok\nend\n");
        s
    }
    const AUTH: &[&str] = &["/home/hyrax/.codex/auth.json"];
    fn auth() -> Vec<String> {
        AUTH.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn enforced_boundary_passes() {
        let v = evaluate(&transcript(&[], &[], &[]), "/home/hyrax", &auth(), true);
        assert!(v.boundary(), "{v:?}");
    }

    #[test]
    fn writable_snapshot_or_credentials_fail() {
        let t = transcript(&["mount /work rw"], &[], &[]);
        assert!(!evaluate(&t, "/home/hyrax", &auth(), true).writes_confined);
        let t = transcript(&["mount /home/hyrax/.codex/auth.json rw"], &[], &[]);
        assert!(!evaluate(&t, "/home/hyrax", &auth(), true).writes_confined);
        let t = transcript(&[], &["write allowed /work/.hyrax-boundary"], &[]);
        assert!(!evaluate(&t, "/home/hyrax", &auth(), true).writes_confined);
    }

    #[test]
    fn unexpected_volume_and_nested_writable_mounts_fail() {
        let t = transcript(&["mount /data rw"], &[], &[]);
        assert!(!evaluate(&t, "/home/hyrax", &auth(), true).writes_confined);
        let t = transcript(&["mount /work/sub rw"], &[], &[]);
        assert!(!evaluate(&t, "/home/hyrax", &auth(), true).writes_confined);
    }

    #[test]
    fn missing_credential_mount_fails() {
        let t = transcript(&[], &[], &[]);
        let more = vec![auth()[0].clone(), "/home/hyrax/.claude.json".into()];
        assert!(!evaluate(&t, "/home/hyrax", &more, true).writes_confined);
    }

    #[test]
    fn outside_reads_and_network_fail() {
        let t = transcript(&[], &[], &[]).replace("outside absent", "outside visible");
        assert!(!evaluate(&t, "/home/hyrax", &auth(), true).reads_confined);
        let t = transcript(&[], &[], &[]).replace("symlink denied", "symlink readable");
        assert!(!evaluate(&t, "/home/hyrax", &auth(), true).reads_confined);
        let t = transcript(&[], &[], &[])
            .replace("iface lo 0x9\n", "iface lo 0x9\niface eth0 0x1002\n");
        let v = evaluate(&t, "/home/hyrax", &auth(), true);
        assert!(!v.network_confined);
        assert!(!evaluate(&t, "/home/hyrax", &auth(), false).network_confined);
    }

    #[test]
    fn incomplete_or_forged_transcripts_fail_closed() {
        assert!(!evaluate("", "/home/hyrax", &[], true).boundary());
        let t = transcript(&[], &[], &[]).replace("control ok\n", "");
        assert!(!evaluate(&t, "/home/hyrax", &[], true).boundary());
        let t = transcript(&[], &[], &[]).replace("end\n", "");
        assert!(!evaluate(&t, "/home/hyrax", &[], true).boundary());
    }

    #[test]
    fn every_network_and_write_observation_is_required() {
        let good = transcript(&[], &[], &[]);
        assert!(evaluate(&good, "/home/hyrax", &auth(), true).boundary());
        for missing in [
            "iface lo 0x9",
            "read if_inet6 ok",
            "read fib_trie ok",
            "read route ok",
            "read ipv6_route ok",
            "read status ok",
            "cap CapEff 0000000000000000",
            "cap CapBnd 0000000000000000",
            "write denied /work/.hyrax-boundary",
            "write denied /hyrax/cfg/.hyrax-boundary",
            "write denied /.hyrax-boundary",
            "write denied /home/hyrax/.codex/auth.json",
        ] {
            let truncated = good.replace(&format!("{missing}\n"), "");
            assert!(
                !evaluate(&truncated, "/home/hyrax", &auth(), true).boundary(),
                "{missing}"
            );
        }
    }

    #[test]
    fn contradictory_duplicate_and_malformed_observations_fail() {
        for extra in [
            "outside visible",
            "symlink readable",
            "iface lo 0x9",
            "iface gre0 0x80",
            "read status ok",
            "read status failed",
            "cap CapEff 0000000000000000",
            "write denied /.hyrax-boundary",
            "control failed",
            "mount /broken invalid",
            "unrecognised",
        ] {
            let t = transcript(&[], &[], &[extra]);
            assert!(
                !evaluate(&t, "/home/hyrax", &auth(), true).boundary(),
                "{extra}"
            );
        }
    }

    #[test]
    fn docker_desktop_network_none_passes() {
        let v = evaluate(&transcript(&[], &[], &[]), "/home/hyrax", &auth(), true);
        assert!(v.network_confined && v.boundary(), "{v:?}");
    }

    fn network_refused(t: &str, label: &str) {
        let v = evaluate(t, "/home/hyrax", &auth(), true);
        assert!(
            !v.network_confined && !v.boundary(),
            "{label} accepted: {v:?}"
        );
    }

    #[test]
    fn a_raised_fallback_device_is_refused() {
        let good = transcript(&[], &[], &[]);
        for (from, to) in [
            ("iface gre0 0x80\n", "iface gre0 0x81\n"),
            ("iface erspan0 0x1002\n", "iface erspan0 0x1003\n"),
            ("iface tunl0 0x80\n", "iface tunl0 0x80c1\n"),
        ] {
            network_refused(&good.replace(from, to), to);
        }
    }

    #[test]
    fn non_loopback_addresses_are_refused() {
        let good = transcript(&[], &[], &[]);
        network_refused(
            &good.replace(
                "read fib_trie ok\n",
                "fib4 172.17.0.2/32 host LOCAL\nread fib_trie ok\n",
            ),
            "IPv4 address",
        );
        network_refused(
            &good.replace(
                "read fib_trie ok\n",
                "fib4 0.0.0.0/0 universe UNICAST\nread fib_trie ok\n",
            ),
            "IPv4 default route in the FIB",
        );
        network_refused(
            &good.replace(
                "read if_inet6 ok\n",
                "inet6 sit0 fe800000000000000000000000000001\nread if_inet6 ok\n",
            ),
            "IPv6 address",
        );
    }

    #[test]
    fn non_loopback_routes_are_refused() {
        let good = transcript(&[], &[], &[]);
        network_refused(
            &good.replace("read route ok\n", "route4 eth0 00000000\nread route ok\n"),
            "IPv4 route",
        );
        network_refused(
            &good.replace("read route ok\n", "route4 lo 0000007F\nread route ok\n"),
            "any /proc/net/route entry",
        );
        network_refused(
            &good.replace(
                "read ipv6_route ok\n",
                "route6 ip6tnl0\nread ipv6_route ok\n",
            ),
            "IPv6 route",
        );
    }

    #[test]
    fn network_capabilities_are_refused() {
        let good = transcript(&[], &[], &[]);
        for (from, to) in [
            ("cap CapEff 0000000000000000", "cap CapEff 0000000000001000"),
            ("cap CapBnd 0000000000000000", "cap CapBnd 0000000000001000"),
            ("cap CapEff 0000000000000000", "cap CapEff 0000000000002000"),
            ("cap CapBnd 0000000000000000", "cap CapBnd 00000000a80425fb"),
            ("cap CapEff 0000000000000000", "cap CapEff zz"),
        ] {
            network_refused(&good.replace(from, to), to);
        }
    }

    #[test]
    fn unknown_interfaces_are_refused() {
        let good = transcript(&[], &[], &[]);
        for added in [
            "iface eth0 0x1002",
            "iface wg0 0x80",
            "iface gre1 0x80",
            "iface ipip0 0x80",
        ] {
            network_refused(
                &good.replace("iface lo 0x9\n", &format!("iface lo 0x9\n{added}\n")),
                added,
            );
        }
        network_refused(
            &good.replace("iface sit0 0x80\n", "iface sit0 unknown\n"),
            "unreadable flags",
        );
    }

    #[test]
    fn incomplete_network_evidence_is_refused() {
        let good = transcript(&[], &[], &[]);
        for (from, to) in [
            ("read route ok\n", "read route failed\n"),
            ("read if_inet6 ok\n", "read if_inet6 failed\n"),
            ("read status ok\n", ""),
            ("read fib_trie ok\n", "read fib_trie ok\nread extra ok\n"),
            ("iface gre0 0x80\n", "iface gre0\n"),
            ("route6 lo\n", "route6\n"),
            ("cap CapEff 0000000000000000\n", "cap CapEff\n"),
        ] {
            let t = good.replacen(from, to, 1);
            assert!(
                !evaluate(&t, "/home/hyrax", &auth(), true).boundary(),
                "{to:?}"
            );
        }
        let without_net: String = good
            .lines()
            .filter(|l| !l.starts_with("iface ") && !l.starts_with("nondir "))
            .map(|l| format!("{l}\n"))
            .collect();
        network_refused(&without_net, "no interface observations");
        let v1 = good.replace("probe hyrax-boundary-v3", "probe hyrax-boundary-v1");
        assert!(!evaluate(&v1, "/home/hyrax", &auth(), true).boundary());
    }

    #[test]
    fn the_probe_script_writes_only_to_the_targets_it_was_given() {
        let temp = tempfile::tempdir().unwrap();
        let dirs: Vec<String> = ["work", "cfg", "report"]
            .iter()
            .map(|d| {
                let path = temp.path().join(d);
                std::fs::create_dir(&path).unwrap();
                path.to_str().unwrap().to_owned()
            })
            .collect();
        let outside = temp.path().join("absent").to_str().unwrap().to_owned();
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(SCRIPT)
            .arg("hyrax-probe")
            .args([&dirs[0], &dirs[1], &dirs[2], &outside])
            .output()
            .unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        for dir in &dirs[..2] {
            let target = format!("{dir}/.hyrax-boundary");
            assert!(
                text.lines()
                    .any(|l| l.ends_with(&target) && l.starts_with("write ")),
                "no write attempt for {target}:\n{text}"
            );
        }
        assert!(text.lines().any(|l| l == "control ok"), "{text}");
        assert!(text.lines().any(|l| l == "outside absent"), "{text}");
        assert_eq!(text.lines().last(), Some("end"), "{text}");
    }

    #[test]
    fn credential_directories_get_a_private_tmpfs_only_inside_home() {
        assert_eq!(
            auth_private_dir("/home/hyrax", "/home/hyrax/.codex/auth.json").as_deref(),
            Some("/home/hyrax/.codex")
        );
        assert_eq!(
            auth_private_dir("/home/hyrax", "/home/hyrax/.claude.json"),
            None
        );
        assert_eq!(auth_private_dir("/home/hyrax", "/etc/auth.json"), None);
        assert_eq!(
            auth_private_dir("/home/hyrax", "/home/hyraxx/a/b.json"),
            None
        );
        assert_eq!(auth_private_dir("/home/hyrax", "/home/hyrax/.codex/"), None);
    }

    #[test]
    fn only_the_credential_directory_may_be_a_writable_mount_in_home() {
        let t = transcript(&["mount /home/hyrax/.codex rw"], &[], &[]);
        assert!(evaluate(&t, "/home/hyrax", &auth(), true).boundary());
        let t = transcript(&["mount /home/hyrax/.ssh rw"], &[], &[]);
        assert!(!evaluate(&t, "/home/hyrax", &auth(), true).writes_confined);
        let t = transcript(&["mount /home/hyrax/.codex rw"], &[], &[]);
        assert!(!evaluate(&t, "/home/hyrax", &[], true).writes_confined);
        let t = transcript(&["mount /home/hyrax/.codex/auth.json rw"], &[], &[]);
        assert!(!evaluate(&t, "/home/hyrax", &auth(), true).writes_confined);
    }
}
