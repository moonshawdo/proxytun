//! The namespace's loopback is its own and starts empty, so a program that
//! talks to a service on the host's 127.0.0.1 (a database, a dev server, a
//! proxy on 127.0.0.1:7890) would find nothing there. At start-up we read the
//! host's listening TCP sockets; the setup process binds the same
//! addresses inside the namespace (while it still may, low ports included),
//! and we relay each connection to the host, from the host. Ports opened or
//! closed later are portwatch.rs's, which uses the same mapping the other way
//! round for the ports the program listens on.
//!
//! Mapping (forwarded address = namespace address = host address dialed):
//!   127.x.x.x:P -> itself;   0.0.0.0:P -> 127.0.0.1:P;
//!   [::1]:P -> itself;       [::]:P -> 127.0.0.1:P and [::1]:P (dual-stack).
//! Port 53 is never forwarded (DNS must reach the fake-ip DNS), nor are ports
//! the user excluded.

use crate::accept::{accept_with_slot, refuse_busy, Relaying};
use crate::agent::Agent;
use crate::state::Shared;
use anyhow::Result;
use proxytun_core::net::pump;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tracing::Instrument;

/// The fds of one setup answer must fit in one SCM_RIGHTS message, together
/// with the TUN device, the capture listener and the port agent's socket.
pub const MAX_FORWARDS: usize = 250;
const _: () = assert!(3 + MAX_FORWARDS <= crate::ctl::SCM_MAX_FDS);

/// TCP_LISTEN as the `st` column of /proc/net/tcp shows it (hex).
const LISTEN: &str = "0A";
/// TCP_SYN_RECV: before Linux 4.4 half-open connections are listed among the
/// listeners they came in on.
const SYN_RECV: &str = "03";

/// Listening sockets in /proc/net/tcp (`v6` false) or tcp6 format.
pub fn listening(table: &str, v6: bool) -> Vec<SocketAddr> {
    local_addrs(table, v6, |state| state == LISTEN)
}

/// The local addresses of the sockets whose state (hex) is `wanted`.
fn local_addrs(table: &str, v6: bool, wanted: impl Fn(&str) -> bool) -> Vec<SocketAddr> {
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            // After the header line, one socket per line: `sl`, `local_address`, `rem_address`,
            // `st` (the state), ...: the local address is the 2nd field, the state the 4th.
            let mut f = line.split_whitespace();
            let local = f.nth(1)?;
            if !wanted(f.nth(1)?) {
                return None;
            }
            // `local_address` is `ADDR:PORT` in hex; the port reads as a plain number.
            let (ip, port) = local.split_once(':')?;
            let port = u16::from_str_radix(port, 16).ok()?;
            // The kernel prints the address as 32-bit words in host order.
            let mut bytes = Vec::with_capacity(16);
            for i in (0..ip.len()).step_by(8) {
                let word = u32::from_str_radix(ip.get(i..i + 8)?, 16).ok()?;
                bytes.extend_from_slice(&word.to_ne_bytes());
            }
            let ip = match (v6, bytes.len()) {
                (false, 4) => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?)),
                (true, 16) => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?)),
                _ => return None,
            };
            Some(SocketAddr::new(ip, port))
        })
        .collect()
}

/// The listening sockets of an open table. The kernel lists them first and
/// every connection after: reading ends there, so that a host with a hundred
/// thousand connections does not have them all printed each time.
pub fn read_listeners(table: &mut impl std::io::Read, v6: bool) -> std::io::Result<Vec<SocketAddr>> {
    Ok(listening(&listener_lines(table)?, v6))
}

/// Whether some listener of an open table has a connection nobody accepted yet.
pub fn any_unaccepted(table: &mut impl std::io::Read) -> std::io::Result<bool> {
    let text = listener_lines(table)?;
    Ok(text.lines().skip(1).any(|line| {
        // The 5th field is `tx_queue:rx_queue`, in hex: for a listener, the latter is the
        // length of its accept queue.
        let mut f = line.split_whitespace().skip(3);
        let (state, queues) = (f.next(), f.next().and_then(|q| q.split_once(':')));
        state == Some(LISTEN) && queues.is_some_and(|(_, rx)| rx.bytes().any(|b| b != b'0'))
    }))
}

fn listener_lines(table: &mut impl std::io::Read) -> std::io::Result<String> {
    use std::io::BufRead;
    let mut text = String::new();
    let mut lines = std::io::BufReader::new(table);
    loop {
        let from = text.len();
        if lines.read_line(&mut text)? == 0 {
            break;
        }
        // The header's 4th word is no state: kept, as `listening` skips it.
        let state = text[from..].split_whitespace().nth(3).unwrap_or_default();
        if from > 0 && state != LISTEN && state != SYN_RECV {
            break;
        }
    }
    Ok(text)
}

/// Whether an open table has a connection (one closed lately included) whose
/// local address is `addr`.
pub fn any_connected(table: &mut impl std::io::Read, v6: bool, addr: SocketAddr) -> std::io::Result<bool> {
    let mut text = String::new();
    table.read_to_string(&mut text)?;
    let all = local_addrs(&text, v6, |state| state != LISTEN);
    Ok(all
        .iter()
        .any(|a| (a.ip().to_canonical(), a.port()) == (addr.ip(), addr.port())))
}

/// The host's tables that there are: tcp, then tcp6, each with whether it is
/// the latter.
fn host_tables() -> std::io::Result<Vec<(std::fs::File, bool)>> {
    let mut tables = vec![(std::fs::File::open("/proc/net/tcp")?, false)];
    match std::fs::File::open("/proc/net/tcp6") {
        Ok(f) => tables.push((f, true)),
        // A kernel without IPv6, or a sandbox that forbids it: that does not change.
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) => {}
        Err(e) => return Err(e),
    }
    Ok(tables)
}

/// The host's listening sockets now.
pub fn host_listeners() -> std::io::Result<Vec<SocketAddr>> {
    let mut found = Vec::new();
    for (mut f, v6) in host_tables()? {
        found.extend(read_listeners(&mut f, v6)?);
    }
    Ok(found)
}

/// `any_connected` for the host's tables.
pub fn host_connected(addr: SocketAddr) -> std::io::Result<bool> {
    for (mut f, v6) in host_tables()? {
        if any_connected(&mut f, v6, addr)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// What to forward for these host listeners (see the module docs).
pub fn forwards(listening: &[SocketAddr], exclude: &[u16]) -> Vec<SocketAddr> {
    let v4 = |p| SocketAddr::new(Ipv4Addr::LOCALHOST.into(), p);
    let v6 = |p| SocketAddr::new(Ipv6Addr::LOCALHOST.into(), p);
    // A set: one forward per address however many listeners map to it (127.0.0.1:P and
    // 0.0.0.0:P), in a stable order.
    let mut out = BTreeSet::new();
    for a in listening {
        let p = a.port();
        if p == 53 || exclude.contains(&p) {
            continue;
        }
        // An IPv4-mapped IPv6 address (::ffff:127.0.0.1) is the IPv4 address it carries.
        let ip = match a.ip() {
            IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
            ip => ip,
        };
        match ip {
            IpAddr::V4(ip) if ip.is_loopback() => {
                out.insert(SocketAddr::new(ip.into(), p));
            }
            IpAddr::V4(ip) if ip.is_unspecified() => {
                out.insert(v4(p));
            }
            IpAddr::V6(ip) if ip.is_loopback() => {
                out.insert(v6(p));
            }
            // Taken as dual-stack (the usual default): `[::]` takes IPv4 connections too.
            IpAddr::V6(ip) if ip.is_unspecified() => {
                out.insert(v4(p));
                out.insert(v6(p));
            }
            _ => {} // a specific outward address: reached through the TUN
        }
    }
    out.into_iter().collect()
}

/// Read the host's listeners now and work out the forwards, at most
/// `MAX_FORWARDS` (the rest are named in a warning).
pub fn scan(exclude: &[u16]) -> Vec<SocketAddr> {
    let listeners = host_listeners().unwrap_or_else(|e| {
        tracing::warn!("the host's listening ports cannot all be read, only IPv4 ones are forwarded for now: {e}");
        let v4 = std::fs::File::open("/proc/net/tcp").and_then(|mut f| read_listeners(&mut f, false));
        v4.unwrap_or_default()
    });
    let mut fwd = forwards(&listeners, exclude);
    if fwd.len() > MAX_FORWARDS {
        let dropped: Vec<String> = fwd.split_off(MAX_FORWARDS).iter().map(|a| a.to_string()).collect();
        tracing::warn!(
            count = dropped.len(),
            "too many host listeners; not forwarding {}",
            dropped.join(", ")
        );
    }
    fwd
}

/// Where the service behind a forwarded port is.
#[derive(Clone)]
pub enum Side {
    /// On the host, for the program.
    Host,
    /// In the namespace (the program's own), for the host.
    Inside(Arc<Agent>),
}

impl Side {
    async fn dial(&self, addr: SocketAddr) -> Result<TcpStream> {
        match self {
            Side::Host => Ok(TcpStream::connect(addr).await?),
            Side::Inside(agent) => {
                let agent = agent.clone();
                let s = tokio::task::spawn_blocking(move || agent.socket(addr)).await??;
                s.set_nonblocking(true)?;
                Ok(TcpSocket::from_std_stream(s).connect(addr).await?)
            }
        }
    }
}

/// Relay connections to `addr` on one side to the same `addr` on `side`.
pub async fn serve(listener: TcpListener, addr: SocketAddr, side: Side, sh: Arc<Shared>) {
    let (what, via) = match side {
        Side::Host => (format!("host port {addr}"), "host"),
        Side::Inside(_) => (format!("program port {addr}"), "program"),
    };
    loop {
        let (inbound, _, slot) = accept_with_slot(&listener, &sh, &what).await;
        // Any user of the host may connect to the program's ports: that must not take the
        // slots its own connections need.
        let from_host = match side {
            Side::Host => None,
            Side::Inside(_) => match sh.from_host_slots.clone().try_acquire_owned() {
                Ok(s) => Some(s),
                Err(_) => {
                    refuse_busy(&sh, inbound, "from the host");
                    continue;
                }
            },
        };
        let id = sh.next_conn_id();
        let span = tracing::error_span!("conn", id, target = %addr);
        let (sh, side) = (sh.clone(), side.clone());
        tokio::spawn(
            async move {
                // Held until the task ends. No table entry to close: these connections never
                // pass the TUN device.
                let _slots = (slot, from_host);
                let _relaying = Relaying::new(&sh, None);
                match side {
                    Side::Host => tracing::info!("routing to the host's own port"),
                    Side::Inside(_) => tracing::info!("from the host, to the program's port"),
                }
                let start = Instant::now();
                // Bounded as relayed connections are: a stuck service (its
                // accept queue full) would hold a relay slot for minutes.
                let within = sh.live().connect_timeout;
                let dial = async {
                    match tokio::time::timeout(within, side.dial(addr)).await {
                        Ok(r) => r,
                        Err(_) => Err(anyhow::anyhow!("connect to {addr} timed out")),
                    }
                };
                let dialed = pump::dial_for(&inbound, &sh.traffic, dial).await;
                let dial = start.elapsed();
                // As for relayed connections, an abort is a reset: a host port
                // closed since startup looks refused, not empty.
                let to_program = matches!(side, Side::Inside(_));
                let _ = pump::finish(inbound, dialed, &sh.traffic, start, dial, via, to_program).await;
            }
            .instrument(span),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    // Real lines (little-endian host), trimmed after the inode column.
    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   120        0 1
   1: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 2
   2: 3500007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   101        0 3
   3: 0100007F:1538 0100007F:9C40 01 00000000:00000000 00:00000000 00000000   120        0 4
   4: 0501A8C0:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5
";
    const TCP6: &str = "  sl  local_address                         remote_address                        st
   0: 00000000000000000000000001000000:0BB8 00000000000000000000000000000000:0000 0A
   1: 00000000000000000000000000000000:1F91 00000000000000000000000000000000:0000 0A
   2: 0000000000000000FFFF00000100007F:2710 00000000000000000000000000000000:0000 0A
";

    #[tokio::test]
    async fn a_host_port_closed_since_startup_resets_the_program() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inside = l.local_addr().unwrap();
        let SocketAddr::V4(listen) = inside else { unreachable!() };
        let sh = Arc::new(crate::state::tests::shared(listen));
        let gone = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        tokio::spawn(serve(l, gone, Side::Host, sh));
        let mut c = TcpStream::connect(inside).await.unwrap();
        let r = tokio::io::AsyncReadExt::read(&mut c, &mut [0u8; 1]).await;
        assert_eq!(r.map_err(|e| e.kind()), Err(std::io::ErrorKind::ConnectionReset));
    }

    #[tokio::test]
    async fn a_host_port_that_never_answers_resets_the_program_after_the_connect_timeout() {
        use std::os::fd::AsRawFd;
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inside = l.local_addr().unwrap();
        let SocketAddr::V4(listen) = inside else { unreachable!() };
        let sh = Arc::new(crate::state::tests::shared(listen));
        let cfg = proxytun_core::config::Config::parse(
            "connect_timeout_ms = 200\n[proxy]\ntype=\"socks5\"\naddr=\"127.0.0.1:1\"\n",
        )
        .unwrap();
        *sh.live.write().unwrap() = Arc::new(proxytun_core::live::build_live(&cfg).unwrap());
        // A stuck host service: its accept queue is full (backlog 0, one
        // connection queued), so the kernel drops our SYNs.
        let stuck = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        // SAFETY: plain syscalls; listen again only resizes the backlog.
        assert_eq!(unsafe { libc::listen(stuck.as_raw_fd(), 0) }, 0);
        let host = stuck.local_addr().unwrap();
        let _queued = std::net::TcpStream::connect(host).unwrap();
        let mut p = libc::pollfd {
            fd: stuck.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: plain syscall on a local pollfd.
        assert_eq!(unsafe { libc::poll(&mut p, 1, 5000) }, 1, "the queued connection");
        tokio::spawn(serve(l, host, Side::Host, sh));
        let mut c = TcpStream::connect(inside).await.unwrap();
        let r = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            tokio::io::AsyncReadExt::read(&mut c, &mut [0u8; 1]),
        )
        .await
        .expect("given up after the configured 200 ms, not the default 10 s or the kernel's two minutes");
        assert_eq!(r.map_err(|e| e.kind()), Err(std::io::ErrorKind::ConnectionReset));
    }

    #[tokio::test]
    async fn the_connect_timeout_never_ends_an_idle_host_port_connection() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inside = l.local_addr().unwrap();
        let SocketAddr::V4(listen) = inside else { unreachable!() };
        let sh = Arc::new(crate::state::tests::shared(listen));
        let cfg = proxytun_core::config::Config::parse(
            "connect_timeout_ms = 200\n[proxy]\ntype=\"socks5\"\naddr=\"127.0.0.1:1\"\n",
        )
        .unwrap();
        *sh.live.write().unwrap() = Arc::new(proxytun_core::live::build_live(&cfg).unwrap());
        // An echoing host service.
        let service = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = service.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = service.accept().await.unwrap();
            let (mut r, mut w) = s.split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
        });
        tokio::spawn(serve(l, host, Side::Host, sh));
        let mut c = TcpStream::connect(inside).await.unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        c.write_all(b"before").await.unwrap();
        let mut b = [0u8; 6];
        c.read_exact(&mut b).await.unwrap();
        // Idle for five times the connect timeout, then talk again.
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        c.write_all(b"after!").await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(3), c.read_exact(&mut b))
            .await
            .expect("no echo after idling")
            .expect("ended while idle");
        assert_eq!(&b, b"after!");
    }

    #[test]
    fn proc_net_tables_are_read_in_host_byte_order() {
        assert_eq!(
            listening(TCP, false),
            [
                sa("127.0.0.1:5432"),
                sa("0.0.0.0:8080"),
                sa("127.0.0.53:53"),
                sa("192.168.1.5:22")
            ],
            "only LISTEN sockets"
        );
        assert_eq!(
            listening(TCP6, true),
            [sa("[::1]:3000"), sa("[::]:8081"), sa("[::ffff:127.0.0.1]:10000")]
        );
        assert!(listening("header only\n", false).is_empty());
        assert!(
            listening("h\n 0: zz:1 00:0 0A\n", false).is_empty(),
            "garbage is skipped"
        );
    }

    #[test]
    fn reading_ends_where_the_connections_begin() {
        // As before Linux 4.4: a half-open connection among the listeners.
        let half_open = TCP.replace(
            "   2: 3500007F",
            "   2: 0100007F:1538 0100007F:9C41 03 00000000:00000000 01:00000062 00000000   120        0 0\n   2: 3500007F",
        );
        for t in [TCP, &half_open] {
            let got = read_listeners(&mut t.as_bytes(), false).unwrap();
            assert_eq!(got, [sa("127.0.0.1:5432"), sa("0.0.0.0:8080"), sa("127.0.0.53:53")]);
        }
        assert_eq!(read_listeners(&mut TCP6.as_bytes(), true).unwrap().len(), 3);
        assert!(read_listeners(&mut "".as_bytes(), false).unwrap().is_empty());
        // The kernel's own table lists ours, whatever connections there are.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(host_listeners().unwrap().contains(&l.local_addr().unwrap()));
    }

    #[test]
    fn forwards_follow_the_mapping_rules() {
        let mut all = listening(TCP, false);
        all.extend(listening(TCP6, true));
        assert_eq!(
            forwards(&all, &[]),
            [
                sa("127.0.0.1:5432"),
                sa("127.0.0.1:8080"),
                sa("127.0.0.1:8081"),
                sa("127.0.0.1:10000"),
                sa("[::1]:3000"),
                sa("[::1]:8081"),
            ],
            "53 skipped (DNS stays ours), 192.168.1.5 left to the TUN, [::] on both families"
        );
        assert_eq!(
            forwards(&[sa("127.0.0.1:5432"), sa("0.0.0.0:5432"), sa("127.0.0.1:80")], &[80]),
            [sa("127.0.0.1:5432")],
            "duplicates merged, excluded ports dropped"
        );
    }
}
