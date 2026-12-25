//! Ports opened while the program runs. Every `ports_scan_interval_ms`, compare
//! who listens on the host's loopback and who listens on the namespace's, and
//! keep both in step (the mapping is hostports.rs's, both ways):
//!   * a host port opened since start-up becomes reachable inside, and one
//!     closed goes away inside too, so the program may take it;
//!   * if asked for (`program_ports_forward`), a port the program listens on is
//!     opened on the host's loopback (never on an outward address), so a
//!     browser there reaches it, a login's callback or a dev server.
//!
//! Each side's listeners include those we put there for the other: they are
//! left out, or every port would echo back. Both sides are therefore read
//! before anything changes, and a listener of ours is closed for certain
//! before the next reading. Both every time, even with one direction on: that a
//! port was somebody's a moment ago cannot be found out later (`note_taken`).

use crate::agent::Agent;
use crate::hostports::{self, Side};
use crate::netcfg;
use crate::state::Shared;
use anyhow::{bail, ensure, Result};
use proxytun_core::net::pump::Program;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;

/// What to keep in step; `Some` holds the ports to leave alone.
pub struct Watch {
    /// The host's ports, into the namespace.
    pub host: Option<Vec<u16>>,
    /// The program's ports, onto the host.
    pub program: Option<Vec<u16>>,
    /// How long to wait between two readings.
    pub every: Duration,
    /// In sudo mode the agent may not bind ports below 1024: those bound at
    /// start-up stay, whatever happens on the host, as they could not be had
    /// back (a restarted service would be lost for good). Nobody inside is
    /// kept from them, as the program may not bind them either.
    pub keep_low: bool,
    /// Listeners there may be in all, both directions together: as many as
    /// fds were set aside for (`app::later_ports`).
    pub max_open: usize,
    pub proxy_ports: Arc<ProxyPorts>,
}

/// A port somebody else listened on is left to them until it has been free
/// for this long: a service being restarted must find its port again.
const FREE_FOR: Duration = Duration::from_secs(10);

/// The ports of the upstream proxies that are on the host's loopback. The
/// program must never get one of them there: while the proxy is down we would
/// connect to the program instead, and hand it the proxy's password.
#[derive(Default)]
pub struct ProxyPorts(Mutex<Ports>);

#[derive(Default)]
struct Ports {
    /// Those of every configuration so far: connections may still be on an older one.
    proxies: BTreeSet<u16>,
    /// The program's, open on the host now.
    program: BTreeSet<SocketAddr>,
}

impl ProxyPorts {
    fn lock(&self) -> MutexGuard<'_, Ports> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Call before connecting to `proxies`; an error if the program already
    /// has the port of one, which then must not be connected to.
    pub fn reserve(&self, proxies: impl Iterator<Item = SocketAddr>) -> Result<()> {
        let mut ports = self.lock();
        let new: BTreeSet<u16> = proxies
            .filter(|a| {
                let ip = a.ip().to_canonical();
                ip.is_loopback() || ip.is_unspecified()
            })
            .map(|a| a.port())
            .collect();
        if let Some(a) = ports.program.iter().find(|a| new.contains(&a.port())) {
            bail!("the program listens on port {} of a proxy", a.port());
        }
        ports.proxies.extend(new);
        Ok(())
    }

    /// Open the program's `a` on the host, unless it is a proxy's. Under the
    /// lock, so that `reserve` sees it or it sees what was reserved.
    fn listen(&self, a: SocketAddr) -> std::io::Result<TcpListener> {
        let mut ports = self.lock();
        if ports.proxies.contains(&a.port()) {
            return Err(std::io::Error::other("it is the port of an upstream proxy"));
        }
        let l = netcfg::listen_if_free(a, || hostports::host_connected(a)).map_err(|e| {
            let code = e.downcast_ref::<std::io::Error>().and_then(|e| e.raw_os_error());
            std::io::Error::from_raw_os_error(code.unwrap_or(libc::EINVAL))
        })?;
        ports.program.insert(a);
        Ok(l)
    }

    /// The program's that are open now: any other `listen` opened is closed
    /// again (or could not be served in the end).
    fn now_open(&self, open: BTreeSet<SocketAddr>) {
        self.lock().program = open;
    }
}

/// The ports of one side served on the other.
#[derive(Default)]
struct Served {
    open: BTreeMap<SocketAddr, JoinHandle<()>>,
    /// Those that could not be opened: said once, tried again every time.
    refused: BTreeSet<SocketAddr>,
    /// Ports the other side has itself, or had until lately: not to be opened
    /// there (see `note_taken`).
    taken: BTreeMap<u16, Option<Instant>>,
    /// As many open as may be, said once.
    full: bool,
}

/// What `now` asks for: (to open, to close). `theirs` are the ports of the
/// other direction, whose listeners on this side are our own.
fn changes(
    now: &[SocketAddr],
    exclude: &[u16],
    open: &BTreeSet<SocketAddr>,
    theirs: &BTreeSet<SocketAddr>,
) -> (Vec<SocketAddr>, Vec<SocketAddr>) {
    let want: BTreeSet<SocketAddr> = hostports::forwards(now, exclude)
        .into_iter()
        .filter(|a| !theirs.contains(a))
        .collect();
    (
        want.difference(open).copied().collect(),
        open.difference(&want).copied().collect(),
    )
}

/// The ports somebody other than us has on the loopback of the side whose
/// listeners are `there`; `ours` are those we opened on it. Whole ports: with
/// 127.0.0.1:P somebody's and [::1]:P ours, `localhost:P` would be either.
fn others_ports(there: &[SocketAddr], ours: &BTreeSet<SocketAddr>) -> BTreeSet<u16> {
    let all = hostports::forwards(there, &[]);
    all.iter().filter(|a| !ours.contains(a)).map(|a| a.port()).collect()
}

/// Bring `taken` up to date with a reading at `now` that found `others`, the
/// ports somebody has there: all of them, wanted or not, as one may only be
/// wanted once its service is down. With each, when it was first found free
/// again: counted from there, however far apart the readings are.
fn note_taken(taken: &mut BTreeMap<u16, Option<Instant>>, others: &BTreeSet<u16>, now: Instant) {
    taken.extend(others.iter().map(|&p| (p, None)));
    taken.retain(|p, free| others.contains(p) || now.duration_since(*free.get_or_insert(now)) < FREE_FOR);
}

impl Served {
    fn addrs(&self) -> BTreeSet<SocketAddr> {
        self.open.keys().copied().collect()
    }

    async fn close(&mut self, gone: Vec<SocketAddr>, what: &str) {
        for a in gone {
            if let Some(task) = self.open.remove(&a) {
                task.abort();
                // Until it has ended, its listener is still there. Connections it accepted
                // are tasks of their own and go on.
                let _ = task.await;
                tracing::info!("{what} closed: {a}");
            }
        }
    }

    /// Open `new` with `listen` and serve each from `side`; `room` is how many
    /// may be open here.
    async fn open<F>(
        &mut self,
        new: Vec<SocketAddr>,
        room: usize,
        side: &Side,
        sh: &Arc<Shared>,
        what: &str,
        listen: F,
    ) -> Result<()>
    where
        F: Fn(SocketAddr) -> Result<std::io::Result<TcpListener>> + Clone + Send + 'static,
    {
        self.refused.retain(|a| new.contains(a));
        for a in new {
            if self.open.len() >= room {
                if !std::mem::replace(&mut self.full, true) {
                    tracing::warn!(
                        "{what}: {} already, as many as may be (see the open-file limit at startup), \
                         {a} and later ones left out",
                        self.open.len()
                    );
                }
                break;
            }
            let made = if self.taken.contains_key(&a.port()) {
                Err(std::io::Error::from_raw_os_error(libc::EADDRINUSE))
            } else {
                let listen = listen.clone();
                tokio::task::spawn_blocking(move || listen(a)).await??
            };
            let l = match made.and_then(|l| {
                l.set_nonblocking(true)?;
                tokio::net::TcpListener::from_std(l)
            }) {
                Ok(l) => l,
                Err(e) => {
                    // Taken since the reading, or bound without listening yet.
                    if e.raw_os_error() == Some(libc::EADDRINUSE) {
                        self.taken.entry(a.port()).or_insert(None);
                    }
                    if self.refused.insert(a) {
                        refused(side, a, &e);
                    }
                    continue;
                }
            };
            self.refused.remove(&a);
            tracing::info!("{what}: {a}");
            let task = tokio::spawn(hostports::serve(l, a, side.clone(), sh.clone()));
            self.open.insert(a, task);
        }
        Ok(())
    }
}

/// Say why `a` cannot be opened, as loudly as it deserves.
fn refused(side: &Side, a: SocketAddr, e: &std::io::Error) {
    match (side, e.raw_os_error()) {
        // No IPv6 on the other side: its IPv4 twin, if any, is served.
        (_, Some(libc::EADDRNOTAVAIL | libc::EAFNOSUPPORT)) => tracing::debug!("{a}: {e}"),
        // The program has the port itself, and keeps it.
        (Side::Host, Some(libc::EADDRINUSE)) => {
            tracing::debug!("host port {a} not forwarded: the program listens on it itself")
        }
        (Side::Host, Some(libc::EACCES)) => tracing::warn!(
            "host port {a} not reachable inside: in sudo mode ports below 1024 are only forwarded if open at start-up"
        ),
        (Side::Host, _) => tracing::warn!("host port {a} not reachable inside: {e}"),
        (Side::Inside(_), _) => tracing::warn!("the program's port {a} cannot be opened on the host: {e}"),
    }
}

/// Keep both sides in step until the agent is lost. `started` are the host
/// ports served since start-up.
pub async fn run(sh: Arc<Shared>, agent: Arc<Agent>, watch: Watch, started: BTreeMap<SocketAddr, JoinHandle<()>>) {
    let mut host = Served {
        open: started,
        ..Default::default()
    };
    let mut program = Served::default();
    loop {
        if let Err(e) = step(&sh, &agent, &watch, &mut host, &mut program).await {
            // With the program gone, so is the agent, and nobody is missing it.
            if *sh.traffic.program.borrow() == Program::Running {
                tracing::warn!("{e:#}: ports opened from now on are not noticed");
            }
            // The program's ports can no longer be reached; the host's still can.
            let all = program.open.keys().copied().collect();
            close_program(&mut program, all, &watch).await;
            return;
        }
        tokio::time::sleep(watch.every).await;
    }
}

async fn close_program(program: &mut Served, gone: Vec<SocketAddr>, watch: &Watch) {
    program.close(gone, "the program's port on the host").await;
    watch.proxy_ports.now_open(program.addrs());
}

/// Who listens on the host.
async fn on_host() -> Result<std::io::Result<Vec<SocketAddr>>> {
    Ok(tokio::task::spawn_blocking(hostports::host_listeners).await?)
}

/// Who listens inside.
async fn inside(agent: &Arc<Agent>) -> Result<std::io::Result<Vec<SocketAddr>>> {
    let a = agent.clone();
    Ok(tokio::task::spawn_blocking(move || a.listeners()).await?)
}

async fn step(
    sh: &Arc<Shared>,
    agent: &Arc<Agent>,
    watch: &Watch,
    host: &mut Served,
    program: &mut Served,
) -> Result<()> {
    let a = agent.clone();
    // The tables can be read without it, and connections to the program's ports would only fail.
    ensure!(
        !tokio::task::spawn_blocking(move || a.is_lost()).await?,
        "the port agent is gone"
    );
    match changed(agent, watch, host, program).await? {
        Ok(c) => apply(c, sh, agent, watch, host, program).await,
        // Out of fds, say: not to be taken for nobody listening.
        Err(e) => {
            tracing::debug!("reading the listening ports: {e}");
            Ok(())
        }
    }
}

/// What to do in one step.
#[derive(Default)]
struct Changes {
    new_host: Vec<SocketAddr>,
    gone_host: Vec<SocketAddr>,
    new_program: Vec<SocketAddr>,
    gone_program: Vec<SocketAddr>,
    /// The ports others have inside, and on the host.
    others_inside: BTreeSet<u16>,
    others_on_host: BTreeSet<u16>,
}

/// Read both sides: finding the listeners has the kernel walk its whole
/// connection table, most of what this costs when nothing changes.
async fn changed(
    agent: &Arc<Agent>,
    watch: &Watch,
    host: &Served,
    program: &Served,
) -> Result<std::io::Result<Changes>> {
    // The inner error is the caller's to look at.
    macro_rules! read {
        ($e:expr) => {
            match $e.await? {
                Ok(v) => v,
                Err(e) => return Ok(Err(e)),
            }
        };
    }
    let (host_open, program_open) = (host.addrs(), program.addrs());
    let mut c = Changes::default();
    let host_now = read!(on_host());
    let inside_now = read!(inside(agent));
    c.others_inside = others_ports(&inside_now, &host_open);
    c.others_on_host = others_ports(&host_now, &program_open);
    if let Some(exclude) = &watch.host {
        (c.new_host, c.gone_host) = changes(&host_now, exclude, &host_open, &program_open);
        c.gone_host.retain(|a| !(watch.keep_low && a.port() < 1024));
        // A long table takes several reads, and one that changes in between may lack a
        // listener that was there all along: only what a second look lacks too is gone.
        if !c.gone_host.is_empty() {
            let gone = changes(&read!(on_host()), exclude, &host_open, &program_open).1;
            c.gone_host.retain(|a| gone.contains(a));
        }
    }
    if let Some(exclude) = &watch.program {
        (c.new_program, c.gone_program) = changes(&inside_now, exclude, &program_open, &host_open);
        if !c.gone_program.is_empty() {
            let gone = changes(&read!(inside(agent)), exclude, &program_open, &host_open).1;
            c.gone_program.retain(|a| gone.contains(a));
        }
    }
    Ok(Ok(c))
}

async fn apply(
    c: Changes,
    sh: &Arc<Shared>,
    agent: &Arc<Agent>,
    watch: &Watch,
    host: &mut Served,
    program: &mut Served,
) -> Result<()> {
    host.close(c.gone_host, "host port").await;
    close_program(program, c.gone_program, watch).await;
    let now = Instant::now();
    note_taken(&mut host.taken, &c.others_inside, now);
    note_taken(&mut program.taken, &c.others_on_host, now);
    let room = |others: &Served| hostports::MAX_FORWARDS.min(watch.max_open.saturating_sub(others.open.len()));
    let a = agent.clone();
    let what = "host port reachable inside";
    host.open(c.new_host, room(program), &Side::Host, sh, what, move |addr| {
        a.listen(addr)
    })
    .await?;
    let ports = watch.proxy_ports.clone();
    let (what, side) = ("the program's port reachable on the host", Side::Inside(agent.clone()));
    let done = program
        .open(c.new_program, room(host), &side, sh, what, move |addr| {
            Ok(ports.listen(addr))
        })
        .await;
    watch.proxy_ports.now_open(program.addrs());
    done
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &[&str]) -> Vec<SocketAddr> {
        s.iter().map(|a| a.parse().unwrap()).collect()
    }
    fn set(s: &[&str]) -> BTreeSet<SocketAddr> {
        sa(s).into_iter().collect()
    }

    #[test]
    fn new_ports_are_opened_and_closed_ones_go() {
        let now = sa(&["127.0.0.1:1000", "0.0.0.0:2000", "10.0.0.1:3000", "127.0.0.1:4000"]);
        let (new, gone) = changes(&now, &[4000], &set(&["127.0.0.1:1000", "127.0.0.1:5000"]), &set(&[]));
        assert_eq!(new, sa(&["127.0.0.1:2000"]), "not the excluded, nor an outward address");
        assert_eq!(gone, sa(&["127.0.0.1:5000"]));
    }

    #[test]
    fn a_listener_of_ours_is_never_served_back() {
        // The program's port 8080 is open on the host, by us: the host's table shows it.
        let ours = set(&["127.0.0.1:8080"]);
        assert_eq!(
            changes(&sa(&["127.0.0.1:8080"]), &[], &set(&[]), &ours),
            (vec![], vec![])
        );
        // [::]:8080 inside, both addresses open on the host.
        let ours = set(&["127.0.0.1:8080", "[::1]:8080"]);
        let host = sa(&["127.0.0.1:8080", "[::1]:8080"]);
        assert_eq!(changes(&host, &[], &set(&[]), &ours), (vec![], vec![]));
    }

    #[test]
    fn a_port_is_somebodys_on_all_of_loopback() {
        let ours = set(&["127.0.0.1:1000", "[::1]:1000"]);
        let there = sa(&["127.0.0.1:1000", "[::1]:1000", "127.0.0.1:2000", "10.0.0.1:3000"]);
        // Not ours, nor one on an outward address only.
        assert_eq!(others_ports(&there, &ours), BTreeSet::from([2000]));
    }

    #[test]
    fn a_port_seen_taken_is_left_alone_until_free_for_a_while() {
        let (mut taken, t0) = (BTreeMap::new(), Instant::now());
        let (busy, free) = (BTreeSet::from([8080]), BTreeSet::new());
        note_taken(&mut taken, &busy, t0);
        assert!(taken.contains_key(&8080));
        // Its service is being restarted: not ours to take. Even if it was last seen long
        // ago, by the reading before this one: it may have ended just now.
        let t1 = t0 + FREE_FOR * 6;
        note_taken(&mut taken, &free, t1);
        assert!(taken.contains_key(&8080));
        // Back, and gone for good later: counted anew.
        note_taken(&mut taken, &busy, t1 + FREE_FOR / 2);
        let t2 = t1 + FREE_FOR;
        note_taken(&mut taken, &free, t2);
        note_taken(&mut taken, &free, t2 + FREE_FOR / 2);
        assert!(taken.contains_key(&8080));
        note_taken(&mut taken, &free, t2 + FREE_FOR);
        assert!(taken.is_empty());
    }

    #[test]
    fn a_proxys_port_and_the_programs_exclude_each_other() {
        let p = ProxyPorts::default();
        let at = |s: &str| std::iter::once(s.parse::<SocketAddr>().unwrap());
        let l = p.listen("127.0.0.1:0".parse().unwrap()).unwrap();
        let mine = l.local_addr().unwrap();
        p.now_open(BTreeSet::new());
        drop(l);
        // However the host's own address is written.
        for ip in [
            "127.0.0.1",
            "127.0.0.2",
            "0.0.0.0",
            "[::1]",
            "[::]",
            "[::ffff:127.0.0.1]",
        ] {
            let p = ProxyPorts::default();
            p.reserve(at(&format!("{ip}:{}", mine.port()))).unwrap();
            assert!(p.listen(mine).is_err(), "{ip}");
            // Another configuration does not free it: connections may be on the old one.
            p.reserve(at("127.0.0.1:1")).unwrap();
            assert!(p.listen(mine).is_err(), "{ip}");
        }
        // A proxy elsewhere has nothing to do with it.
        p.reserve(at(&format!("192.0.2.1:{}", mine.port()))).unwrap();
        let _l = p.listen(mine).unwrap();
        assert!(p.reserve(std::iter::once(mine)).is_err(), "the program has it");
        p.now_open(BTreeSet::new());
        p.reserve(std::iter::once(mine)).unwrap();
    }
}
