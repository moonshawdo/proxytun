//! The port agent: a tiny process that stays in the program's network
//! namespace. A socket belongs for good to the namespace it was made in, and
//! proxytun lives in the host's: whatever it needs inside after start-up (a
//! listener for a host port opened since, a socket to reach a port the
//! program listens on) the agent makes and hands back over a socketpair
//! (SCM_RIGHTS). It moves no data itself.
//!
//! It is forked by whoever becomes the program, while that process is in the
//! namespace, runs as the user, and keeps no capability but binding ports
//! below 1024 (in a user namespace or as root; in sudo mode it has none). It
//! is double-forked, so that the program never sees a child it did not
//! start; being an orphan it ends up proxytun's, which ends it once nobody
//! else is left (`Agent::end_if_last`). It quits by itself when proxytun does.
//!
//! One question at a time, one message each way: `listen <addr>` or
//! `socket <addr>` (of that address's family, not connected); the answer is
//! `ok` with the fd, or `err <errno>`. Before that it says `pid <pid>`, with
//! its /proc/net/tcp and tcp6 attached: opened inside, they list the
//! namespace's sockets to whoever reads them.

use crate::ctl::{recv_with_fds, send_with_fds};
use crate::netcfg;
use anyhow::{anyhow, bail, ensure, Context, Result};
use nix::sys::socket::{socketpair, AddressFamily, SockFlag, SockType};
use std::fs::File;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Mutex;
use std::time::Duration;

/// The agent's name in `ps`: not "proxytun", see witness.rs.
const AGENT_NAME: &str = "port-agent";

/// An answer takes microseconds. An agent that takes this long (stopped,
/// say) is given up on.
const ANSWER_WITHIN: Duration = Duration::from_secs(5);

/// The two ends of the agent's socket: (proxytun's, the agent's).
pub fn socket_pair() -> Result<(OwnedFd, OwnedFd)> {
    socketpair(AddressFamily::Unix, SockType::SeqPacket, None, SockFlag::SOCK_CLOEXEC).context("socketpair")
}

/// Start the agent in the calling process's network namespace, serving
/// `sock`. The caller must be single-threaded. Failing (no process to be had)
/// is no reason not to run the program: proxytun finds the socket closed and
/// says what is missing.
pub fn start(sock: OwnedFd) {
    // SAFETY: we are single-threaded, so the children may use the allocator;
    // they leave by _exit only.
    unsafe {
        match libc::fork() {
            -1 => {}
            0 => {
                if libc::fork() == 0 {
                    run(sock);
                }
                libc::_exit(0)
            }
            middle => {
                drop(sock);
                libc::waitpid(middle, std::ptr::null_mut(), 0);
            }
        }
    }
}

fn run(sock: OwnedFd) -> ! {
    // SAFETY: plain syscalls on our own process; _exit has no preconditions.
    unsafe {
        // Signals meant for the program (Ctrl+C, a terminal hanging up, a kill of its group)
        // are not for us: we leave when proxytun does.
        libc::setsid();
        let mut all: libc::sigset_t = std::mem::zeroed();
        libc::sigfillset(&mut all);
        libc::sigprocmask(libc::SIG_SETMASK, &all, std::ptr::null_mut());
        crate::witness::rename_self(AGENT_NAME);
        // Hold nothing open that someone waits to see closed (a pipe on stdout, the control
        // channel), nor a directory that is to be unmounted.
        close_all_but(sock.as_raw_fd());
        libc::chdir(c"/".as_ptr());
        // Before we go non-dumpable, which makes our /proc files root's.
        let tables: Vec<File> = ["/proc/self/net/tcp", "/proc/self/net/tcp6"]
            .iter()
            .filter_map(|p| File::open(p).ok())
            .collect();
        keep_only_low_ports();
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        let fds: Vec<RawFd> = tables.iter().map(|f| f.as_raw_fd()).collect();
        if send_with_fds(&sock, format!("pid {}", libc::getpid()).as_bytes(), &fds).is_ok() {
            drop(tables);
            while serve_one(&sock).is_ok() {}
        }
        libc::_exit(0)
    }
}

/// Close every fd but `keep`.
fn close_all_but(keep: RawFd) {
    // Listed first, closed after: the listing has an fd of its own (closed again by then).
    let open: Vec<RawFd> = match std::fs::read_dir("/proc/self/fd") {
        Ok(d) => d
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse().ok())
            .collect(),
        Err(_) => (0..1024).collect(),
    };
    for fd in open.into_iter().filter(|&fd| fd != keep) {
        // SAFETY: nothing in this process uses them any more.
        unsafe { libc::close(fd) };
    }
}

/// Give up every capability but CAP_NET_BIND_SERVICE (which we may not have
/// either: sudo mode).
fn keep_only_low_ports() {
    const VERSION_3: u32 = 0x2008_0522;
    const NET_BIND_SERVICE: u32 = 1 << 10;
    #[repr(C)]
    struct Header {
        version: u32,
        pid: libc::c_int,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Caps {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let mut head = Header {
        version: VERSION_3,
        pid: 0,
    };
    // Two of them: capabilities 0-31, then 32-63.
    let mut caps = [Caps::default(); 2];
    // SAFETY: the structs are laid out as capget / capset expect for version 3.
    unsafe {
        if libc::syscall(libc::SYS_capget, &mut head, caps.as_mut_ptr()) != 0 {
            return;
        }
        let kept = caps[0].permitted & NET_BIND_SERVICE;
        caps = [
            Caps {
                effective: kept,
                permitted: kept,
                inheritable: 0,
            },
            Caps::default(),
        ];
        libc::syscall(libc::SYS_capset, &mut head, caps.as_ptr());
    }
}

/// Answer one question; an error when proxytun is gone.
fn serve_one(sock: &OwnedFd) -> Result<()> {
    let mut buf = [0u8; 128];
    let (n, _) = recv_with_fds(sock, &mut buf)?;
    ensure!(n > 0, "proxytun is gone");
    let made = std::str::from_utf8(&buf[..n])
        .ok()
        .and_then(|q| q.split_once(' '))
        .and_then(|(what, addr)| Some((what, addr.parse().ok()?)))
        .ok_or_else(|| anyhow!("no question of ours"))
        .and_then(|(what, addr): (&str, SocketAddr)| match what {
            "listen" => netcfg::listen(addr).map(OwnedFd::from),
            "socket" => tcp_socket(addr),
            _ => bail!("no question of ours"),
        });
    match made {
        Ok(fd) => send_with_fds(sock, b"ok", &[fd.as_raw_fd()]),
        Err(e) => {
            let code = e.downcast_ref::<std::io::Error>().and_then(|e| e.raw_os_error());
            send_with_fds(sock, format!("err {}", code.unwrap_or(libc::EINVAL)).as_bytes(), &[])
        }
    }
}

/// A TCP socket for reaching `addr`, not connected yet.
fn tcp_socket(addr: SocketAddr) -> Result<OwnedFd> {
    let family = if addr.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 };
    // SAFETY: plain syscall; the fd is owned right away.
    unsafe {
        let fd = libc::socket(family, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

/// proxytun's side of it.
pub struct Agent {
    pub pid: libc::pid_t,
    /// `None` once given up on: a late answer would be taken for the next one.
    sock: Mutex<Option<OwnedFd>>,
    /// The namespace's /proc/net/tcp and tcp6 (the latter only with IPv6).
    tables: Mutex<Vec<File>>,
}

impl Agent {
    /// Take the agent's first message on `sock`.
    pub fn connect(sock: OwnedFd) -> Result<Agent> {
        ensure!(crate::sys::readable_within(&sock, ANSWER_WITHIN), "no word from it");
        let mut buf = [0u8; 64];
        let (n, fds) = recv_with_fds(&sock, &mut buf)?;
        ensure!(n > 0, "it could not be started");
        let pid = std::str::from_utf8(&buf[..n])
            .ok()
            .and_then(|m| m.strip_prefix("pid ")?.parse().ok())
            .context("not its first message")?;
        ensure!(!fds.is_empty(), "/proc/net/tcp cannot be read inside");
        Ok(Agent {
            pid,
            sock: Mutex::new(Some(sock)),
            tables: Mutex::new(fds.into_iter().map(File::from).collect()),
        })
    }

    /// Ask for a socket. The outer error means the agent is lost, the inner
    /// one is the kernel's answer. Blocks, as long as `ANSWER_WITHIN` at worst.
    fn ask(&self, what: &str, addr: SocketAddr) -> Result<std::io::Result<OwnedFd>> {
        let mut guard = self.sock.lock().unwrap_or_else(|e| e.into_inner());
        let sock = guard.as_ref().context("the port agent is gone")?;
        let answer = (|| {
            send_with_fds(sock, format!("{what} {addr}").as_bytes(), &[])?;
            ensure!(crate::sys::readable_within(sock, ANSWER_WITHIN), "it does not answer");
            let mut buf = [0u8; 64];
            let (n, mut fds) = recv_with_fds(sock, &mut buf)?;
            match (std::str::from_utf8(&buf[..n]).unwrap_or_default(), fds.pop()) {
                ("ok", Some(fd)) => Ok(Ok(fd)),
                (m, None) if m.starts_with("err ") => {
                    Ok(Err(std::io::Error::from_raw_os_error(m[4..].parse().unwrap_or(0))))
                }
                _ => bail!("it is gone"),
            }
        })();
        if answer.is_err() {
            *guard = None;
        }
        answer.context("the port agent")
    }

    /// Whether the agent is gone, or given up on. It never speaks unasked:
    /// anything to read between two questions is the end of its socket.
    pub fn is_lost(&self) -> bool {
        let guard = self.sock.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .as_ref()
            .is_none_or(|s| crate::sys::readable_within(s, Duration::ZERO))
    }

    /// A listener inside the namespace.
    pub fn listen(&self, addr: SocketAddr) -> Result<std::io::Result<TcpListener>> {
        Ok(self.ask("listen", addr)?.map(TcpListener::from))
    }

    /// A socket inside the namespace, for connecting to `addr` there.
    pub fn socket(&self, addr: SocketAddr) -> Result<TcpStream> {
        Ok(TcpStream::from(self.ask("socket", addr)??))
    }

    /// Who listens inside the namespace.
    pub fn listeners(&self) -> std::io::Result<Vec<SocketAddr>> {
        let mut tables = self.tables.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        // In the order they were opened: tcp, then tcp6.
        for (f, v6) in tables.iter_mut().zip([false, true]) {
            std::io::Seek::rewind(f)?;
            out.extend(crate::hostports::read_listeners(f, v6)?);
        }
        Ok(out)
    }

    /// End the agent unless we have another child: with the program reaped,
    /// all that remains of its tree descends from a child of ours (we are its
    /// subreaper). The agent itself need not be in the list: non-dumpable, it
    /// is hidden from us by a /proc mounted with `hidepid`, and waiting to see
    /// it there would keep proxytun forever. A child hidden likewise (a setuid
    /// program) is still waited for, only without the agent.
    pub fn end_if_last(&self) {
        let ours = crate::procfs::children_of(std::process::id() as libc::pid_t);
        if ours.iter().all(|&p| p == self.pid) && self.is_our_child() {
            // SAFETY: plain syscall. Our child, not reaped yet: the pid is still its own.
            unsafe { libc::kill(self.pid, libc::SIGKILL) };
        }
    }

    /// Whether the agent is a child of ours not reaped yet. Once it is reaped,
    /// its pid may be some other process's.
    fn is_our_child(&self) -> bool {
        // No __WALL: before Linux 4.7 waitid refuses it (EINVAL), and a forked
        // child needs none.
        let flags = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
        // SAFETY: plain syscall with a local siginfo; WNOWAIT leaves the child to be reaped.
        unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            libc::waitid(libc::P_PID, self.pid as libc::id_t, &mut info, flags) == 0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An agent in the test's own namespace, served by a thread.
    fn agent() -> Agent {
        let (ours, theirs) = socket_pair().unwrap();
        std::thread::spawn(move || {
            let t = File::open("/proc/self/net/tcp").unwrap();
            send_with_fds(&theirs, b"pid 1", &[t.as_raw_fd()]).unwrap();
            while serve_one(&theirs).is_ok() {}
        });
        Agent::connect(ours).unwrap()
    }

    #[test]
    fn it_makes_listeners_and_sockets_and_says_why_it_cannot() {
        let a = agent();
        let l = a.listen("127.0.0.1:0".parse().unwrap()).unwrap().unwrap();
        let addr = l.local_addr().unwrap();
        assert!(a.listeners().unwrap().contains(&addr));
        // Read again from the start, not from where the last reading ended.
        assert!(a.listeners().unwrap().contains(&addr));
        let e = a.listen(addr).unwrap().unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::EADDRINUSE));
        // An error is an answer: the agent still serves.
        assert!(a.socket(addr).unwrap().peer_addr().is_err(), "not connected yet");
        assert!(!a.is_lost());
    }

    #[test]
    fn an_agent_that_is_gone_is_an_error_not_a_wait() {
        let (ours, theirs) = socket_pair().unwrap();
        drop(theirs);
        assert!(Agent::connect(ours).is_err());
        let (ours, theirs) = socket_pair().unwrap();
        let t = File::open("/proc/self/net/tcp").unwrap();
        send_with_fds(&theirs, b"pid 1", &[t.as_raw_fd()]).unwrap();
        let a = Agent::connect(ours).unwrap();
        drop(theirs);
        assert!(a.is_lost(), "noticed without asking it for anything");
        assert!(a.listen("127.0.0.1:0".parse().unwrap()).is_err());
        assert!(a.socket("127.0.0.1:1".parse().unwrap()).is_err());
    }
}
