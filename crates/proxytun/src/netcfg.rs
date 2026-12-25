//! Network configuration inside the namespace with plain ioctls (no `ip`
//! binary; netlink for the queue length only): create the TUN device, give it an address and MTU,
//! bring links up, add the default route. Every ioctl here needs CAP_NET_ADMIN in
//! the user namespace owning the network namespace, which the namespace
//! creator has until it execs the program.

use anyhow::{bail, ensure, Context, Result};
use std::ffi::CStr;
use std::io::Error;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// Context for a step the host itself refuses (a device or file we may not
/// use), as opposed to a capability the user namespace lacks: sudo must not
/// be asked to get around it.
#[derive(Debug)]
pub struct HostRefused(pub &'static str);

impl std::fmt::Display for HostRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

/// `_IOW('T', 202, int)`; not exported by the libc crate.
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

fn ifreq(name: &CStr) -> libc::ifreq {
    // SAFETY: ifreq is plain old data; all-zero is a valid value.
    let mut r: libc::ifreq = unsafe { std::mem::zeroed() };
    // The interface name goes in ifr_name (IFNAMSIZ: 16 bytes with its NUL), which the
    // zeroed bytes after it supply.
    for (d, s) in r.ifr_name.iter_mut().zip(name.to_bytes()) {
        *d = *s as libc::c_char;
    }
    r
}

fn sockaddr(ip: Ipv4Addr) -> libc::sockaddr {
    let sin = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            // s_addr is in network byte order: the octets go into memory as they are.
            s_addr: u32::from_ne_bytes(ip.octets()),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: sockaddr_in and sockaddr are both 16 bytes; the kernel reads it
    // back as sockaddr_in because of sin_family.
    unsafe { std::mem::transmute(sin) }
}

/// A socket to issue interface ioctls on.
fn ctl_socket() -> Result<OwnedFd> {
    // SAFETY: plain syscall; the fd is owned right away.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        bail!("socket: {}", Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn ioctl(fd: &OwnedFd, req: libc::c_ulong, arg: *mut libc::c_void, what: &str) -> Result<()> {
    // SAFETY: `arg` points at the struct `req` expects (ifreq / rtentry).
    if unsafe { libc::ioctl(fd.as_raw_fd(), req as _, arg) } < 0 {
        // Kept as an io::Error: the caller tells permission problems apart.
        return Err(anyhow::Error::new(Error::last_os_error()).context(what.to_string()));
    }
    Ok(())
}

/// Create a TUN device (layer 3, no packet-info header). It is not
/// persistent: the kernel deletes it when the returned fd is closed.
pub fn create_tun(name: &CStr) -> Result<OwnedFd> {
    // SAFETY: plain syscall on a constant path; the fd is owned right away.
    let fd = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(anyhow::Error::new(Error::last_os_error()).context(HostRefused("open /dev/net/tun")));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // TUNSETIFF creates the device `name` and attaches it to this fd. IFF_TUN: bare IP
    // packets, no Ethernet header; IFF_NO_PI: no 4-byte flags/protocol prefix on each.
    let mut r = ifreq(name);
    r.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
    ioctl(&fd, TUNSETIFF, &mut r as *mut _ as *mut _, "TUNSETIFF")?;
    Ok(fd)
}

/// Bring a link up.
pub fn link_up(name: &CStr) -> Result<()> {
    let s = ctl_socket()?;
    // SIOCSIFFLAGS sets every flag at once: start from the current ones (SIOCGIFFLAGS).
    let mut r = ifreq(name);
    ioctl(&s, libc::SIOCGIFFLAGS, &mut r as *mut _ as *mut _, "SIOCGIFFLAGS")?;
    // SAFETY: SIOCGIFFLAGS filled the flags member of the union.
    unsafe { r.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short };
    ioctl(&s, libc::SIOCSIFFLAGS, &mut r as *mut _ as *mut _, "SIOCSIFFLAGS")
        .with_context(|| format!("bring {name:?} up"))
}

/// Give a link an IPv4 address, netmask and MTU.
pub fn set_addr(name: &CStr, ip: Ipv4Addr, prefix: u8, mtu: u32) -> Result<()> {
    let s = ctl_socket()?;
    let mut r = ifreq(name);
    r.ifr_ifru.ifru_addr = sockaddr(ip);
    ioctl(&s, libc::SIOCSIFADDR, &mut r as *mut _ as *mut _, "SIOCSIFADDR")?;
    // The same ifreq for each call, its union holding the value that call sets. Prefix 0
    // would shift by 32, which overflows: an all-zero mask.
    let mask = Ipv4Addr::from(u32::MAX.checked_shl(32 - prefix as u32).unwrap_or(0));
    r.ifr_ifru.ifru_netmask = sockaddr(mask);
    ioctl(&s, libc::SIOCSIFNETMASK, &mut r as *mut _ as *mut _, "SIOCSIFNETMASK")?;
    r.ifr_ifru.ifru_mtu = mtu as libc::c_int;
    ioctl(&s, libc::SIOCSIFMTU, &mut r as *mut _ as *mut _, "SIOCSIFMTU")
}

/// Set how many packets a link may hold for its reader. By netlink: the ioctl
/// (SIOCSIFTXQLEN) wants the host's CAP_NET_ADMIN, not just the namespace's.
pub fn set_queue_len(name: &CStr, packets: u32) -> Result<()> {
    /// struct nlmsghdr, struct ifinfomsg, then one struct rtattr with its value.
    #[repr(C)]
    struct Request {
        head: libc::nlmsghdr,
        family: u8,
        pad: u8,
        kind: u16,
        index: libc::c_int,
        flags: u32,
        change: u32,
        attr_len: u16,
        attr: u16,
        packets: u32,
    }
    // SAFETY: plain syscalls; the request is laid out as rtnetlink expects, and the answer
    // (struct nlmsghdr, then the error as an int) read into a buffer of our own.
    unsafe {
        let index = libc::if_nametoindex(name.as_ptr()) as libc::c_int;
        let request = Request {
            head: libc::nlmsghdr {
                nlmsg_len: std::mem::size_of::<Request>() as u32,
                nlmsg_type: libc::RTM_NEWLINK,
                nlmsg_flags: (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16,
                nlmsg_seq: 1,
                nlmsg_pid: 0,
            },
            family: libc::AF_UNSPEC as u8,
            pad: 0,
            kind: 0,
            index,
            flags: 0,
            change: 0,
            attr_len: 8,
            attr: libc::IFLA_TXQLEN,
            packets,
        };
        let fd = libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        );
        if fd < 0 {
            return Err(Error::last_os_error()).context("netlink socket");
        }
        let s = OwnedFd::from_raw_fd(fd);
        let len = std::mem::size_of::<Request>();
        if libc::send(s.as_raw_fd(), (&raw const request).cast(), len, 0) != len as isize {
            return Err(Error::last_os_error()).context("RTM_NEWLINK");
        }
        // The kernel has handled it, and answered, by the time send returns.
        let mut answer = [0i32; 64];
        let n = libc::recv(
            s.as_raw_fd(),
            answer.as_mut_ptr().cast(),
            std::mem::size_of_val(&answer),
            libc::MSG_DONTWAIT,
        );
        let head = std::mem::size_of::<libc::nlmsghdr>();
        ensure!(n >= (head + 4) as isize, "RTM_NEWLINK: no answer");
        match answer[head / 4] {
            0 => Ok(()),
            e => Err(Error::from_raw_os_error(-e)).context("RTM_NEWLINK"),
        }
    }
}

/// Route everything without a more specific route through `dev`.
pub fn default_route(dev: &CStr) -> Result<()> {
    let s = ctl_socket()?;
    // SAFETY: rtentry is plain old data; all-zero is a valid value.
    let mut rt: libc::rtentry = unsafe { std::mem::zeroed() };
    // 0.0.0.0/0 matches every address. With no gateway (0.0.0.0, no RTF_GATEWAY) the route
    // is on-link: packets go straight out of `dev`.
    rt.rt_dst = sockaddr(Ipv4Addr::UNSPECIFIED);
    rt.rt_genmask = sockaddr(Ipv4Addr::UNSPECIFIED);
    rt.rt_gateway = sockaddr(Ipv4Addr::UNSPECIFIED);
    rt.rt_flags = libc::RTF_UP;
    // The kernel only reads the name during the call.
    rt.rt_dev = dev.as_ptr() as *mut libc::c_char;
    ioctl(
        &s,
        libc::SIOCADDRT,
        &mut rt as *mut _ as *mut _,
        "SIOCADDRT (default route)",
    )
}

/// Listen backlog: capped by the namespace's net.core.somaxconn.
pub const BACKLOG: u32 = 4096;

/// A TCP listener on `addr` (IPv4 or IPv6), with a backlog large enough for
/// bursts of connections arriving through the TUN device (std listens with
/// 128).
pub fn listen(addr: SocketAddr) -> Result<TcpListener> {
    let l = TcpListener::bind(addr).with_context(|| format!("bind {addr}"))?;
    // Calling listen() again on a listening socket only resizes its backlog.
    // SAFETY: plain syscall on a socket we own.
    if unsafe { libc::listen(l.as_raw_fd(), BACKLOG as libc::c_int) } < 0 {
        bail!("listen {addr}: {}", Error::last_os_error());
    }
    Ok(l)
}

/// Like `listen`, but an error (EADDRINUSE) also where somebody has bound
/// `addr` and does not listen yet. SO_REUSEADDR, which std sets, would let us
/// take it, and their listen() would fail. Without it, connections left of
/// former listeners (TIME_WAIT) are in the way as well: `connected` says
/// whether there are any on `addr`, which only then need be found out.
pub fn listen_if_free(addr: SocketAddr, connected: impl FnOnce() -> std::io::Result<bool>) -> Result<TcpListener> {
    match bind_alone(addr) {
        Err(e) if e.raw_os_error() == Some(libc::EADDRINUSE) && connected()? => listen(addr),
        r => Ok(r?),
    }
}

/// Bind `addr` without SO_REUSEADDR and listen on it; set only then, for the
/// next one to bind it while connections of ours are left.
fn bind_alone(addr: SocketAddr) -> std::io::Result<TcpListener> {
    use nix::sys::socket::{self, AddressFamily, SockFlag, SockType, SockaddrIn, SockaddrIn6};
    let new = |family| socket::socket(family, SockType::Stream, SockFlag::SOCK_CLOEXEC, None);
    let s = match addr {
        SocketAddr::V4(a) => {
            let s = new(AddressFamily::Inet)?;
            socket::bind(s.as_raw_fd(), &SockaddrIn::from(a))?;
            s
        }
        SocketAddr::V6(a) => {
            let s = new(AddressFamily::Inet6)?;
            socket::bind(s.as_raw_fd(), &SockaddrIn6::from(a))?;
            s
        }
    };
    socket::setsockopt(&s, socket::sockopt::ReuseAddr, &true)?;
    // SAFETY: plain syscall on a socket we own.
    if unsafe { libc::listen(s.as_raw_fd(), BACKLOG as libc::c_int) } < 0 {
        return Err(Error::last_os_error());
    }
    Ok(TcpListener::from(s))
}
