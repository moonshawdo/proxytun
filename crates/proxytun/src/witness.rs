//! Was a SIGINT / SIGQUIT / SIGTERM sent to our whole process group (or to
//! every process of a cgroup, as systemd does), so the program got it too, or
//! to proxytun alone, so it must be passed on? Both arrive as SI_USER.
//!
//! proxytun does not trace the program, so it cannot see what the program
//! receives. Instead we keep a witness: a tiny process in our process group that keeps the three
//! signals blocked, so one sent to the group stays pending there, and tells
//! us on its pipe (not through /proc, which `hidepid` may hide it from).
//!
//! It goes by the name `WITNESS_NAME`, in `ps` and to pkill / killall /
//! pidof alike: were it called proxytun, `pkill proxytun` would signal it
//! too, which would look like a group signal the program already has.
//!
//! The witness is double-forked so that it is not our child (we wait for all
//! our children before exiting) and quits when its pipe from us closes,
//! however we exit. Where it ends up our child after all (we are a pid
//! namespace's init, or were made a subreaper), `stop` closes the pipe once
//! the program is gone.

use anyhow::{bail, Result};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Mutex;

/// The witness's name: anything but "proxytun".
pub const WITNESS_NAME: &str = "signal-witness";

pub struct Witness {
    /// (The tests signal it directly.)
    #[cfg_attr(not(test), allow(dead_code))]
    pid: libc::pid_t,
    /// Our ends of its pipes, `None` once stopped. To it: `q` = "what is
    /// pending?" (it answers with the mask, 8 bytes, on the other), `c` =
    /// "forget it"; EOF = quit.
    pipes: Mutex<Option<(OwnedFd, OwnedFd)>>,
}

/// Bit for `sig` in a /proc status signal mask.
fn bit(sig: libc::c_int) -> u64 {
    1 << (sig - 1)
}

impl Witness {
    /// Start the witness. Must be called while we are single-threaded, with
    /// `sigs` already blocked (the witness inherits the mask), and before we
    /// become a subreaper.
    pub fn start(sigs: &[libc::c_int]) -> Result<Witness> {
        // Owned: closed on any way out, failing included.
        let (ctl_r, ctl_w) = crate::sys::pipe()?;
        let (back_r, back_w) = crate::sys::pipe()?;
        let set = crate::sys::sigset(sigs);
        // SAFETY: plain syscalls; the children only use async-signal-safe
        // calls on data prepared here.
        unsafe {
            match libc::fork() {
                -1 => bail!("fork: {}", std::io::Error::last_os_error()),
                0 => {
                    // The middle child. The witness must not hold our ends: a
                    // copy of ctl_w kept there would never let it see EOF.
                    drop((ctl_w, back_r));
                    // The witness is the grandchild; the middle child exits at
                    // once, orphaning it (a failed fork too: we then read EOF).
                    match libc::fork() {
                        0 => witness_loop(ctl_r.as_raw_fd(), back_w.as_raw_fd(), &set),
                        _ => libc::_exit(0),
                    }
                }
                child => {
                    // Likewise ours: with back_w still open here, a witness that
                    // died would not give EOF below.
                    drop((ctl_r, back_w));
                    // Reap the middle child.
                    let mut status = 0;
                    libc::waitpid(child, &mut status, 0);
                    // Blocks until the witness is ready (or EOF if it died).
                    let mut pid: libc::pid_t = 0;
                    let n = libc::read(
                        back_r.as_raw_fd(),
                        &mut pid as *mut _ as *mut _,
                        std::mem::size_of_val(&pid),
                    );
                    let pipes = (ctl_w, back_r);
                    if n != std::mem::size_of_val(&pid) as isize {
                        bail!("starting the signal witness failed");
                    }
                    Ok(Witness {
                        pid,
                        pipes: Mutex::new(Some(pipes)),
                    })
                }
            }
        }
    }

    /// Is `sig` pending in the witness, i.e. was it sent to our group?
    pub fn saw(&self, sig: libc::c_int) -> bool {
        let pipes = self.pipes.lock().unwrap_or_else(|e| e.into_inner());
        let Some((to, from)) = pipes.as_ref() else {
            return false;
        };
        let mut mask = [0u8; 8];
        // SAFETY: plain syscalls on pipes we own and local buffers.
        let answered = unsafe {
            let mut p = libc::pollfd {
                fd: from.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // An answer that came after we gave up on it would be taken for
            // the answer to this question, and every later one be one behind.
            let mut stale = [0u8; 64];
            while libc::poll(&mut p, 1, 0) == 1 && libc::read(from.as_raw_fd(), stale.as_mut_ptr().cast(), 64) > 0 {}
            // Ask (`q`), then wait at most a second for the 8-byte mask.
            libc::write(to.as_raw_fd(), b"q".as_ptr().cast(), 1) == 1
                && libc::poll(&mut p, 1, 1000) == 1
                && libc::read(from.as_raw_fd(), mask.as_mut_ptr().cast(), 8) == 8
        };
        answered && u64::from_ne_bytes(mask) & bit(sig) != 0
    }

    /// Forget the pending signals, so the next one can be told apart.
    pub fn clear(&self) {
        if let Some((to, _)) = self.pipes.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            // SAFETY: plain write of one byte on a pipe we own.
            unsafe { libc::write(to.as_raw_fd(), b"c".as_ptr().cast(), 1) };
        }
    }

    /// Let the witness go (the program is gone): it quits.
    pub fn stop(&self) {
        self.pipes.lock().unwrap_or_else(|e| e.into_inner()).take();
    }
}

/// Take the name `name`: as the command (`comm`, what pkill and
/// killall match) and as the command line (`pkill -f`, `ps`), overwriting
/// the arguments we were started with.
pub unsafe fn rename_self(name: &str) {
    let name = name.as_bytes();
    // comm holds at most 15 bytes and a NUL (TASK_COMM_LEN is 16).
    let mut comm = [0u8; 16];
    comm[..name.len()].copy_from_slice(name);
    libc::prctl(libc::PR_SET_NAME, comm.as_ptr(), 0, 0, 0);
    // arg_start and arg_end, fields 48 and 49 of /proc/self/stat (Linux 3.5).
    let Ok(stat) = std::fs::read_to_string("/proc/self/stat") else {
        return;
    };
    let Some(rest) = stat.rfind(')').and_then(|i| stat.get(i + 2..)) else {
        return;
    };
    // Counted from the last ')', as comm may hold spaces: `rest` starts at
    // field 3 (state), so 45 skipped put us at field 48.
    let mut f = rest.split_whitespace().skip(45).map(|v| v.parse::<usize>().ok());
    let (Some(Some(start)), Some(Some(end))) = (f.next(), f.next()) else {
        return;
    };
    // The kernel shows 0 for addresses it withholds.
    if start == 0 || end <= start {
        return;
    }
    // Our own (copied on fork) argument strings: overwritten in place.
    let args = std::slice::from_raw_parts_mut(start as *mut u8, end - start);
    // Clear them all, so no old argument shows through, then write the name,
    // keeping a final NUL.
    args.fill(0);
    let n = name.len().min(args.len() - 1);
    args[..n].copy_from_slice(&name[..n]);
}

/// A signal set as the 64-bit mask /proc shows (signal `sig` is bit `sig - 1`).
fn mask_of(set: &libc::sigset_t) -> u64 {
    (1..=64)
        .filter(|&s| unsafe { libc::sigismember(set, s) } == 1)
        .fold(0, |m, s| m | bit(s))
}

/// The witness itself: hold the signals blocked; answer `q` with what is
/// pending, drain on any other byte; on EOF (proxytun is gone, or done with
/// us), quit. Reports its pid on `back` once it is ready.
unsafe fn witness_loop(ctl: libc::c_int, back: libc::c_int, set: &libc::sigset_t) -> ! {
    rename_self(WITNESS_NAME);
    // Nothing but the pipes stays open: the program must not find stray fds
    // of ours in a process it can see.
    for fd in 0..1024 {
        if fd != ctl && fd != back {
            libc::close(fd);
        }
    }
    // Only the watched signals may reach it: a terminal hangup (SIGHUP to the
    // foreground group) or Ctrl+Z must neither kill nor stop the witness.
    for sig in 1..=libc::SIGRTMAX() {
        if libc::sigismember(set, sig) == 0 && sig != libc::SIGKILL && sig != libc::SIGSTOP {
            libc::signal(sig, libc::SIG_IGN);
        }
    }
    // Ready: report our pid, which proxytun cannot know otherwise (we are the
    // child of its child).
    let pid = libc::getpid();
    libc::write(back, &pid as *const _ as *const _, std::mem::size_of_val(&pid));
    let zero = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    let mut b = [0u8; 1];
    while libc::read(ctl, b.as_mut_ptr() as *mut _, 1) == 1 {
        if b[0] == b'q' {
            // Of the blocked signals, those sent to us and still pending.
            let mut pending: libc::sigset_t = std::mem::zeroed();
            libc::sigpending(&mut pending);
            let mask = mask_of(&pending).to_ne_bytes();
            libc::write(back, mask.as_ptr().cast(), 8);
        } else {
            // Take each pending signal of `set` off the queue without waiting,
            // until none is left.
            while libc::sigtimedwait(set, std::ptr::null_mut(), &zero) > 0 {}
        }
    }
    libc::_exit(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(pid: libc::pid_t, field: &str) -> u64 {
        let s = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        s.lines()
            .find_map(|l| l.strip_prefix(field))
            .map_or(0, |v| u64::from_str_radix(v.trim(), 16).unwrap())
    }

    #[test]
    fn the_witness_holds_group_signals_ignores_the_rest_and_quits_with_us() {
        let watched = [libc::SIGINT, libc::SIGQUIT, libc::SIGTERM];
        // As in proxytun: the watched signals are blocked before the start.
        let w = unsafe {
            let set = crate::sys::sigset(&watched);
            let mut old: libc::sigset_t = std::mem::zeroed();
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut old);
            let w = Witness::start(&watched);
            libc::pthread_sigmask(libc::SIG_SETMASK, &old, std::ptr::null_mut());
            w.unwrap()
        };
        let pid = w.pid;
        let all = watched.iter().fold(0, |m, &s| m | bit(s));
        assert_eq!(status(pid, "SigBlk:") & all, all, "watched signals stay pending");
        for s in [
            libc::SIGHUP,
            libc::SIGTSTP,
            libc::SIGTTIN,
            libc::SIGUSR1,
            libc::SIGPIPE,
            libc::SIGRTMAX(),
        ] {
            assert_ne!(status(pid, "SigIgn:") & bit(s), 0, "signal {s} would kill or stop it");
        }
        assert_eq!(
            status(pid, "SigIgn:") & all,
            0,
            "an ignored signal would not stay pending"
        );

        assert!(!w.saw(libc::SIGTERM));
        unsafe { libc::kill(pid, libc::SIGTERM) };
        assert!(w.saw(libc::SIGTERM));
        assert!(!w.saw(libc::SIGINT));
        w.clear();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while w.saw(libc::SIGTERM) {
            assert!(std::time::Instant::now() < deadline, "clear() did not drain it");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }

        // Not called proxytun (this test binary's name starts so), for pkill
        // and friends, nor in what ps shows.
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap();
        assert_eq!(comm, format!("{WITNESS_NAME}\n"));
        let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap();
        let cmdline = String::from_utf8_lossy(&cmdline);
        assert!(cmdline.starts_with(WITNESS_NAME), "{cmdline:?}");
        assert!(!cmdline.contains("proxytun"), "{cmdline:?}");

        // An answer that comes too late (the witness held up, say by a
        // loaded machine) is not taken for the next one.
        unsafe { libc::kill(pid, libc::SIGSTOP) };
        assert!(!w.saw(libc::SIGTERM), "no answer within the second");
        unsafe { libc::kill(pid, libc::SIGCONT) };
        std::thread::sleep(std::time::Duration::from_millis(200)); // it answers, late
        unsafe { libc::kill(pid, libc::SIGTERM) };
        assert!(w.saw(libc::SIGTERM), "the late answer was taken for this one");
        w.clear();

        // Told to stop (the program is gone), it quits; asked after, nothing.
        w.stop();
        while std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| !s.contains(") Z")) {
            assert!(std::time::Instant::now() < deadline, "the witness did not stop");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(!w.saw(libc::SIGTERM));
    }
}
