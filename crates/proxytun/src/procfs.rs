//! Parsing what proxytun reads from /proc: a process's parent, process group
//! and session (`/proc/<pid>/stat`), and the kernel release
//! (`/proc/sys/kernel/osrelease`).

/// The fields of /proc/<pid>/stat proxytun looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcStat {
    pub ppid: libc::pid_t,
    pub pgrp: libc::pid_t,
    pub session: libc::pid_t,
}

pub fn proc_stat(pid: libc::pid_t) -> Option<ProcStat> {
    // The name need not be UTF-8: the kernel cuts it at 15 bytes, mid-character if need be.
    let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
    parse_stat(&String::from_utf8_lossy(&stat))
}

/// The process group of `pid`. From the kernel, not /proc, whose pids may be
/// others (see `own_pid`).
pub fn pgrp_of(pid: libc::pid_t) -> Option<libc::pid_t> {
    // SAFETY: plain syscall.
    let pgrp = unsafe { libc::getpgid(pid) };
    (pgrp >= 0).then_some(pgrp)
}

/// Our children as the kernel lists them (its CONFIG_PROC_CHILDREN), whatever
/// `hidepid` hides. The main thread's, which starts them all and is given the
/// orphans. Pids are /proc's own, as in `children_of`.
pub fn listed_children() -> std::io::Result<Vec<libc::pid_t>> {
    let list = std::fs::read_to_string(format!("/proc/self/task/{}/children", own_pid()?))?;
    Ok(list.split_whitespace().filter_map(|p| p.parse().ok()).collect())
}

/// The children of `pid`, zombies included (those /proc shows us: with
/// `hidepid`, other users' and non-dumpable ones are missing). All pids are
/// /proc's own (see `own_pid`). An error where one may have been missed.
pub fn children_of(pid: libc::pid_t) -> std::io::Result<Vec<libc::pid_t>> {
    let mut out = Vec::new();
    for e in std::fs::read_dir("/proc")? {
        let Some(p) = e?.file_name().to_str().and_then(|n| n.parse().ok()) else {
            continue;
        };
        match std::fs::read(format!("/proc/{p}/stat")) {
            Ok(stat) if parse_stat(&String::from_utf8_lossy(&stat)).is_some_and(|s| s.ppid == pid) => out.push(p),
            Ok(_) => {}
            // Out of fds or memory says nothing about `p`; else it has ended, or is hidden.
            Err(e) if matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM)) => return Err(e),
            Err(_) => {}
        }
    }
    Ok(out)
}

/// The calling process's pid as /proc has it: another one than getpid's where
/// /proc is an outer pid namespace's (`unshare --pid` without `--mount-proc`).
pub fn own_pid() -> std::io::Result<libc::pid_t> {
    let link = std::fs::read_link("/proc/self")?;
    let pid = link.to_str().and_then(|p| p.parse().ok());
    pid.ok_or_else(|| std::io::ErrorKind::InvalidData.into())
}

/// "pid (comm) state ppid pgrp session ...": comm may hold spaces and
/// parentheses, so fields are counted from the last ')'.
fn parse_stat(stat: &str) -> Option<ProcStat> {
    // Past ") ": the state letter (skipped), then ppid, pgrp and session.
    let mut f = stat.get(stat.rfind(')')? + 2..)?.split_whitespace().skip(1);
    let mut next = || f.next()?.parse().ok();
    Some(ProcStat {
        ppid: next()?,
        pgrp: next()?,
        session: next()?,
    })
}

/// Parse "3.10.0-1160.el7.x86_64" -> (3, 10).
pub fn parse_kernel(release: &str) -> Option<(u32, u32)> {
    let mut it = release.split(|c: char| !c.is_ascii_digit());
    let major = it.next()?.parse().ok()?;
    let minor = it.next()?.parse().ok()?;
    Some((major, minor))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_whose_name_is_cut_mid_character_is_still_found() {
        std::thread::spawn(|| {
            // SAFETY: names this thread only, with a NUL-terminated string.
            let tid = unsafe {
                libc::prctl(libc::PR_SET_NAME, c"my\xe6\x9c".as_ptr());
                libc::syscall(libc::SYS_gettid) as libc::pid_t
            };
            assert_eq!(proc_stat(tid).unwrap().pgrp, unsafe { libc::getpgrp() });
        })
        .join()
        .unwrap();
    }

    #[test]
    fn pgrp_is_read_past_a_command_name_with_spaces_and_parens() {
        assert_eq!(
            parse_stat("4242 (my (odd) prog) S 1 777 778 0 -1 4194560"),
            Some(ProcStat {
                ppid: 1,
                pgrp: 777,
                session: 778
            })
        );
        assert_eq!(parse_stat("garbage"), None);
    }

    #[test]
    fn kernel_release_parsing() {
        assert_eq!(parse_kernel("3.10.0-1160.el7.x86_64"), Some((3, 10)));
        assert_eq!(parse_kernel("6.18.54.1-microsoft-standard-WSL2"), Some((6, 18)));
        assert_eq!(parse_kernel("5.4"), Some((5, 4)));
        assert_eq!(parse_kernel("garbage"), None);
        assert_eq!(parse_kernel(""), None);
    }
}
