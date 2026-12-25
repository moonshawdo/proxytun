//! The end of every relayed connection: copy its bytes both ways, counting
//! them, then close both sides (a reset after an abort) and log how it ended.
//! Shared by `relay::route` and the binary's host-port forwarding.

use anyhow::{anyhow, Result};
use std::future::{poll_fn, Future};
use std::io;
use std::pin::{pin, Pin};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{copy_bidirectional_with_sizes, AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::watch;

/// Where the program is, for the connections still being relayed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Program {
    #[default]
    Running,
    /// Its whole tree has ended. What it sent is still delivered; nobody is
    /// left to take what comes back.
    Gone,
    /// No more time for that: what is still relayed ends as an abort.
    Cut,
}

/// Bytes relayed so far, all connections together: `up` from the program
/// towards its targets, `down` back; and whether the program is still there.
#[derive(Default)]
pub struct Traffic {
    pub up: AtomicU64,
    pub down: AtomicU64,
    pub program: watch::Sender<Program>,
}

impl Traffic {
    /// Resolves once the program has ended (`Program::Gone`, or already `Cut`).
    pub async fn program_gone(&self) {
        // (The sender is ours: no error.)
        let _ = self.program.subscribe().wait_for(|p| *p != Program::Running).await;
    }

    async fn cut(&self) {
        let _ = self.program.subscribe().wait_for(|p| *p == Program::Cut).await;
    }
}

/// `dial` the way out for `inbound`, unless the program ends meanwhile and
/// has sent nothing on it, or time is up: given up on then.
pub async fn dial_for<T>(inbound: &TcpStream, traffic: &Traffic, dial: impl Future<Output = Result<T>>) -> Result<T> {
    let pointless = async {
        traffic.program_gone().await;
        // Its socket is closed by now, or about to be: what it sent, or the end (a reset too).
        if matches!(inbound.peek(&mut [0]).await, Ok(1..)) {
            traffic.cut().await;
        }
    };
    tokio::select! {
        biased;
        r = dial => r,
        _ = async { tokio::select! { _ = pointless => {}, _ = traffic.cut() => {} } } => {
            Err(anyhow!("given up, the program has ended"))
        }
    }
}

/// Bytes one connection moved each way.
#[derive(Debug, Default, PartialEq, Eq)]
struct Transfer {
    up: u64,
    down: u64,
}

/// The line every relayed connection ends with: how long it lived, how long
/// reaching its proxy (or the target itself) took, through what, the bytes
/// each way, and how it ended. Enough to tell a slow proxy from a slow
/// transfer, at the default log level.
fn log_closed(start: Instant, dial: Duration, via: &str, moved: &Transfer, r: &Result<()>) {
    let (ms, dial_ms) = (start.elapsed().as_millis() as u64, dial.as_millis() as u64);
    let (up, down) = (moved.up, moved.down);
    match r {
        Ok(()) => tracing::info!(ms, dial_ms, via = %via, up, down, "closed"),
        Err(e) => tracing::info!(ms, dial_ms, via = %via, up, down, "closed: {e:#}"),
    }
}

/// The end of every relayed connection, once its way out (`via`) is dialed
/// or failed to be: copy both ways, then log how it ended. An abort reaches
/// each side as one, a reset: a transfer cut off, or a target that could not
/// be reached, must not look like a complete (or empty) one ending in a FIN.
/// `start` is when the connection came in, `dial` how long dialing took;
/// `to_program` says that the program is at the far end, not at `inbound`.
pub async fn finish(
    mut inbound: TcpStream,
    out: Result<TcpStream>,
    traffic: &Traffic,
    start: Instant,
    dial: Duration,
    via: &str,
    to_program: bool,
) -> Result<()> {
    let (moved, r) = match out {
        Ok(mut out) => {
            let (moved, r) = pump(&mut inbound, &mut out, traffic, to_program).await;
            // The copy broke midway: with a zero linger, closing `out` (it drops at the end
            // of this arm) sends an RST instead of a FIN, so the target sees an abort.
            if r.is_err() {
                let _ = out.set_zero_linger();
            }
            (moved, r)
        }
        Err(e) => (Transfer::default(), Err(e)),
    };
    // Dial failed or the copy broke: the program's side is reset too when `inbound` drops,
    // so it never sees a clean end.
    if r.is_err() {
        let _ = inbound.set_zero_linger();
    }
    log_closed(start, dial, via, &moved, &r);
    r
}

/// Copy both ways until both sides are done, and say how many bytes went
/// each way (`up` = read from `a`), also when it ended in an error. A plain
/// copy, not splice(2): for connections that came in through the TUN device
/// it measured about a third faster (the TUN thread is the bottleneck either
/// way, and splice only adds to it). See docs/DESIGN.md. Once the program
/// (`b` if `to_program`, else `a`) is gone, its own direction is all that is
/// waited for.
async fn pump(a: &mut TcpStream, b: &mut TcpStream, traffic: &Traffic, to_program: bool) -> (Transfer, Result<()>) {
    // No Nagle on either leg: a relay must pass small writes on at once.
    a.set_nodelay(true).ok();
    b.set_nodelay(true).ok();
    let (a_shut, b_shut) = (AtomicBool::new(false), AtomicBool::new(false));
    // Shut down once all the program sent has been passed on.
    let delivered = if to_program { &a_shut } else { &b_shut };
    // Counted in wrappers as bytes pass: the copy's own counts are lost when it fails.
    let mut a = Counted {
        s: a,
        n: 0,
        total: &traffic.up,
        shut: &a_shut,
    };
    let mut b = Counted {
        s: b,
        n: 0,
        total: &traffic.down,
        shut: &b_shut,
    };
    // Each direction runs until its reader hits EOF, then shuts down the other side's
    // writing half (a FIN); the first error ends both directions.
    // 64 KiB buffers: the 8 KiB default costs throughput on fast links.
    let r = {
        let mut copy = pin!(copy_bidirectional_with_sizes(&mut a, &mut b, 64 * 1024, 64 * 1024));
        let mut program = traffic.program.subscribe();
        loop {
            let now = *program.borrow_and_update();
            if now == Program::Cut {
                break Err(anyhow!("cut off, the program has ended"));
            }
            let step = poll_fn(|cx| match copy.as_mut().poll(cx) {
                Poll::Ready(r) => Poll::Ready(r.map(|_| ()).map_err(Into::into)),
                Poll::Pending if now == Program::Gone && delivered.load(Ordering::Relaxed) => Poll::Ready(Ok(())),
                Poll::Pending => Poll::Pending,
            });
            tokio::select! {
                biased;
                r = step => break r,
                _ = program.changed() => {}
            }
        }
    };
    (Transfer { up: a.n, down: b.n }, r)
}

/// One side of a relayed connection, counting the bytes read from it (in `n`,
/// and in the shared `total` as they pass, so long transfers show up in the
/// stats before they end) and noting when its writing half is shut down.
struct Counted<'a> {
    s: &'a mut TcpStream,
    n: u64,
    total: &'a AtomicU64,
    shut: &'a AtomicBool,
}

impl AsyncRead for Counted<'_> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        // Count only what this read appended to `buf`.
        let before = buf.filled().len();
        let r = Pin::new(&mut *self.s).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = r {
            let k = (buf.filled().len() - before) as u64;
            self.n += k;
            self.total.fetch_add(k, Ordering::Relaxed);
        }
        r
    }
}

// Writes pass straight through: every byte was already counted when read from its source.
impl AsyncWrite for Counted<'_> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.s).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.s).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let r = Pin::new(&mut *self.s).poll_shutdown(cx);
        if let Poll::Ready(Ok(())) = r {
            self.shut.store(true, Ordering::Relaxed);
        }
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (s, _) = l.accept().await.unwrap();
        (c, s)
    }

    type Pumped = tokio::task::JoinHandle<(Transfer, Result<()>, Arc<Traffic>)>;

    /// client <-> [a  pump  b] <-> server
    async fn pumped() -> (TcpStream, TcpStream, Pumped) {
        pumped_with(Arc::default(), false).await
    }

    async fn pumped_with(traffic: Arc<Traffic>, to_program: bool) -> (TcpStream, TcpStream, Pumped) {
        let (client, mut a) = tcp_pair().await;
        let (mut b, server) = tcp_pair().await;
        let h = tokio::spawn(async move {
            let (moved, r) = pump(&mut a, &mut b, &traffic, to_program).await;
            (moved, r, traffic)
        });
        (client, server, h)
    }

    #[tokio::test]
    async fn pump_turns_off_nagle_on_both_sides() {
        // Host port forwarding hands pump an outbound socket nobody else
        // configured: small writes (a prompt, a keystroke) must not wait for
        // more data on either leg.
        let (client, mut a) = tcp_pair().await;
        let (mut b, server) = tcp_pair().await;
        drop((client, server));
        let _ = pump(&mut a, &mut b, &Traffic::default(), false).await;
        assert!(a.nodelay().unwrap(), "inbound");
        assert!(b.nodelay().unwrap(), "outbound");
    }

    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i.wrapping_mul(31) % 251) as u8).collect()
    }

    #[tokio::test]
    async fn pump_moves_a_large_payload_intact_in_both_directions() {
        let (mut client, mut server, h) = pumped().await;
        let up = pattern(16 << 20);
        let down = pattern(9 << 20);
        let (up2, down2) = (up.clone(), down.clone());
        let srv = tokio::spawn(async move {
            let mut got = vec![0u8; up2.len()];
            server.read_exact(&mut got).await.unwrap();
            assert!(got == up2, "client->server bytes differ");
            server.write_all(&down2).await.unwrap();
            server.shutdown().await.unwrap();
        });
        client.write_all(&up).await.unwrap();
        client.shutdown().await.unwrap();
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        assert!(got == down, "server->client bytes differ");
        srv.await.unwrap();
        let (moved, r, traffic) = h.await.unwrap();
        r.unwrap();
        let (up, down) = (up.len() as u64, down.len() as u64);
        assert_eq!(moved, Transfer { up, down });
        assert_eq!(
            (traffic.up.load(Ordering::Relaxed), traffic.down.load(Ordering::Relaxed)),
            (up, down),
            "the shared totals follow"
        );
    }

    #[tokio::test]
    async fn pump_keeps_the_other_direction_open_after_a_half_close() {
        let (mut client, mut server, h) = pumped().await;
        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap(); // client is done sending
        let mut got = Vec::new();
        server.read_to_end(&mut got).await.unwrap(); // sees EOF after the data
        assert_eq!(got, b"request");
        server.write_all(b"late reply").await.unwrap(); // reverse path still works
        server.shutdown().await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"late reply");
        let (moved, r, _) = h.await.unwrap();
        r.unwrap();
        assert_eq!(moved, Transfer { up: 7, down: 10 });
    }

    #[tokio::test]
    async fn once_the_program_is_gone_only_what_it_sent_is_waited_for() {
        for to_program in [false, true] {
            let traffic = Arc::new(Traffic::default());
            let (client, server, h) = pumped_with(traffic.clone(), to_program).await;
            let (mut program, mut peer) = if to_program { (server, client) } else { (client, server) };
            let sent = pattern(16 << 20);
            let sent2 = sent.clone();
            // It sends, closes and ends, all before the peer (which never closes) reads much.
            let w = tokio::spawn(async move { program.write_all(&sent2).await.unwrap() });
            traffic.program.send_replace(Program::Gone);
            let mut got = Vec::new();
            peer.read_to_end(&mut got).await.unwrap();
            assert!(got == sent, "to_program {to_program}: {} bytes", got.len());
            w.await.unwrap();
            let r = tokio::time::timeout(Duration::from_secs(5), h).await;
            r.expect("nothing more to wait for").unwrap().1.unwrap();
        }
    }

    #[tokio::test]
    async fn what_cannot_be_delivered_in_time_ends_as_an_abort() {
        let traffic = Arc::new(Traffic::default());
        let (mut client, a) = tcp_pair().await;
        let (b, mut server) = tcp_pair().await;
        let t2 = traffic.clone();
        let h = tokio::spawn(async move { finish(a, Ok(b), &t2, Instant::now(), Duration::ZERO, "test", false).await });
        client.write_all(b"half of it").await.unwrap();
        let mut got = [0u8; 10];
        server.read_exact(&mut got).await.unwrap();
        traffic.program.send_replace(Program::Cut);
        assert!(h.await.unwrap().is_err());
        let e = server.read(&mut got).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionReset, "no clean end");
    }

    #[tokio::test]
    async fn a_reset_peer_ends_the_pump_instead_of_hanging() {
        use std::os::fd::AsRawFd;
        let (mut client, mut server, h) = pumped().await;
        // Some bytes get through first: they must still be counted.
        client.write_all(&[7; 1000]).await.unwrap();
        let mut first = [0u8; 1000];
        server.read_exact(&mut first).await.unwrap();
        // Abortive close of the client: RST instead of FIN.
        let abortive = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        unsafe {
            libc::setsockopt(
                client.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                &abortive as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::linger>() as u32,
            );
        }
        drop(client);
        let mut buf = [0u8; 8];
        let _ = server.read(&mut buf).await;
        let r = tokio::time::timeout(Duration::from_secs(5), h).await;
        let (moved, r, _) = r.expect("the pump must end after a reset").unwrap();
        assert!(r.is_err(), "a reset is an error");
        assert_eq!(moved.up, 1000, "bytes moved before the error are counted");
    }
}
