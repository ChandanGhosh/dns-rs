//! Batched datagram sends through `sendmmsg(2)` (Linux only).
//!
//! The UDP receive loop may produce several immediate replies (cache hits and
//! short-circuit answers) while draining one `recvmmsg(2)` harvest. Sending
//! them with a single `sendmmsg(2)` reduces per-reply syscall overhead while
//! preserving per-destination addressing.

#![allow(unsafe_code)]

use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, RawFd};

use socket2::SockAddr;
use tokio::net::UdpSocket;

/// Send `messages` as datagrams in as few `sendmmsg(2)` calls as possible.
///
/// Each entry is `(payload, destination)`. The call is non-blocking
/// (`MSG_DONTWAIT`). If the socket would block after sending some messages,
/// `Ok(sent)` returns the number successfully handed to the kernel; the
/// caller should deliver the remainder asynchronously to avoid stalling the
/// receive loop.
///
/// # Errors
///
/// Returns an I/O error when no messages were sent and the socket reported a
/// failure other than `WouldBlock`/`Interrupted`.
pub(crate) fn send_batch(
    socket: &UdpSocket,
    messages: &[(&[u8], SocketAddr)],
) -> io::Result<usize> {
    send_batch_with(socket.as_raw_fd(), messages, sendmmsg_once)
}

fn sendmmsg_once(
    fd: RawFd,
    headers: *mut libc::mmsghdr,
    count: libc::c_uint,
) -> io::Result<libc::c_int> {
    // SAFETY: `fd` is the borrowed socket, and the caller keeps `headers` and
    // the iovecs it points to alive, with `count` initialised headers.
    let sent = unsafe { libc::sendmmsg(fd, headers, count, libc::MSG_DONTWAIT as _) };
    if sent < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(sent)
    }
}

fn empty_header() -> libc::msghdr {
    // SAFETY: all-zero is a valid `msghdr` bit pattern (null pointers, zero
    // lengths); every field used by `sendmmsg` is set explicitly below.
    unsafe { std::mem::zeroed() }
}

fn send_batch_with<F>(
    fd: RawFd,
    messages: &[(&[u8], SocketAddr)],
    mut raw_send: F,
) -> io::Result<usize>
where
    F: FnMut(RawFd, *mut libc::mmsghdr, libc::c_uint) -> io::Result<libc::c_int>,
{
    if messages.is_empty() {
        return Ok(0);
    }

    // `SockAddr` (socket2) keeps `sockaddr_storage`-sized data with a length.
    // Build owned address/storage and iovecs that live for the duration of the syscall.
    let mut addrs: Vec<SockAddr> = Vec::with_capacity(messages.len());
    let mut iovecs: Vec<libc::iovec> = Vec::with_capacity(messages.len());
    let mut hdrs: Vec<libc::mmsghdr> = Vec::with_capacity(messages.len());

    for (payload, dest) in messages {
        addrs.push(SockAddr::from(*dest));
        iovecs.push(libc::iovec {
            iov_base: payload.as_ptr() as *mut libc::c_void,
            iov_len: payload.len(),
        });
    }

    // Build headers after vectors are populated so pointers remain stable
    // (we don't mutate/resize these vectors again).
    for index in 0..messages.len() {
        let mut header = empty_header();
        header.msg_name = addrs[index].as_ptr() as *mut libc::c_void;
        header.msg_namelen = addrs[index].len();
        header.msg_iov = &raw mut iovecs[index];
        header.msg_iovlen = 1;
        hdrs.push(libc::mmsghdr {
            msg_hdr: header,
            msg_len: 0,
        });
    }

    let mut sent_total = 0usize;
    while sent_total < hdrs.len() {
        let remaining = (hdrs.len() - sent_total) as libc::c_uint;
        match raw_send(fd, hdrs[sent_total..].as_mut_ptr(), remaining) {
            Ok(sent) if sent > 0 => sent_total += sent as usize,
            Ok(_) => {
                // No messages sent; treat as would-block so caller can fall back.
                if sent_total == 0 {
                    return Err(ErrorKind::WouldBlock.into());
                }
                return Ok(sent_total);
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == ErrorKind::WouldBlock => return Ok(sent_total),
            Err(err) => {
                if sent_total == 0 {
                    return Err(err);
                }
                // Some messages were sent before an error; report partial progress.
                return Ok(sent_total);
            }
        }
    }

    Ok(sent_total)
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::{BTreeSet, VecDeque};
    use std::io::{self, ErrorKind};
    use std::net::SocketAddr;
    use std::os::fd::RawFd;

    use libc::c_int;
    use tokio::net::UdpSocket;

    use super::{send_batch, send_batch_with, sendmmsg_once};

    fn messages() -> Vec<(&'static [u8], SocketAddr)> {
        let dest: SocketAddr = "127.0.0.1:9".parse().expect("destination");
        vec![(&b"one"[..], dest), (&b"two"[..], dest)]
    }

    #[test]
    fn empty_input_skips_the_syscall() {
        let sent = send_batch_with(-1, &[], |_, _, _| -> io::Result<c_int> {
            panic!("no syscall for empty input")
        })
        .expect("empty send");
        assert_eq!(sent, 0);
    }

    #[test]
    fn interrupted_syscall_is_retried() {
        let attempts = Cell::new(0);
        let sent = send_batch_with(-1, &messages(), |_, _, _| -> io::Result<c_int> {
            let attempt = attempts.get() + 1;
            attempts.set(attempt);
            if attempt < 3 {
                Err(ErrorKind::Interrupted.into())
            } else {
                Ok(1)
            }
        })
        .expect("retry");
        assert_eq!(sent, 2);
        assert_eq!(attempts.get(), 4);
    }

    #[test]
    fn zero_progress_is_reported_as_would_block() {
        let error = send_batch_with(-1, &messages(), |_, _, _| Ok(0)).expect_err("would block");
        assert_eq!(error.kind(), ErrorKind::WouldBlock);
    }

    #[test]
    fn would_block_before_progress_returns_zero() {
        let sent = send_batch_with(-1, &messages(), |_, _, _| Err(ErrorKind::WouldBlock.into()))
            .expect("would block");
        assert_eq!(sent, 0);
    }

    #[test]
    fn would_block_after_progress_returns_partial_count() {
        let attempts = Cell::new(0);
        let sent = send_batch_with(-1, &messages(), |_, _, _| -> io::Result<c_int> {
            let attempt = attempts.get() + 1;
            attempts.set(attempt);
            if attempt == 1 {
                Ok(1)
            } else {
                Err(ErrorKind::WouldBlock.into())
            }
        })
        .expect("partial send");
        assert_eq!(sent, 1);
        assert_eq!(attempts.get(), 2);
    }

    #[test]
    fn nonrecoverable_error_before_progress_is_returned() {
        let result = send_batch_with(-1, &messages(), |_, _, _| {
            Err(io::Error::new(ErrorKind::ConnectionRefused, "refused"))
        });
        assert_eq!(
            result.expect_err("io error").kind(),
            ErrorKind::ConnectionRefused
        );
    }

    #[test]
    fn nonrecoverable_error_after_progress_returns_partial_count() {
        let attempts = Cell::new(0);
        let sent = send_batch_with(-1, &messages(), |_, _, _| -> io::Result<c_int> {
            let attempt = attempts.get() + 1;
            attempts.set(attempt);
            if attempt == 1 {
                Ok(1)
            } else {
                Err(io::Error::new(ErrorKind::ConnectionRefused, "refused"))
            }
        })
        .expect("partial send");
        assert_eq!(sent, 1);
        assert_eq!(attempts.get(), 2);
    }

    #[tokio::test]
    async fn sends_multiple_datagrams() {
        let receiver = UdpSocket::bind("127.0.0.1:0").await.expect("bind receiver");
        let sender = UdpSocket::bind("127.0.0.1:0").await.expect("bind sender");
        let dest: SocketAddr = receiver.local_addr().expect("dest");
        let messages: Vec<(&[u8], SocketAddr)> =
            vec![(b"one".as_ref(), dest), (b"two".as_ref(), dest)];

        let sent = send_batch(&sender, &messages).expect("send");
        assert_eq!(sent, 2);

        let mut received = BTreeSet::new();
        for _ in 0..2 {
            let mut buf = [0u8; 16];
            let (n, _) = receiver.recv_from(&mut buf).await.expect("recv");
            received.insert(buf[..n].to_vec());
        }
        assert_eq!(received, BTreeSet::from([b"one".to_vec(), b"two".to_vec()]));
    }

    #[test]
    fn injected_send_results_cover_every_retry_and_partial_path() {
        let script: RefCell<VecDeque<io::Result<c_int>>> = RefCell::new(VecDeque::new());
        let mut raw_send = |_: RawFd, _: *mut libc::mmsghdr, _: libc::c_uint| {
            script
                .borrow_mut()
                .pop_front()
                .expect("scripted send result")
        };

        let empty = send_batch_with(-1, &[], &mut raw_send).expect("empty send");
        assert_eq!(empty, 0);

        script.borrow_mut().extend([Ok(2)]);
        let complete = send_batch_with(-1, &messages(), &mut raw_send).expect("complete send");
        assert_eq!(complete, 2);

        script.borrow_mut().extend([Ok(0)]);
        let error = send_batch_with(-1, &messages(), &mut raw_send).expect_err("zero progress");
        assert_eq!(error.kind(), ErrorKind::WouldBlock);

        script.borrow_mut().extend([Ok(1), Ok(0)]);
        let partial = send_batch_with(-1, &messages(), &mut raw_send).expect("partial then zero");
        assert_eq!(partial, 1);

        script
            .borrow_mut()
            .extend([Err(ErrorKind::Interrupted.into()), Ok(2)]);
        let retried = send_batch_with(-1, &messages(), &mut raw_send).expect("retry");
        assert_eq!(retried, 2);

        script
            .borrow_mut()
            .extend([Err(ErrorKind::WouldBlock.into())]);
        let blocked = send_batch_with(-1, &messages(), &mut raw_send).expect("would block");
        assert_eq!(blocked, 0);

        script
            .borrow_mut()
            .extend([Ok(1), Err(ErrorKind::WouldBlock.into())]);
        let partial = send_batch_with(-1, &messages(), &mut raw_send).expect("partial would block");
        assert_eq!(partial, 1);

        script
            .borrow_mut()
            .extend([Err(io::Error::new(ErrorKind::ConnectionRefused, "refused"))]);
        let error = send_batch_with(-1, &messages(), &mut raw_send).expect_err("io error");
        assert_eq!(error.kind(), ErrorKind::ConnectionRefused);

        script.borrow_mut().extend([
            Ok(1),
            Err(io::Error::new(ErrorKind::ConnectionRefused, "refused")),
        ]);
        let partial = send_batch_with(-1, &messages(), &mut raw_send).expect("partial io error");
        assert_eq!(partial, 1);
        assert_eq!(script.borrow().len(), 0);
    }

    #[test]
    fn sendmmsg_once_reports_a_failed_syscall() {
        let error = send_batch_with(-1, &messages(), sendmmsg_once).expect_err("invalid fd");
        assert_eq!(error.raw_os_error(), Some(libc::EBADF));
    }
}
