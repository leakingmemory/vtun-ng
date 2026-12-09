/*
   VTun - Virtual Tunnel over TCP/IP network.

   Copyright (C) 1998-2016  Maxim Krasnyansky <max_mk@yahoo.com>
   Copyright (C) 2025 Jan-Espen Oversand <sigsegv@radiotube.org>

   VTun has been derived from VPPP package by Maxim Krasnyansky.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 2 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.
*/
use crate::filedes::FileDes;
use crate::linkfd::LinkfdCtx;
use crate::syslog::SyslogObject;
use crate::{driver, lfd_mod, linkfd, mainvtun};

pub(crate) struct UdpProto {
    pub fd: FileDes,
}

impl UdpProto {
    #[cfg(not(target_os = "linux"))] /* freebsd */
    fn create_sockaddr_in() -> libc::sockaddr_in {
        libc::sockaddr_in {
            sin_family: 0,
            sin_port: 0,
            sin_addr: libc::in_addr { s_addr: 0 },
            sin_zero: [0i8; 8],
            sin_len: 0,
        }
    }
    #[cfg(target_os = "linux")] /* linux */
    fn create_sockaddr_in() -> libc::sockaddr_in {
        libc::sockaddr_in {
            sin_family: 0,
            sin_port: 0,
            sin_addr: libc::in_addr { s_addr: 0 },
            sin_zero: [0u8; 8],
        }
    }
}

impl driver::NetworkDriver for UdpProto {
    fn io_fd(&self) -> &FileDes {
        &self.fd
    }
    fn write(&self, ctx: &LinkfdCtx, buf: &mut Vec<u8>, flags: u16) -> bool {
        let payloadlen = buf.len();
        if (payloadlen & linkfd::VTUN_FSIZE_MASK as usize) != payloadlen
            || (flags & linkfd::VTUN_FSIZE_MASK as u16) != 0
        {
            return false;
        }
        buf.resize(payloadlen + 2, 0u8);
        for i in 0..payloadlen {
            buf[payloadlen - i + 1] = buf[payloadlen - i - 1];
        }
        let prefix = (payloadlen as u16) | flags;
        buf[0] = ((prefix & 0xff00) >> 8) as u8;
        buf[1] = (prefix & 0xff) as u8;

        loop {
            return match self.fd.write(buf) {
                Ok(_) => true,
                Err(_) => {
                    let errno = errno::errno();
                    if errno == errno::Errno(libc::EAGAIN) || errno == errno::Errno(libc::EINTR) {
                        if ctx.is_io_cancelled() {
                            return false;
                        }
                        self.fd.single_select_write(1);
                        continue;
                    }
                    /* A lost datagram is normal for UDP: drop the frame and
                     * let keep-alive decide whether the peer is gone. */
                    is_transient_error(errno) || is_not_connected_error(errno)
                }
            };
        }
    }

    fn read(&mut self, ctx: &mut mainvtun::VtunContext, buf: &mut Vec<u8>) -> Option<u16> {
        let mut hdrbuf: [u8; 2] = [0u8; 2];
        let mut from: libc::sockaddr_in = UdpProto::create_sockaddr_in();

        /* Late connect (NAT hack enabled) */
        if !ctx.is_rmt_fd_connected {
            loop {
                match self
                    .fd
                    .recvfrom_sockaddr_in(&mut hdrbuf, &mut from, libc::MSG_PEEK)
                {
                    Ok(_) => break,
                    Err(_) => {
                        let errno = errno::errno();
                        if errno == errno::Errno(libc::EAGAIN) || errno == errno::Errno(libc::EINTR)
                        {
                            continue;
                        } else {
                            return None;
                        }
                    }
                }
            }
            if !self.fd.connect_sockaddr_in(&from) {
                ctx.syslog(lfd_mod::LOG_ERR, "Can't connect socket");
                return None;
            }
            ctx.is_rmt_fd_connected = true;
        }

        /* Read frame */
        buf.resize(linkfd::VTUN_FRAME_SIZE + linkfd::VTUN_FRAME_OVERHEAD, 0u8);

        let mut hdr: u16;
        loop {
            let rlen = match self.fd.read_both(&mut hdrbuf, buf) {
                Ok(rlen) => rlen,
                Err(_) => {
                    let errno = errno::errno();
                    if errno == errno::Errno(libc::EAGAIN) || errno == errno::Errno(libc::EINTR) {
                        continue;
                    } else if is_transient_error(errno) {
                        /* Asynchronous ICMP/routing error on the connected socket */
                        buf.clear();
                        return Some(0);
                    } else {
                        return None;
                    }
                }
            };
            hdr = hdrbuf[0] as u16;
            hdr = hdr << 8;
            hdr = hdr | hdrbuf[1] as u16;
            let flen = hdr & linkfd::VTUN_FSIZE_MASK as u16;
            let flags = hdr & !(linkfd::VTUN_FSIZE_MASK as u16);

            if rlen < 2 || (rlen - 2) != flen as usize {
                /* Malformed or truncated datagram: drop it, the next one
                 * is a frame of its own. */
                buf.clear();
                return Some(0);
            }
            buf.resize(flen as usize, 0u8);

            return Some(flags);
        }
    }
}

/* Errors a connected UDP socket reports for conditions that may clear up
 * on their own: ICMP errors from the network, local routing changes and a
 * full interface queue. They concern a single datagram, not the session. */
fn is_transient_error(errno: errno::Errno) -> bool {
    let e = errno.0;
    e == libc::ECONNREFUSED
        || e == libc::EHOSTUNREACH
        || e == libc::ENETUNREACH
        || e == libc::EHOSTDOWN
        || e == libc::ENETDOWN
        || e == libc::EMSGSIZE
        || e == libc::ENOBUFS
}

/* Writing before the late connect of the NAT hack has happened */
fn is_not_connected_error(errno: errno::Errno) -> bool {
    let e = errno.0;
    e == libc::EDESTADDRREQ || e == libc::ENOTCONN
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::driver::NetworkDriver;
    use crate::mainvtun::VtunContext;

    fn udp_pair() -> (UdpProto, FileDes) {
        let (a, b) = FileDes::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0).unwrap();
        (UdpProto { fd: a }, b)
    }

    fn test_ctx() -> VtunContext {
        let mut ctx = crate::mainvtun::get_test_context();
        ctx.is_rmt_fd_connected = true;
        ctx
    }

    #[test]
    fn malformed_datagram_is_dropped_not_fatal() {
        let (mut proto, peer) = udp_pair();
        let mut ctx = test_ctx();
        /* Header claims 10 bytes of payload, datagram carries 3 */
        peer.write(&[0x00, 0x0a, 1, 2, 3]).unwrap();
        let mut buf = Vec::new();
        assert_eq!(proto.read(&mut ctx, &mut buf), Some(0));
        assert!(buf.is_empty());

        /* The next, well formed, datagram is still received */
        peer.write(&[0x00, 0x03, 7, 8, 9]).unwrap();
        assert_eq!(proto.read(&mut ctx, &mut buf), Some(0));
        assert_eq!(buf, vec![7, 8, 9]);
    }

    #[test]
    fn transient_errors_are_recognised() {
        for e in [
            libc::ECONNREFUSED,
            libc::EHOSTUNREACH,
            libc::ENETUNREACH,
            libc::EHOSTDOWN,
            libc::ENETDOWN,
            libc::EMSGSIZE,
            libc::ENOBUFS,
        ] {
            assert!(is_transient_error(errno::Errno(e)), "{}", e);
        }
        for e in [libc::EBADF, libc::EINVAL, libc::EPIPE] {
            assert!(!is_transient_error(errno::Errno(e)), "{}", e);
        }
    }

    #[test]
    fn write_before_late_connect_is_dropped() {
        let fd = FileDes::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
        assert!(fd.ok());
        let proto = UdpProto { fd };
        let ctx = test_ctx();
        let linkfdctx = LinkfdCtx::new(&ctx);
        let mut buf = vec![1u8, 2, 3];
        assert!(proto.write(&linkfdctx, &mut buf, 0));
    }
}
