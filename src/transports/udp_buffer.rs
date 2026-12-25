//! Room for bursts in a UDP socket. Linux gives a socket about ninety cells by
//! default; one page for one client can be more than that.

const WANTED: usize = 4 << 20;

/// Ask for a larger receive buffer. Root gets it; anyone else gets what
/// `net.core.rmem_max` allows, which the installed relay service raises.
pub fn enlarge(socket: &tokio::net::UdpSocket) {
    let socket = socket2::SockRef::from(socket);
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let size = WANTED as libc::c_int;
        // SAFETY: the descriptor is open for as long as `socket` is borrowed, and
        // the option value is one c_int whose size is given.
        let forced = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUFFORCE,
                (&size as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if forced == 0 {
            return;
        }
    }
    let _ = socket.set_recv_buffer_size(WANTED);
}
