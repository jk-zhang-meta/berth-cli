//! Hyper-V Socket (`AF_HYPERV`) GUID helpers and Windows Winsock2 transport.
//!
//! Linux guests inside HCS Utility VMs expose `AF_VSOCK` ports, which Windows
//! maps onto Hyper-V socket service GUIDs using the Microsoft vsock template:
//! `<8-hex-port>-facb-11e6-bd58-64006a7986d3`.

use uuid::Uuid;

/// Windows `AF_HYPERV` address family (`hvsocket.h`).
pub const AF_HYPERV: u16 = 34;

/// Windows `SOCK_STREAM` socket type (`winsock2.h`).
pub const SOCK_STREAM: i32 = 1;

/// Windows `HV_PROTOCOL_RAW` protocol number for `AF_HYPERV` (`hvsocket.h`).
pub const HV_PROTOCOL_RAW: i32 = 1;

/// Fixed template components of `HV_GUID_VSOCK_TEMPLATE`:
/// `{00000000-facb-11e6-bd58-64006a7986d3}`.
pub const HV_VSOCK_TEMPLATE_DATA2: u16 = 0xfacb;
pub const HV_VSOCK_TEMPLATE_DATA3: u16 = 0x11e6;
pub const HV_VSOCK_TEMPLATE_DATA4: [u8; 8] = [0xbd, 0x58, 0x64, 0x00, 0x6a, 0x79, 0x86, 0xd3];

/// Win32 ABI-compatible `GUID` layout (little-endian `data1..3`, big-endian `data4`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WinGuid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl WinGuid {
    /// Convert a `uuid::Uuid` into Win32 `GUID` layout.
    pub fn from_uuid(uuid: Uuid) -> Self {
        let (data1, data2, data3, data4) = uuid.as_fields();
        Self {
            data1,
            data2,
            data3,
            data4: *data4,
        }
    }

    /// Convert a Win32 `GUID` back into a `uuid::Uuid`.
    pub fn to_uuid(self) -> Uuid {
        Uuid::from_fields(self.data1, self.data2, self.data3, &self.data4)
    }

    /// Convert Win32 `GUID` into its 16-byte mixed-endian Windows memory representation.
    pub fn to_bytes_le(self) -> [u8; 16] {
        self.to_uuid().to_bytes_le()
    }

    /// Construct a `WinGuid` from 16 mixed-endian Windows GUID bytes.
    pub fn from_bytes_le(bytes: [u8; 16]) -> Self {
        Self::from_uuid(Uuid::from_bytes_le(bytes))
    }
}

/// Win32 `SOCKADDR_HV` (`hvsocket.h`), 36 bytes total with zero internal padding.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockAddrHv {
    pub family: u16,
    pub reserved: u16,
    pub vm_id: WinGuid,
    pub service_id: WinGuid,
}

impl SockAddrHv {
    /// Construct a `SOCKADDR_HV` targeting `(vm_runtime_id, service_id)`.
    pub fn new(vm_runtime_id: WinGuid, service_id: WinGuid) -> Self {
        Self {
            family: AF_HYPERV,
            reserved: 0,
            vm_id: vm_runtime_id,
            service_id,
        }
    }

    /// Construct a `SOCKADDR_HV` targeting `(vm_runtime_id, vsock_port)`.
    pub fn for_vsock_port(vm_runtime_id: Uuid, port: u32) -> Self {
        Self::new(
            WinGuid::from_uuid(vm_runtime_id),
            WinGuid::from_bytes_le(hv_service_guid_for_port(port)),
        )
    }
}

/// Build the Hyper-V vsock service `Uuid` for a Linux `AF_VSOCK` port:
/// `<8-hex-port>-facb-11e6-bd58-64006a7986d3`.
pub fn hv_service_uuid_for_port(port: u32) -> Uuid {
    Uuid::from_fields(
        port,
        HV_VSOCK_TEMPLATE_DATA2,
        HV_VSOCK_TEMPLATE_DATA3,
        &HV_VSOCK_TEMPLATE_DATA4,
    )
}

/// Build the lowercase hyphenated HCS `ServiceTable` GUID string for a Linux `AF_VSOCK` port.
pub fn hv_service_guid_string(port: u32) -> String {
    format!("{port:08x}-facb-11e6-bd58-64006a7986d3")
}

/// Build the 16-byte Windows mixed-endian `GUID` representation for a Linux `AF_VSOCK` port.
pub fn hv_service_guid_for_port(port: u32) -> [u8; 16] {
    hv_service_uuid_for_port(port).to_bytes_le()
}

/// Parse a Windows GUID string (with or without surrounding `{...}` braces) into `Uuid`.
pub fn parse_guid(input: &str) -> Result<Uuid, String> {
    let trimmed = input.trim().trim_start_matches('{').trim_end_matches('}');
    Uuid::parse_str(trimmed).map_err(|e| format!("invalid GUID '{input}': {e}"))
}

#[cfg(windows)]
mod imp {
    use super::{AF_HYPERV, HV_PROTOCOL_RAW, SOCK_STREAM, SockAddrHv, WinGuid};
    use std::ffi::c_void;
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::sync::OnceLock;
    use uuid::Uuid;

    type Socket = usize;
    const INVALID_SOCKET: Socket = usize::MAX;
    const SOCKET_ERROR: i32 = -1;
    const SD_BOTH: i32 = 2;
    /// `HVSOCKET_CONNECT_TIMEOUT` (`hvsocket.h`): DWORD connect timeout in milliseconds.
    const HVSOCKET_CONNECT_TIMEOUT: i32 = 1;

    #[repr(C)]
    struct WsaData {
        w_version: u16,
        w_high_version: u16,
        i_max_sockets: u16,
        i_max_udp_dg: u16,
        lp_vendor_info: *mut u8,
        sz_description: [u8; 257],
        sz_system_status: [u8; 129],
    }

    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn WSAStartup(w_version_requested: u16, lp_wsa_data: *mut WsaData) -> i32;
        fn WSAGetLastError() -> i32;
        fn socket(af: i32, sock_type: i32, protocol: i32) -> Socket;
        fn setsockopt(
            s: Socket,
            level: i32,
            optname: i32,
            optval: *const c_void,
            optlen: i32,
        ) -> i32;
        fn connect(s: Socket, name: *const c_void, namelen: i32) -> i32;
        fn recv(s: Socket, buf: *mut u8, len: i32, flags: i32) -> i32;
        fn send(s: Socket, buf: *const u8, len: i32, flags: i32) -> i32;
        fn shutdown(s: Socket, how: i32) -> i32;
        fn closesocket(s: Socket) -> i32;
    }

    static WSA_INIT: OnceLock<Result<(), i32>> = OnceLock::new();

    fn ensure_winsock() -> io::Result<()> {
        let res = WSA_INIT.get_or_init(|| {
            // SAFETY: WsaData is a plain C output buffer initialized by WSAStartup(2.2).
            unsafe {
                let mut data: WsaData = zeroed();
                let rc = WSAStartup(0x0202, &mut data);
                if rc == 0 { Ok(()) } else { Err(rc) }
            }
        });
        match *res {
            Ok(()) => Ok(()),
            Err(code) => Err(io::Error::from_raw_os_error(code)),
        }
    }

    /// Owned Winsock2 `AF_HYPERV` stream socket.
    ///
    /// Full-duplex concurrent `read_chunk` and `write_all` across two threads is
    /// supported by Winsock2 on an `AF_HYPERV` stream socket.
    pub struct HvSocketStream {
        sock: Socket,
    }

    // SAFETY: Winsock2 SOCKET handles are process-global kernel handles safe to
    // share across threads for concurrent full-duplex send/recv and shutdown.
    unsafe impl Send for HvSocketStream {}
    unsafe impl Sync for HvSocketStream {}

    impl HvSocketStream {
        /// Connect to `(vm_runtime_id, service_id)` over `AF_HYPERV` with bounded per-attempt timeout.
        pub fn connect_with_timeout(
            vm_runtime_id: WinGuid,
            service_id: WinGuid,
            timeout_ms: u32,
        ) -> io::Result<Self> {
            ensure_winsock()?;

            // SAFETY: Valid Winsock2 AF_HYPERV/SOCK_STREAM/HV_PROTOCOL_RAW parameters.
            let sock = unsafe { socket(i32::from(AF_HYPERV), SOCK_STREAM, HV_PROTOCOL_RAW) };
            if sock == INVALID_SOCKET {
                let err = unsafe { WSAGetLastError() };
                return Err(io::Error::from_raw_os_error(err));
            }

            let stream = Self { sock };
            let clamped_ms: u32 = timeout_ms.clamp(100, 30_000);
            // SAFETY: `clamped_ms` is a valid 4-byte DWORD for HVSOCKET_CONNECT_TIMEOUT.
            let _ = unsafe {
                setsockopt(
                    stream.sock,
                    HV_PROTOCOL_RAW,
                    HVSOCKET_CONNECT_TIMEOUT,
                    (&clamped_ms as *const u32).cast::<c_void>(),
                    size_of::<u32>() as i32,
                )
            };

            let addr = SockAddrHv::new(vm_runtime_id, service_id);

            // SAFETY: `addr` is a properly aligned repr(C) SOCKADDR_HV valid for the call.
            let rc = unsafe {
                connect(
                    stream.sock,
                    (&addr as *const SockAddrHv).cast::<c_void>(),
                    size_of::<SockAddrHv>() as i32,
                )
            };
            if rc == SOCKET_ERROR {
                let err = unsafe { WSAGetLastError() };
                return Err(io::Error::from_raw_os_error(err));
            }

            Ok(stream)
        }

        /// Connect to `(vm_runtime_id, service_id)` over `AF_HYPERV`.
        pub fn connect(vm_runtime_id: WinGuid, service_id: WinGuid) -> io::Result<Self> {
            Self::connect_with_timeout(vm_runtime_id, service_id, 1_000)
        }

        /// Connect to a guest Linux `AF_VSOCK` port inside `vm_runtime_id`, retrying
        /// briefly while the freshly booted Linux kernel brings up its AF_VSOCK listener.
        pub fn connect_vsock_port(vm_runtime_id: Uuid, port: u32) -> io::Result<Self> {
            let vm_guid = WinGuid::from_uuid(vm_runtime_id);
            let svc_guid = WinGuid::from_bytes_le(super::hv_service_guid_for_port(port));
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(12);
            loop {
                match Self::connect_with_timeout(vm_guid, svc_guid, 500) {
                    Ok(stream) => return Ok(stream),
                    Err(err) => {
                        let code = err.raw_os_error();
                        // Retry transient boot-race Winsock errors (WSAETIMEDOUT=10060,
                        // WSAECONNREFUSED=10061, WSAEHOSTUNREACH=10065, WSAENETUNREACH=10051,
                        // WSAEADDRNOTAVAIL=10049, WSAECONNRESET=10054).
                        let retryable =
                            matches!(code, Some(10060 | 10061 | 10065 | 10051 | 10049 | 10054));
                        if !retryable || std::time::Instant::now() >= deadline {
                            return Err(err);
                        }
                        std::thread::sleep(std::time::Duration::from_millis(150));
                    }
                }
            }
        }

        /// Read up to `buf.len()` bytes from the Hyper-V socket. Returns `Ok(0)` on EOF.
        pub fn read_chunk(&self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let len = buf.len().min(i32::MAX as usize) as i32;
            // SAFETY: `buf` is valid writable memory of length `len`.
            let rc = unsafe { recv(self.sock, buf.as_mut_ptr(), len, 0) };
            if rc == SOCKET_ERROR {
                let err = unsafe { WSAGetLastError() };
                return Err(io::Error::from_raw_os_error(err));
            }
            Ok(rc as usize)
        }

        /// Write all bytes in `data` to the Hyper-V socket.
        pub fn write_all(&self, mut data: &[u8]) -> io::Result<()> {
            while !data.is_empty() {
                let len = data.len().min(i32::MAX as usize) as i32;
                // SAFETY: `data` is valid readable memory of length `len`.
                let rc = unsafe { send(self.sock, data.as_ptr(), len, 0) };
                if rc == SOCKET_ERROR {
                    let err = unsafe { WSAGetLastError() };
                    return Err(io::Error::from_raw_os_error(err));
                }
                if rc == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "AF_HYPERV send returned 0 bytes",
                    ));
                }
                data = &data[rc as usize..];
            }
            Ok(())
        }

        /// Shut down both send and receive directions to unblock concurrent threads.
        pub fn shutdown_both(&self) {
            // SAFETY: `self.sock` is valid until Drop.
            unsafe {
                let _ = shutdown(self.sock, SD_BOTH);
            }
        }
    }

    impl Drop for HvSocketStream {
        fn drop(&mut self) {
            if self.sock != INVALID_SOCKET {
                // SAFETY: `self.sock` is owned exclusively by this struct and closed once.
                unsafe {
                    let _ = closesocket(self.sock);
                }
            }
        }
    }
}

#[cfg(windows)]
pub use imp::HvSocketStream;

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};

    #[test]
    fn vsock_port_guid_matches_microsoft_template() {
        let port = 0x0000_1388; // 5000
        assert_eq!(
            hv_service_guid_string(port),
            "00001388-facb-11e6-bd58-64006a7986d3"
        );
        let uuid = hv_service_uuid_for_port(port);
        assert_eq!(uuid.to_string(), "00001388-facb-11e6-bd58-64006a7986d3");

        let bytes = hv_service_guid_for_port(port);
        assert_eq!(
            bytes,
            [
                0x88, 0x13, 0x00, 0x00, // data1 little-endian
                0xcb, 0xfa, // data2 little-endian
                0xe6, 0x11, // data3 little-endian
                0xbd, 0x58, 0x64, 0x00, 0x6a, 0x79, 0x86, 0xd3, // data4 big-endian
            ]
        );
    }

    #[test]
    fn vsock_port_guid_handles_boundaries() {
        assert_eq!(
            hv_service_guid_string(0),
            "00000000-facb-11e6-bd58-64006a7986d3"
        );
        assert_eq!(
            hv_service_guid_string(u32::MAX),
            "ffffffff-facb-11e6-bd58-64006a7986d3"
        );
        let roundtrip = WinGuid::from_bytes_le(hv_service_guid_for_port(0xdead_beef));
        assert_eq!(roundtrip.data1, 0xdead_beef);
        assert_eq!(roundtrip.data2, 0xfacb);
        assert_eq!(roundtrip.data3, 0x11e6);
        assert_eq!(roundtrip.data4, HV_VSOCK_TEMPLATE_DATA4);
    }

    #[test]
    fn sockaddr_hv_abi_layout_matches_windows_sdk() {
        assert_eq!(size_of::<WinGuid>(), 16);
        assert_eq!(align_of::<WinGuid>(), 4);
        assert_eq!(size_of::<SockAddrHv>(), 36);
        assert_eq!(offset_of!(SockAddrHv, family), 0);
        assert_eq!(offset_of!(SockAddrHv, reserved), 2);
        assert_eq!(offset_of!(SockAddrHv, vm_id), 4);
        assert_eq!(offset_of!(SockAddrHv, service_id), 20);

        let vm_id = parse_guid("{11223344-5566-7788-99aa-bbccddeeff00}").unwrap();
        let sa = SockAddrHv::for_vsock_port(vm_id, 4096);
        assert_eq!(sa.family, AF_HYPERV);
        assert_eq!(sa.reserved, 0);
        assert_eq!(sa.vm_id.to_uuid(), vm_id);
        assert_eq!(
            sa.service_id.to_uuid().to_string(),
            "00001000-facb-11e6-bd58-64006a7986d3"
        );
    }

    #[test]
    fn parse_guid_rejects_malformed() {
        assert!(parse_guid("not-a-guid").is_err());
        assert!(parse_guid("").is_err());
    }
}
