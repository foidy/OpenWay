use std::ffi::{c_char, c_void, CString};
use std::path::Path;

use libloading::Library;

use crate::ecosystem::is_english;

pub const WINDIVERT_LAYER_NETWORK: i32 = 0;
pub const WINDIVERT_FLAG_SNIFF: u64 = 1;
pub const WINDIVERT_SHUTDOWN_BOTH: i32 = 3;
pub const WINDIVERT_PARAM_QUEUE_LENGTH: i32 = 0;
pub const WINDIVERT_PARAM_QUEUE_TIME: i32 = 1;
pub const WINDIVERT_PARAM_QUEUE_SIZE: i32 = 2;
const INVALID_HANDLE_VALUE: isize = -1;

/// Matches WinDivert 2.2 `WINDIVERT_ADDRESS` C layout (80 bytes total).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WinDivertAddress {
    pub timestamp: i64,
    pub bitfield: u32,
    pub reserved2: u32,
    pub union_data: [u8; 64],
}

impl Default for WinDivertAddress {
    fn default() -> Self {
        Self {
            timestamp: 0,
            bitfield: 0,
            reserved2: 0,
            union_data: [0u8; 64],
        }
    }
}

impl WinDivertAddress {
    #[inline]
    pub fn is_outbound(&self) -> bool {
        (self.bitfield & (1 << 17)) != 0
    }

    #[inline]
    pub fn set_outbound(&mut self, value: bool) {
        if value {
            self.bitfield |= 1 << 17;
        } else {
            self.bitfield &= !(1 << 17);
        }
    }

    #[inline]
    pub fn is_loopback(&self) -> bool {
        (self.bitfield & (1 << 18)) != 0
    }

    #[inline]
    pub fn set_impostor(&mut self, value: bool) {
        if value {
            self.bitfield |= 1 << 19;
        } else {
            self.bitfield &= !(1 << 19);
        }
    }

    #[inline]
    pub fn clear_checksum_flags(&mut self) {
        self.bitfield &= !((1 << 21) | (1 << 22) | (1 << 23));
    }

    /// Marks IP/TCP/UDP checksums as already valid so NIC Tx Checksum Offload
    /// does NOT recalculate/overwrite an intentionally corrupted BadSum packet.
    #[inline]
    pub fn set_checksum_flags_valid(&mut self) {
        self.bitfield |= (1 << 21) | (1 << 22) | (1 << 23);
    }
}

type FnOpen = unsafe extern "system" fn(*const c_char, i32, i16, u64) -> isize;
type FnRecv =
    unsafe extern "system" fn(isize, *mut u8, u32, *mut u32, *mut WinDivertAddress) -> i32;
type FnRecvEx = unsafe extern "system" fn(
    isize,
    *mut u8,
    u32,
    *mut u32,
    u64,
    *mut WinDivertAddress,
    *mut u32,
    *mut c_void,
) -> i32;
type FnSend =
    unsafe extern "system" fn(isize, *const u8, u32, *mut u32, *const WinDivertAddress) -> i32;
type FnSendEx = unsafe extern "system" fn(
    isize,
    *const u8,
    u32,
    *mut u32,
    u64,
    *const WinDivertAddress,
    u32,
    *mut c_void,
) -> i32;
type FnShutdown = unsafe extern "system" fn(isize, i32) -> i32;
type FnClose = unsafe extern "system" fn(isize) -> i32;
type FnSetParam = unsafe extern "system" fn(isize, i32, u64) -> i32;
type FnCalcChecksums =
    unsafe extern "system" fn(*mut u8, u32, *mut WinDivertAddress, u64) -> u32;

pub struct WinDivertApi {
    _lib: Library,
    open: FnOpen,
    recv: FnRecv,
    recv_ex: Option<FnRecvEx>,
    send: FnSend,
    send_ex: Option<FnSendEx>,
    shutdown: FnShutdown,
    close: FnClose,
    set_param: Option<FnSetParam>,
    calc_checksums: Option<FnCalcChecksums>,
}

unsafe impl Send for WinDivertApi {}
unsafe impl Sync for WinDivertApi {}

impl WinDivertApi {
    pub fn load(dll_path: &Path) -> Result<Self, String> {
        unsafe {
            let lib = Library::new(dll_path).map_err(|e| {
                if is_english() {
                    format!("Failed to load WinDivert.dll: {e}")
                } else {
                    format!("Не удалось загрузить WinDivert.dll: {e}")
                }
            })?;

            let missing_sym = |sym: &str, e: libloading::Error| {
                if is_english() {
                    format!("Required driver symbol {sym} not found: {e}")
                } else {
                    format!("Функция {sym} не найдена в драйвере: {e}")
                }
            };

            let open = *lib
                .get::<FnOpen>(b"WinDivertOpen\0")
                .map_err(|e| missing_sym("WinDivertOpen", e))?;
            let recv = *lib
                .get::<FnRecv>(b"WinDivertRecv\0")
                .map_err(|e| missing_sym("WinDivertRecv", e))?;
            let recv_ex = lib.get::<FnRecvEx>(b"WinDivertRecvEx\0").ok().map(|s| *s);
            let send = *lib
                .get::<FnSend>(b"WinDivertSend\0")
                .map_err(|e| missing_sym("WinDivertSend", e))?;
            let send_ex = lib.get::<FnSendEx>(b"WinDivertSendEx\0").ok().map(|s| *s);
            let shutdown = *lib
                .get::<FnShutdown>(b"WinDivertShutdown\0")
                .map_err(|e| missing_sym("WinDivertShutdown", e))?;
            let close = *lib
                .get::<FnClose>(b"WinDivertClose\0")
                .map_err(|e| missing_sym("WinDivertClose", e))?;
            let set_param = lib.get::<FnSetParam>(b"WinDivertSetParam\0").ok().map(|s| *s);
            let calc_checksums = lib
                .get::<FnCalcChecksums>(b"WinDivertHelperCalcChecksums\0")
                .ok()
                .map(|s| *s);

            Ok(Self {
                _lib: lib,
                open,
                recv,
                recv_ex,
                send,
                send_ex,
                shutdown,
                close,
                set_param,
                calc_checksums,
            })
        }
    }

    pub fn open_handle(
        &self,
        filter: &str,
        layer: i32,
        priority: i16,
        flags: u64,
    ) -> Result<isize, String> {
        let c_filter = CString::new(filter).map_err(|e| {
            if is_english() {
                format!("Invalid packet filter expression: {e}")
            } else {
                format!("Некорректный фильтр драйвера: {e}")
            }
        })?;
        let handle = unsafe { (self.open)(c_filter.as_ptr(), layer, priority, flags) };
        if handle == INVALID_HANDLE_VALUE || handle == 0 {
            let os_err = std::io::Error::last_os_error();
            return Err(if is_english() {
                format!(
                    "Failed to open network driver ({os_err}). Make sure the app is running as Administrator."
                )
            } else {
                format!(
                    "Не удалось открыть сетевой драйвер ({os_err}). Убедитесь, что приложение запущено от имени Администратора."
                )
            });
        }
        Ok(handle)
    }

    pub fn recv(
        &self,
        handle: isize,
        buf: &mut [u8],
        addr: &mut WinDivertAddress,
    ) -> Result<usize, std::io::Error> {
        let mut recv_len = 0u32;
        let ok = unsafe {
            (self.recv)(
                handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut recv_len,
                addr as *mut WinDivertAddress,
            )
        };
        if ok == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok((recv_len as usize).min(buf.len()))
        }
    }

    pub fn recv_batch(
        &self,
        handle: isize,
        buf: &mut [u8],
        addrs: &mut [WinDivertAddress],
    ) -> Result<(usize, usize), std::io::Error> {
        if addrs.is_empty() {
            return Ok((0, 0));
        }
        if let Some(recv_ex) = self.recv_ex {
            let mut recv_len = 0u32;
            let addr_stride = std::mem::size_of::<WinDivertAddress>();
            let mut addr_bytes = std::mem::size_of_val(addrs) as u32;
            let ok = unsafe {
                recv_ex(
                    handle,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut recv_len,
                    0,
                    addrs.as_mut_ptr(),
                    &mut addr_bytes,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                Err(std::io::Error::last_os_error())
            } else {
                let count = (addr_bytes as usize) / addr_stride;
                Ok(((recv_len as usize).min(buf.len()), count.min(addrs.len())))
            }
        } else {
            let n = self.recv(handle, buf, &mut addrs[0])?;
            Ok((n, usize::from(n > 0)))
        }
    }

    /// Overlapped `WinDivertRecvEx` with a bounded wait timeout (milliseconds).
    /// Used strictly when `pending_pq` holds buffered ClientHello segments so they
    /// are guaranteed to flush on TTL even when the network is completely quiet.
    /// Memory-safe: always runs `CancelIoEx` + blocking `GetOverlappedResult` before
    /// returning on timeout so the kernel never writes into a released buffer.
    #[cfg(windows)]
    pub fn recv_batch_timeout(
        &self,
        handle: isize,
        buf: &mut [u8],
        addrs: &mut [WinDivertAddress],
        timeout_ms: u32,
    ) -> Result<(usize, usize), std::io::Error> {
        use windows::Win32::Foundation::{CloseHandle, ERROR_IO_PENDING, HANDLE, WAIT_OBJECT_0};
        use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
        use windows::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

        if addrs.is_empty() {
            return Ok((0, 0));
        }
        let Some(recv_ex) = self.recv_ex else {
            return self.recv_batch(handle, buf, addrs);
        };

        let event = unsafe { CreateEventW(None, true, false, None) }
            .map_err(|e| std::io::Error::from_raw_os_error(e.code().0))?;

        let mut overlapped = OVERLAPPED {
            hEvent: event,
            ..Default::default()
        };
        let mut recv_len = 0u32;
        let addr_stride = std::mem::size_of::<WinDivertAddress>();
        let mut addr_bytes = std::mem::size_of_val(addrs) as u32;

        let ok = unsafe {
            recv_ex(
                handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut recv_len,
                0,
                addrs.as_mut_ptr(),
                &mut addr_bytes,
                (&mut overlapped as *mut OVERLAPPED).cast::<c_void>(),
            )
        };

        let result = if ok != 0 {
            let count = (addr_bytes as usize) / addr_stride;
            Ok(((recv_len as usize).min(buf.len()), count.min(addrs.len())))
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_IO_PENDING.0 as i32) {
                let win_handle = HANDLE(handle as *mut c_void);
                let wait = unsafe { WaitForSingleObject(event, timeout_ms) };
                if wait == WAIT_OBJECT_0 {
                    let mut transferred = 0u32;
                    let gor = unsafe {
                        GetOverlappedResult(win_handle, &overlapped, &mut transferred, false)
                    };
                    match gor {
                        Ok(()) => {
                            let count = (addr_bytes as usize) / addr_stride;
                            Ok(((transferred as usize).min(buf.len()), count.min(addrs.len())))
                        }
                        Err(e) => Err(std::io::Error::from_raw_os_error(e.code().0)),
                    }
                } else {
                    // Timeout (or wait error): cancel pending I/O and wait synchronously
                    // for driver completion so `buf` and `addrs` are guaranteed untouched.
                    unsafe {
                        let _ = CancelIoEx(win_handle, Some(&overlapped));
                    }
                    let mut transferred = 0u32;
                    let gor = unsafe {
                        GetOverlappedResult(win_handle, &overlapped, &mut transferred, true)
                    };
                    match gor {
                        Ok(()) if transferred > 0 => {
                            let count = (addr_bytes as usize) / addr_stride;
                            Ok(((transferred as usize).min(buf.len()), count.min(addrs.len())))
                        }
                        _ => Ok((0, 0)),
                    }
                }
            } else {
                Err(err)
            }
        };

        unsafe {
            let _ = CloseHandle(event);
        }
        result
    }

    #[cfg(not(windows))]
    pub fn recv_batch_timeout(
        &self,
        handle: isize,
        buf: &mut [u8],
        addrs: &mut [WinDivertAddress],
        _timeout_ms: u32,
    ) -> Result<(usize, usize), std::io::Error> {
        self.recv_batch(handle, buf, addrs)
    }

    pub fn send(
        &self,
        handle: isize,
        packet: &[u8],
        addr: &WinDivertAddress,
    ) -> Result<usize, std::io::Error> {
        let mut send_len = 0u32;
        let ok = unsafe {
            (self.send)(
                handle,
                packet.as_ptr(),
                packet.len() as u32,
                &mut send_len,
                addr as *const WinDivertAddress,
            )
        };
        if ok == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(send_len as usize)
        }
    }

    pub fn send_batch(
        &self,
        handle: isize,
        packets_buf: &[u8],
        addrs: &[WinDivertAddress],
    ) -> Result<usize, std::io::Error> {
        if packets_buf.is_empty() || addrs.is_empty() {
            return Ok(0);
        }
        if addrs.len() == 1 {
            return self.send(handle, packets_buf, &addrs[0]);
        }
        if let Some(send_ex) = self.send_ex {
            let mut send_len = 0u32;
            let addr_bytes = std::mem::size_of_val(addrs) as u32;
            let ok = unsafe {
                send_ex(
                    handle,
                    packets_buf.as_ptr(),
                    packets_buf.len() as u32,
                    &mut send_len,
                    0,
                    addrs.as_ptr(),
                    addr_bytes,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                Err(std::io::Error::last_os_error())
            } else {
                let mut total_sent = send_len as usize;
                // Guard against partial WinDivertSendEx delivery so trailing packets are never silently dropped
                if total_sent < packets_buf.len() {
                    let mut offset = 0usize;
                    for addr in addrs {
                        let Some(pkt_len) = ip_packet_wire_len(&packets_buf[offset..]) else {
                            break;
                        };
                        if offset + pkt_len > packets_buf.len() {
                            break;
                        }
                        if offset >= send_len as usize {
                            if let Ok(n) =
                                self.send(handle, &packets_buf[offset..offset + pkt_len], addr)
                            {
                                total_sent += n;
                            }
                        }
                        offset += pkt_len;
                    }
                }
                Ok(total_sent)
            }
        } else {
            let mut offset = 0usize;
            let mut total_sent = 0usize;
            for addr in addrs {
                let Some(pkt_len) = ip_packet_wire_len(&packets_buf[offset..]) else {
                    break;
                };
                if offset + pkt_len > packets_buf.len() {
                    break;
                }
                if let Ok(n) = self.send(handle, &packets_buf[offset..offset + pkt_len], addr) {
                    total_sent += n;
                }
                offset += pkt_len;
            }
            Ok(total_sent)
        }
    }

    #[inline]
    pub fn has_calc_checksums(&self) -> bool {
        self.calc_checksums.is_some()
    }

    pub fn calc_checksums(&self, packet: &mut [u8], addr: &mut WinDivertAddress) {
        if let Some(f) = self.calc_checksums {
            unsafe {
                let _ = f(
                    packet.as_mut_ptr(),
                    packet.len() as u32,
                    addr as *mut WinDivertAddress,
                    0,
                );
            }
        }
    }

    pub fn set_param(&self, handle: isize, param: i32, value: u64) {
        if let Some(f) = self.set_param {
            unsafe {
                let _ = f(handle, param, value);
            }
        }
    }

    pub fn shutdown_handle(&self, handle: isize) {
        unsafe {
            let _ = (self.shutdown)(handle, WINDIVERT_SHUTDOWN_BOTH);
        }
    }

    pub fn close_handle(&self, handle: isize) {
        unsafe {
            let _ = (self.close)(handle);
        }
    }
}

#[inline]
pub fn ip_packet_wire_len(buf: &[u8]) -> Option<usize> {
    if buf.len() < 20 {
        return None;
    }
    match buf[0] >> 4 {
        4 => {
            let total = u16::from_be_bytes([buf[2], buf[3]]) as usize;
            if total >= 20 && total <= buf.len() {
                Some(total)
            } else {
                None
            }
        }
        6 => {
            if buf.len() < 40 {
                return None;
            }
            let payload_len = u16::from_be_bytes([buf[4], buf[5]]) as usize;
            let total = 40 + payload_len;
            if total <= buf.len() {
                Some(total)
            } else {
                None
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_struct_is_80_bytes() {
        assert_eq!(std::mem::size_of::<WinDivertAddress>(), 80);
    }

    #[test]
    fn extracts_batched_ipv4_wire_lengths() {
        let mut buf = vec![0u8; 100];
        buf[0] = 0x45;
        buf[2..4].copy_from_slice(&40u16.to_be_bytes());
        buf[40] = 0x45;
        buf[42..44].copy_from_slice(&60u16.to_be_bytes());
        assert_eq!(ip_packet_wire_len(&buf), Some(40));
        assert_eq!(ip_packet_wire_len(&buf[40..]), Some(60));
    }
}
