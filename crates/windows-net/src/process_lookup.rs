//! Resolves the owning Windows process (PID, executable name, and full path)
//! for a local TCP client socket port using `GetExtendedTcpTable`.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub exe_name: String,
    pub exe_path: String,
}

#[cfg(windows)]
pub fn lookup_tcp_client_process(local_port: u16) -> Option<ProcessInfo> {
    use std::path::Path;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let target_port_be = local_port.to_be() as u32;
    let mut size: u32 = 0;

    unsafe {
        let rc = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if rc != ERROR_INSUFFICIENT_BUFFER && rc != NO_ERROR {
            return None;
        }
        if size == 0 {
            return None;
        }

        // Allocate with small headroom for concurrent table growth.
        size = size.saturating_add(4096);
        let mut buf: Vec<u8> = vec![0u8; size as usize];
        let rc = GetExtendedTcpTable(
            buf.as_mut_ptr().cast(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if rc != NO_ERROR {
            return None;
        }

        let table = &*(buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>());
        let count = table.dwNumEntries as usize;
        let rows_ptr = table.table.as_ptr();
        let mut matched_pid: Option<u32> = None;

        for i in 0..count {
            let row: &MIB_TCPROW_OWNER_PID = &*rows_ptr.add(i);
            // Local port is stored in network byte order in the low 16 bits.
            if (row.dwLocalPort & 0xffff) == target_port_be && row.dwOwningPid != 0 {
                matched_pid = Some(row.dwOwningPid);
                break;
            }
        }

        let pid = matched_pid?;
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return Some(ProcessInfo {
                pid,
                exe_name: format!("pid-{pid}"),
                exe_path: String::new(),
            });
        }

        let mut path_buf = [0u16; 1024];
        let mut path_len = path_buf.len() as u32;
        let ok = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            path_buf.as_mut_ptr(),
            &mut path_len,
        );
        CloseHandle(handle);

        if ok == 0 || path_len == 0 {
            return Some(ProcessInfo {
                pid,
                exe_name: format!("pid-{pid}"),
                exe_path: String::new(),
            });
        }

        let exe_path = String::from_utf16_lossy(&path_buf[..path_len as usize]);
        let exe_name = Path::new(&exe_path)
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| exe_path.clone());

        Some(ProcessInfo {
            pid,
            exe_name,
            exe_path,
        })
    }
}

#[cfg(not(windows))]
pub fn lookup_tcp_client_process(_local_port: u16) -> Option<ProcessInfo> {
    None
}
