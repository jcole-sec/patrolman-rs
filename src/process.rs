use anyhow::{bail, Context, Result};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use sysinfo::{Pid, Process, System};
use windows::core::PWSTR;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, FILETIME, HANDLE, NO_ERROR,
};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{ADDRESS_FAMILY, AF_INET, AF_INET6};
use windows::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
use windows::Win32::System::ProcessStatus::K32GetProcessImageFileNameW;
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, OpenProcessToken, PROCESS_QUERY_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::signature::check_signature;
use crate::types::{ProcessData, BLANK, INTERNED_BLANK, INTERNED_TCP, INTERNED_UDP};

/// Get IP address type (PUBLIC, PRIVATE, LOOPBACK, etc.)
///
/// Listening ports and UDP sockets have the remote address 0.0.0.0 or ::, which is UNSPECIFIED.
pub fn get_ip_type(ip: &str) -> String {
    if ip == BLANK || ip.is_empty() {
        return BLANK.to_string();
    }

    if let Some(addr) = parse_address(ip) {
        match real_address(addr) {
            IpAddr::V4(ipv4) => {
                let [first, second, ..] = ipv4.octets();
                if ipv4.is_unspecified() {
                    "UNSPECIFIED".to_string()
                } else if ipv4.is_loopback() {
                    "LOOPBACK".to_string()
                } else if ipv4.is_private() {
                    "PRIVATE".to_string()
                } else if ipv4.is_link_local() {
                    "LINK_LOCAL".to_string()
                } else if ipv4.is_multicast() {
                    "MULTICAST".to_string()
                } else if ipv4.is_broadcast() {
                    "BROADCAST".to_string()
                } else if first == 100 && (64..128).contains(&second) {
                    // Used between a provider and its customers, not on the internet
                    "SHARED".to_string()
                } else if is_reserved_ipv4(&ipv4) {
                    "RESERVED".to_string()
                } else {
                    "PUBLIC".to_string()
                }
            }
            IpAddr::V6(ipv6) => {
                if ipv6.is_unspecified() {
                    "UNSPECIFIED".to_string()
                } else if ipv6.is_loopback() {
                    "LOOPBACK".to_string()
                } else if ipv6.is_multicast() {
                    "MULTICAST".to_string()
                } else if ipv6.is_unique_local() {
                    "PRIVATE".to_string()
                } else if ipv6.is_unicast_link_local() {
                    "LINK_LOCAL".to_string()
                } else if is_public_ipv6(&ipv6) {
                    "PUBLIC".to_string()
                } else {
                    "RESERVED".to_string()
                }
            }
        }
    } else {
        BLANK.to_string()
    }
}

/// Whether an IPv4 address is set aside, such as for documentation, tests or future use.
/// See https://www.iana.org/assignments/iana-ipv4-special-registry
fn is_reserved_ipv4(ip: &Ipv4Addr) -> bool {
    match ip.octets() {
        // Two addresses of this protocol range are on the internet: PCP and TURN anycast
        [192, 0, 0, last] => last != 9 && last != 10,
        [0 | 240..=255, ..]
        | [192, 0, 2, _]
        | [192, 88, 99, _] // formerly 6to4 relays
        | [198, 18 | 19, ..]
        | [198, 51, 100, _]
        | [203, 0, 113, _] => true,
        _ => false,
    }
}

/// The IPv4 address that an IPv6 address stands for, or else the address itself. Networks
/// without IPv4 reach 192.0.2.1 as 64:ff9b::c000:201 (NAT64).
fn real_address(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(ipv6) => match ipv6.segments() {
            [0x64, 0xff9b, 0, 0, 0, 0, high, low] => {
                Ipv4Addr::from(u32::from(high) << 16 | u32::from(low)).into()
            }
            _ => address,
        },
        ipv4 => ipv4,
    }
}

/// Read an address, which can have the number of a network interface, such as fe80::1%12
fn parse_address(ip: &str) -> Option<IpAddr> {
    ip.split('%').next()?.parse().ok()
}

/// The address to ask the lookup services about
pub fn lookup_address(ip: &str) -> String {
    parse_address(ip).map_or_else(|| ip.to_string(), |ip| real_address(ip).to_string())
}

/// Whether an IPv6 address can be reached over the internet. Such addresses start with 2 or 3,
/// except for some special ones: https://www.iana.org/assignments/iana-ipv6-special-registry
fn is_public_ipv6(address: &Ipv6Addr) -> bool {
    match address.segments() {
        [0x2001, 0xdb8, ..] | [0x3fff, 0..=0xfff, ..] => false, // for documentation
        // 2001::/23 is reserved, except for these parts of it
        [0x2001, 0 | 3 | 0x20..=0x3f, ..] | [0x2001, 4, 0x112, ..] => true,
        [0x2001, 1, 0, 0, 0, 0, 0, 1..=3] => true,
        [0x2001, 0..=0x1ff, ..] => false,
        [first, ..] => first & 0xe000 == 0x2000,
    }
}

/// Calculate SHA256 hash of a file
pub fn calculate_sha256<P: AsRef<Path>>(path: P) -> Result<String> {
    let contents = fs::read(path)?;
    let mut hasher = Sha256::new();
    hasher.update(&contents);
    let result = hasher.finalize();
    Ok(result.iter().map(|b| format!("{:02x}", b)).collect())
}

/// A TCP or UDP socket of a process
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Socket {
    pid: u32,
    protocol: Arc<str>,
    state: &'static str,
    lip: IpAddr,
    lport: u16,
    rip: IpAddr,
    rport: u16,
    /// The numbers of the network interfaces of the IPv6 addresses, or 0
    interfaces: (u32, u32),
}

impl Socket {
    fn new(
        pid: u32,
        protocol: &Arc<str>,
        state: &'static str,
        (lip, lport): (IpAddr, u32),
        (rip, rport): (IpAddr, u32),
    ) -> Self {
        // Ports are in network byte order. Without a remote address, the remote port has no meaning.
        let port = |port: u32| u16::from_be(port as u16);
        Self {
            pid,
            protocol: protocol.clone(),
            state,
            // An IPv6 socket can have IPv4 connections, with addresses such as ::ffff:192.0.2.1
            lip: lip.to_canonical(),
            lport: port(lport),
            rip: rip.to_canonical(),
            rport: if rip.is_unspecified() { 0 } else { port(rport) },
            interfaces: (0, 0),
        }
    }
}

/// The name that netstat uses for the state of a TCP socket
fn state_name(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTENING",
        3 => "SYN_SENT",
        4 => "SYN_RECEIVED",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT_1",
        7 => "FIN_WAIT_2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => BLANK,
    }
}

/// Write an address as netstat does. Some addresses, such as link-local ones, can exist in several
/// networks. For these, Windows gives the number of the network interface too: fe80::1%12.
fn address_label(address: IpAddr, interface: u32) -> String {
    if interface == 0 {
        address.to_string()
    } else {
        format!("{address}%{interface}")
    }
}

/// Convert an IPv4 address of a socket table, which is in network byte order
fn ipv4(address: u32) -> IpAddr {
    IpAddr::from(address.to_ne_bytes())
}

/// Read a socket table of Windows. `get` calls the function that fills a buffer of the given
/// size, or sets the size that is needed. `Row` must be the type of the rows it returns.
fn read_table<Row: Copy>(get: impl Fn(Option<*mut c_void>, &mut u32) -> u32) -> Result<Vec<Row>> {
    let mut size = 0;
    get(None, &mut size);
    // New sockets can make the table larger between the calls
    for _ in 0..10 {
        size += 4096;
        let mut buffer = vec![0u8; size as usize];
        let result = get(Some(buffer.as_mut_ptr().cast()), &mut size);
        if result == ERROR_INSUFFICIENT_BUFFER.0 {
            continue;
        }
        if result != NO_ERROR.0 {
            bail!("Windows error {result}");
        }
        // The number of rows, followed by the rows
        let (count, rows) = buffer.split_at(size_of::<u32>());
        let count = u32::from_ne_bytes(count.try_into()?) as usize;
        return Ok(rows
            .chunks_exact(size_of::<Row>())
            .take(count)
            // The rows are plain numbers, so any bytes are valid
            .map(|row| unsafe { row.as_ptr().cast::<Row>().read_unaligned() })
            .collect());
    }
    bail!("the table keeps growing")
}

/// Get the TCP and UDP sockets of all processes, for IPv4 and IPv6
fn get_sockets() -> Result<Vec<Socket>> {
    let tcp = |family: ADDRESS_FAMILY| {
        move |table: Option<*mut c_void>, size: &mut u32| unsafe {
            let family = family.0.into();
            GetExtendedTcpTable(table, size, false, family, TCP_TABLE_OWNER_PID_ALL, 0)
        }
    };
    let udp = |family: ADDRESS_FAMILY| {
        move |table: Option<*mut c_void>, size: &mut u32| unsafe {
            let family = family.0.into();
            GetExtendedUdpTable(table, size, false, family, UDP_TABLE_OWNER_PID, 0)
        }
    };
    let none4 = (IpAddr::from([0u8; 4]), 0);
    let none6 = (IpAddr::from([0u8; 16]), 0);

    let mut sockets = Vec::new();
    let rows = read_table::<MIB_TCPROW_OWNER_PID>(tcp(AF_INET)).context("TCP connections")?;
    sockets.extend(rows.iter().map(|row| {
        let local = (ipv4(row.dwLocalAddr), row.dwLocalPort);
        let remote = (ipv4(row.dwRemoteAddr), row.dwRemotePort);
        Socket::new(
            row.dwOwningPid,
            &INTERNED_TCP,
            state_name(row.dwState),
            local,
            remote,
        )
    }));
    let rows = read_table::<MIB_TCP6ROW_OWNER_PID>(tcp(AF_INET6)).context("TCP connections")?;
    sockets.extend(rows.iter().map(|row| {
        let local = (IpAddr::from(row.ucLocalAddr), row.dwLocalPort);
        let remote = (IpAddr::from(row.ucRemoteAddr), row.dwRemotePort);
        Socket {
            interfaces: (row.dwLocalScopeId, row.dwRemoteScopeId),
            ..Socket::new(
                row.dwOwningPid,
                &INTERNED_TCP,
                state_name(row.dwState),
                local,
                remote,
            )
        }
    }));
    // Windows does not know the remote address of UDP sockets
    let rows = read_table::<MIB_UDPROW_OWNER_PID>(udp(AF_INET)).context("UDP sockets")?;
    sockets.extend(rows.iter().map(|row| {
        let local = (ipv4(row.dwLocalAddr), row.dwLocalPort);
        Socket::new(row.dwOwningPid, &INTERNED_UDP, BLANK, local, none4)
    }));
    let rows = read_table::<MIB_UDP6ROW_OWNER_PID>(udp(AF_INET6)).context("UDP sockets")?;
    sockets.extend(rows.iter().map(|row| {
        let local = (IpAddr::from(row.ucLocalAddr), row.dwLocalPort);
        Socket {
            interfaces: (row.dwLocalScopeId, 0),
            ..Socket::new(row.dwOwningPid, &INTERNED_UDP, BLANK, local, none6)
        }
    }));
    Ok(sockets)
}

/// Leave out repeated sockets. A process can open the same port several times, for example to
/// receive multicast messages, and nothing in the results would tell these sockets apart.
fn distinct(mut sockets: Vec<Socket>) -> Vec<Socket> {
    let mut seen = HashSet::new();
    sockets.retain(|socket| seen.insert(socket.clone()));
    sockets
}

/// Start times are in units of 100 nanoseconds since 1970. This is one second.
const SECOND: u64 = 10_000_000;

/// Whether a process that started at `start` cannot be the parent of one that started at `child`.
/// The times are 0 if they could not be read.
fn is_reused_id(start: u64, child: u64) -> bool {
    // Of some processes, only the second is known
    if start % SECOND == 0 || child % SECOND == 0 {
        child != 0 && start / SECOND > child / SECOND
    } else {
        start > child
    }
}

/// When a process started, or 0 if it cannot be read. The last bit is always set, so that an exact
/// time is never a whole second, which would mean that only the second is known.
fn get_start_time(process: HANDLE) -> u64 {
    let mut times = [FILETIME::default(); 4];
    let [created, exited, kernel, user] = &mut times;
    match unsafe { GetProcessTimes(process, created, exited, kernel, user) } {
        Ok(()) => from_file_time(created),
        Err(_) => 0,
    }
}

fn from_file_time(time: &FILETIME) -> u64 {
    // Windows counts from 1601
    let time = u64::from(time.dwHighDateTime) << 32 | u64::from(time.dwLowDateTime);
    time.saturating_sub(11_644_473_600 * SECOND) | 1
}

/// When a process of the process list started. The list only has the second, and Windows can tell
/// the exact time of most processes.
fn get_listed_start_time(process: &Process) -> u64 {
    let second = process.start_time() * SECOND;
    let exact = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            process.pid().as_u32(),
        )
        .map_or(0, |handle| {
            let time = get_start_time(handle);
            let _ = CloseHandle(handle);
            time
        })
    };
    // Otherwise, a newer process has the ID by now
    if exact / SECOND == process.start_time() {
        exact
    } else {
        second
    }
}

/// Get the name of the parent of a process that started at `child_start`, using the Windows API.
/// It is unknown if Windows has given the ID of the parent to a newer process.
fn get_parent_name(pid: u32, child_start: u64) -> String {
    if pid == 0 {
        return BLANK.to_string();
    }

    unsafe {
        let handle = match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            Ok(h) => h,
            Err(_) => return BLANK.to_string(),
        };

        if is_reused_id(get_start_time(handle), child_start) {
            let _ = CloseHandle(handle);
            return BLANK.to_string();
        }

        let mut buffer = vec![0u16; 1024];
        let result = K32GetProcessImageFileNameW(handle, &mut buffer);
        let _ = CloseHandle(handle);

        if result == 0 {
            return BLANK.to_string();
        }

        let path = String::from_utf16_lossy(&buffer[..result as usize]);

        // Extract just the filename from the full path
        if let Some(filename) = path.split('\\').next_back() {
            filename.to_string()
        } else {
            path
        }
    }
}

/// The security identifier of the local system account, the same on every computer
const SYSTEM_SID: &str = "S-1-5-18";

/// Get the user associated with a process using Windows API
fn get_process_user(pid: u32) -> String {
    if pid == 0 {
        return BLANK.to_string();
    }

    unsafe {
        // Try to open process with TOKEN_QUERY rights
        let process_handle = match OpenProcess(PROCESS_QUERY_INFORMATION, false, pid) {
            Ok(h) => h,
            Err(_) => {
                // Try with limited information if full access fails
                match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                    Ok(h) => h,
                    Err(_) => return BLANK.to_string(),
                }
            }
        };

        let mut token_handle = HANDLE::default();
        if OpenProcessToken(process_handle, TOKEN_QUERY, &mut token_handle).is_err() {
            let _ = CloseHandle(process_handle);
            return BLANK.to_string();
        }

        // Get token user information
        let mut return_length: u32 = 0;
        let _ = GetTokenInformation(token_handle, TokenUser, None, 0, &mut return_length);

        if return_length == 0 {
            let _ = CloseHandle(token_handle);
            let _ = CloseHandle(process_handle);
            return BLANK.to_string();
        }

        let mut buffer = vec![0u8; return_length as usize];
        if GetTokenInformation(
            token_handle,
            TokenUser,
            Some(buffer.as_mut_ptr() as *mut _),
            return_length,
            &mut return_length,
        )
        .is_err()
        {
            let _ = CloseHandle(token_handle);
            let _ = CloseHandle(process_handle);
            return BLANK.to_string();
        }

        let token_user = &*(buffer.as_ptr() as *const TOKEN_USER);
        let sid = token_user.User.Sid;

        // Convert SID to string using Windows API
        use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
        let mut sid_string = PWSTR::null();
        if ConvertSidToStringSidW(sid, &mut sid_string).is_ok() {
            let sid_str = sid_string.to_string().unwrap_or_else(|_| BLANK.to_string());

            // Windows translates the name of this account, but the checks compare the English one
            if sid_str == SYSTEM_SID {
                let _ = CloseHandle(token_handle);
                let _ = CloseHandle(process_handle);
                return "NT AUTHORITY\\SYSTEM".to_string();
            }

            // Try to resolve SID to account name
            use windows::Win32::Security::LookupAccountSidW;
            let mut name_size = 0u32;
            let mut domain_size = 0u32;
            let mut sid_type = windows::Win32::Security::SidTypeUser;

            let _ = LookupAccountSidW(
                None,
                sid,
                Some(PWSTR::null()),
                &mut name_size,
                Some(PWSTR::null()),
                &mut domain_size,
                &mut sid_type,
            );

            if name_size > 0 && domain_size > 0 {
                let mut name = vec![0u16; name_size as usize];
                let mut domain = vec![0u16; domain_size as usize];

                if LookupAccountSidW(
                    None,
                    sid,
                    Some(PWSTR::from_raw(name.as_mut_ptr())),
                    &mut name_size,
                    Some(PWSTR::from_raw(domain.as_mut_ptr())),
                    &mut domain_size,
                    &mut sid_type,
                )
                .is_ok()
                {
                    // On success the sizes no longer count the terminating null character
                    let domain_str = String::from_utf16_lossy(&domain[..domain_size as usize]);
                    let name_str = String::from_utf16_lossy(&name[..name_size as usize]);

                    let _ = CloseHandle(token_handle);
                    let _ = CloseHandle(process_handle);

                    return format!("{}\\{}", domain_str, name_str);
                }
            }

            let _ = CloseHandle(token_handle);
            let _ = CloseHandle(process_handle);
            return sid_str;
        }

        let _ = CloseHandle(token_handle);
        let _ = CloseHandle(process_handle);
        BLANK.to_string()
    }
}

/// Get all processes, with one record for each socket and one for each process without sockets
pub async fn get_process_list(include_test_data: bool) -> Result<Vec<ProcessData>> {
    let mut system = System::new_all();
    system.refresh_all();

    // Read before anything slow is done, so that hardly any process can exit in between
    let start_times: HashMap<Pid, u64> = system
        .processes()
        .iter()
        .map(|(pid, process)| (*pid, get_listed_start_time(process)))
        .collect();

    let process_count = system.processes().len();

    // Pre-allocate with capacity for better performance
    let mut process_list = Vec::with_capacity(process_count * 5); // Multiple entries per process for each connection

    let mut sockets: HashMap<u32, Vec<Socket>> = HashMap::new();
    for socket in distinct(get_sockets().context("Could not read the network connections")?) {
        sockets.entry(socket.pid).or_default().push(socket);
    }

    // Collect unique executable paths for parallel hashing
    let unique_paths: HashSet<PathBuf> = system
        .processes()
        .values()
        .filter_map(|p| p.exe().map(|e| e.to_path_buf()))
        .collect();

    // Hash the files and check their signatures in parallel
    let file_cache: HashMap<PathBuf, (Option<String>, &str)> = unique_paths
        .into_par_iter()
        .map(|path| {
            let details = (calculate_sha256(&path).ok(), check_signature(&path));
            (path, details)
        })
        .collect();

    for (pid, process) in system.processes() {
        let pid_u32 = pid.as_u32();

        // Get process attributes
        let pname = process.name().to_string_lossy().to_string();
        let ppath = process
            .exe()
            .and_then(|p| p.to_str())
            .unwrap_or(BLANK)
            .to_string();

        // Use Windows API for more accurate user information
        let puser = get_process_user(pid_u32);

        let cmdline = process
            .cmd()
            .iter()
            .map(|s| s.to_string_lossy().to_string())
            .collect::<Vec<_>>()
            .join(" ");

        let parent_pid = process.parent().map(|p| p.as_u32()).unwrap_or(0);

        // Use Windows API for accurate parent process name
        let started = start_times[pid];
        // The ID 4 is never reused, but System can have a later start time than its first children
        let child_start = if parent_pid == 4 { 0 } else { started };
        let mut ppid_name = get_parent_name(parent_pid, child_start);
        if ppid_name == BLANK {
            // Protected processes cannot be opened, but the process list has their names
            let parent_pid = Pid::from_u32(parent_pid);
            if let Some(parent) = system
                .process(parent_pid)
                .filter(|_| !is_reused_id(start_times[&parent_pid], child_start))
            {
                ppid_name = parent.name().to_string_lossy().to_string();
            }
        }

        let (phash, signature) = file_cache
            .get(Path::new(&ppath))
            .cloned()
            .unwrap_or((None, BLANK));

        let record = ProcessData {
            pid: pid_u32,
            pname,
            ppid: parent_pid,
            ppid_name,
            ppath,
            puser,
            cmdline,
            phash: phash.unwrap_or_else(|| BLANK.to_string()),
            signature: signature.to_string(),
            started,
            protocol: INTERNED_BLANK.clone(),
            ..Default::default()
        };
        let Some(sockets) = sockets.get(&pid_u32) else {
            process_list.push(record);
            continue;
        };
        for socket in sockets {
            let lip = address_label(socket.lip, socket.interfaces.0);
            let rip = address_label(socket.rip, socket.interfaces.1);
            process_list.push(ProcessData {
                lip_type: Arc::from(get_ip_type(&lip)),
                rip_type: Arc::from(get_ip_type(&rip)),
                lip,
                lport: socket.lport,
                rip,
                rport: socket.rport,
                protocol: socket.protocol.clone(),
                state: socket.state.to_string(),
                ..record.clone()
            });
        }
    }

    // Add test data if requested
    if include_test_data {
        process_list.extend(get_test_data());
    }

    Ok(process_list)
}

/// Generate synthetic test data for validation.
/// Every record breaks at least two Hunt Evil rules, which set its flags later in the scan.
fn get_test_data() -> Vec<ProcessData> {
    vec![
        ProcessData {
            pid: 9999,
            pname: "System".to_string(),
            ppid: 9998,
            ppid_name: "malsploit.exe".to_string(),
            ppath: "c:\\temp\\system.exe".to_string(),
            puser: "NT AUTHORITY\\SYSTEM".to_string(),
            cmdline: "system.exe".to_string(),
            phash: "bad_hash_1".to_string(),
            lip: "192.168.1.100".to_string(),
            lport: 443,
            rip: "1.2.3.4".to_string(),
            rport: 80,
            protocol: INTERNED_TCP.clone(),
            state: "ESTABLISHED".to_string(),
            lip_type: Arc::from("PRIVATE"),
            rip_type: Arc::from("PUBLIC"),
            ..Default::default()
        },
        ProcessData {
            pid: 9997,
            pname: "svchost.exe".to_string(),
            ppid: 9996,
            ppid_name: "cmd.exe".to_string(),
            ppath: "c:\\temp\\svchost.exe".to_string(),
            puser: "NT AUTHORITY\\SYSTEM".to_string(),
            cmdline: "svchost.exe --install".to_string(),
            phash: "01b28477d034ad53c65c600e1cbe705efbaf34d512636afef3f20f288e003075".to_string(),
            lip: "192.168.1.100".to_string(),
            lport: 8080,
            rip: "5.6.7.8".to_string(),
            rport: 443,
            protocol: INTERNED_TCP.clone(),
            state: "ESTABLISHED".to_string(),
            lip_type: Arc::from("PRIVATE"),
            rip_type: Arc::from("PUBLIC"),
            ..Default::default()
        },
        ProcessData {
            pid: 9995,
            pname: "services.exe".to_string(),
            ppid: 9997,
            ppid_name: "svchost.exe".to_string(),
            ppath: "c:\\windows\\system32\\services.exe".to_string(),
            puser: "WORKSTATION\\user".to_string(),
            cmdline: "services.exe".to_string(),
            phash: "bad_hash_3".to_string(),
            lip: "192.168.1.100".to_string(),
            lport: 135,
            rip: "9.10.11.12".to_string(),
            rport: 443,
            protocol: INTERNED_TCP.clone(),
            state: "ESTABLISHED".to_string(),
            lip_type: Arc::from("PRIVATE"),
            rip_type: Arc::from("PUBLIC"),
            ..Default::default()
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::huntevil::run_huntevil_checks;

    #[test]
    fn only_internet_addresses_are_public() {
        for (ip, expected) in [
            ("8.8.8.8", "PUBLIC"),
            ("100.63.255.255", "PUBLIC"),
            ("100.128.0.0", "PUBLIC"),
            ("0.0.0.0", "UNSPECIFIED"),
            ("::", "UNSPECIFIED"),
            ("127.0.0.1", "LOOPBACK"),
            ("::1", "LOOPBACK"),
            ("2001:4860:4860::8888", "PUBLIC"),
            ("3fff:1000::1", "PUBLIC"),
            ("3fff:fff::1", "RESERVED"),
            ("2001:db8::1", "RESERVED"),
            ("2001:2::1", "RESERVED"),
            ("2001:2:1::1", "RESERVED"),
            ("2001:10::1", "RESERVED"),
            ("2001:20::1", "PUBLIC"),
            ("2001:3f::1", "PUBLIC"),
            ("2001:40::1", "RESERVED"),
            ("2001:100::1", "RESERVED"),
            ("2001:1ff::1", "RESERVED"),
            ("2001:200::1", "PUBLIC"),
            ("2001::1", "PUBLIC"),
            ("2001:1::3", "PUBLIC"),
            ("2001:1::4", "RESERVED"),
            ("2001:3::1", "PUBLIC"),
            ("2001:4:112::1", "PUBLIC"),
            ("2001:4:113::1", "RESERVED"),
            ("64:ff9b:1::1", "RESERVED"),
            ("64:ff9b::808:808", "PUBLIC"),
            ("64:ff9b::a01:203", "PRIVATE"),
            ("::ffff:8.8.8.8", "PUBLIC"),
            ("::ffff:10.1.2.3", "PRIVATE"),
            ("fd00::1", "PRIVATE"),
            ("fe80::1", "LINK_LOCAL"),
            ("fe80::1%12", "LINK_LOCAL"),
            ("ff02::fb", "MULTICAST"),
            ("4000::1", "RESERVED"),
            ("10.1.2.3", "PRIVATE"),
            ("172.16.0.1", "PRIVATE"),
            ("192.168.1.1", "PRIVATE"),
            ("169.254.1.1", "LINK_LOCAL"),
            ("224.0.0.1", "MULTICAST"),
            ("255.255.255.255", "BROADCAST"),
            ("100.64.0.0", "SHARED"),
            ("100.127.255.255", "SHARED"),
            ("0.0.0.1", "RESERVED"),
            ("0.255.255.255", "RESERVED"),
            ("1.0.0.0", "PUBLIC"),
            ("192.0.0.8", "RESERVED"),
            ("192.0.0.9", "PUBLIC"),
            ("192.0.0.10", "PUBLIC"),
            ("192.0.0.11", "RESERVED"),
            ("192.0.1.255", "PUBLIC"),
            ("192.0.2.1", "RESERVED"),
            ("192.0.3.0", "PUBLIC"),
            ("192.88.98.255", "PUBLIC"),
            ("192.88.99.1", "RESERVED"),
            ("192.88.100.0", "PUBLIC"),
            ("198.17.255.255", "PUBLIC"),
            ("198.18.0.0", "RESERVED"),
            ("198.19.255.255", "RESERVED"),
            ("198.20.0.0", "PUBLIC"),
            ("198.51.99.255", "PUBLIC"),
            ("198.51.100.1", "RESERVED"),
            ("198.51.101.0", "PUBLIC"),
            ("203.0.112.255", "PUBLIC"),
            ("203.0.113.1", "RESERVED"),
            ("203.0.114.0", "PUBLIC"),
            ("223.255.255.255", "PUBLIC"),
            ("240.0.0.0", "RESERVED"),
            ("255.255.255.254", "RESERVED"),
            ("::ffff:198.51.100.1", "RESERVED"),
            ("64:ff9b::c000:201", "RESERVED"),
            ("-", "-"),
            ("", "-"),
            ("no address", "-"),
        ] {
            assert_eq!(get_ip_type(ip), expected, "{ip}");
        }
    }

    #[test]
    fn own_sockets_are_found() {
        let pid = std::process::id();
        for ip in ["127.0.0.1", "::1"] {
            let ip: IpAddr = ip.parse().unwrap();
            let listener = std::net::TcpListener::bind((ip, 0)).unwrap();
            let server = listener.local_addr().unwrap();
            let client = std::net::TcpStream::connect(server).unwrap();
            let client_port = client.local_addr().unwrap().port();
            let udp = std::net::UdpSocket::bind((ip, 0)).unwrap();
            let udp_port = udp.local_addr().unwrap().port();
            let none = if ip.is_ipv4() { "0.0.0.0" } else { "::" };

            let sockets = get_sockets().unwrap();
            for (protocol, state, lport, rip, rport) in [
                ("TCP", "LISTENING", server.port(), none, 0),
                (
                    "TCP",
                    "ESTABLISHED",
                    client_port,
                    &ip.to_string(),
                    server.port(),
                ),
                (
                    "TCP",
                    "ESTABLISHED",
                    server.port(),
                    &ip.to_string(),
                    client_port,
                ),
                ("UDP", "-", udp_port, none, 0),
            ] {
                let expected = Socket {
                    pid,
                    protocol: Arc::from(protocol),
                    state,
                    lip: ip,
                    lport,
                    rip: rip.parse().unwrap(),
                    rport,
                    interfaces: (0, 0),
                };
                assert!(sockets.contains(&expected), "{expected:?}");
            }
        }
    }

    #[test]
    fn repeated_sockets_are_listed_once() {
        let socket = |pid, port: u32| {
            let local = ("0.0.0.0".parse().unwrap(), port);
            Socket::new(pid, &INTERNED_UDP, BLANK, local, local)
        };
        let sockets = vec![
            socket(1, 5),
            socket(1, 5),
            socket(2, 5),
            socket(1, 6),
            socket(1, 5),
        ];
        assert_eq!(
            distinct(sockets),
            [socket(1, 5), socket(2, 5), socket(1, 6)]
        );
    }

    #[test]
    fn a_parent_cannot_start_after_its_child() {
        assert!(is_reused_id(1001, 1000));
        assert!(!is_reused_id(1000, 1000));
        assert!(!is_reused_id(999, 1000));
        assert!(!is_reused_id(0, 1000));
        assert!(!is_reused_id(1000, 0));

        // An exact time can be on a whole second too
        let time = (11_644_473_600 + 100) * SECOND;
        let time = from_file_time(&FILETIME {
            dwLowDateTime: time as u32,
            dwHighDateTime: (time >> 32) as u32,
        });
        assert_eq!(time, 100 * SECOND + 1);
        assert!(is_reused_id(time + 5, time));

        // If only the second of one of them is known, the other is not compared more exactly
        let second = 100 * SECOND;
        assert!(!is_reused_id(second + 5, second));
        assert!(!is_reused_id(second, second + 5));
        assert!(!is_reused_id(second + 5, 0));
        assert!(is_reused_id(second + 5, second - SECOND));
        assert!(is_reused_id(second + SECOND, second + 5));
    }

    #[test]
    fn names_of_newer_processes_are_not_used_for_parents() {
        let own = std::process::id();
        let mut system = System::new();
        system.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        let process = system.process(Pid::from_u32(own)).unwrap();
        let started = get_listed_start_time(process);
        assert_ne!(started % SECOND, 0, "the exact time");
        assert_eq!(started / SECOND, process.start_time());
        assert_ne!(get_parent_name(own, started), BLANK);
        assert_ne!(get_parent_name(own, 0), BLANK);
        assert_eq!(get_parent_name(own, started - 1), BLANK);
    }

    #[tokio::test]
    async fn processes_without_sockets_have_one_record() {
        let mut child = std::process::Command::new("ping")
            .args(["-n", "30", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let list = get_process_list(false).await;
        let _ = child.kill();
        let _ = child.wait();
        let list = list.unwrap();
        let records: Vec<_> = list.iter().filter(|p| p.pid == child.id()).collect();
        assert_eq!(records.len(), 1);
        assert!(!records[0].has_socket());
        assert_eq!(records[0].pname.to_lowercase(), "ping.exe");
        assert_eq!(records[0].ppid, std::process::id());
        assert_ne!(records[0].ppid_name, "-");
        assert_eq!(records[0].remote_label(), "-");
    }

    #[test]
    fn ipv4_connections_of_ipv6_sockets_are_shown_as_ipv4() {
        let mapped = ("::ffff:192.0.2.1".parse().unwrap(), 443u32.to_be() >> 16);
        let socket = Socket::new(1, &INTERNED_TCP, "ESTABLISHED", mapped, mapped);
        assert_eq!(socket.rip.to_string(), "192.0.2.1");
        assert_eq!(socket.rport, 443);
    }

    #[test]
    fn addresses_have_the_number_of_the_interface() {
        for (address, interface, label) in [
            ("fe80::1", 12, "fe80::1%12"),
            ("ff02::fb", 12, "ff02::fb%12"),
            ("2001:db8::1", 0, "2001:db8::1"),
        ] {
            let address: IpAddr = address.parse().unwrap();
            assert_eq!(address_label(address, interface), label);
            assert_eq!(parse_address(label), Some(address));
        }
    }

    #[test]
    fn tables_that_grow_or_cannot_be_read_are_handled() {
        let calls = std::cell::Cell::new(0);
        let rows = read_table::<u32>(|table, size| {
            calls.set(calls.get() + 1);
            let needed = 10_000 * calls.get();
            if *size < needed {
                *size = needed;
                return ERROR_INSUFFICIENT_BUFFER.0;
            }
            let values = [2u32, 7, 8, 9];
            unsafe { table.unwrap().cast::<[u32; 4]>().write_unaligned(values) };
            NO_ERROR.0
        });
        // Each call needs more than the one before said, so this never works
        assert!(rows.is_err());

        let rows = read_table::<u32>(|table, size| {
            if *size < 5000 {
                *size = 5000;
                return ERROR_INSUFFICIENT_BUFFER.0;
            }
            let values = [2u32, 7, 8, 9];
            unsafe { table.unwrap().cast::<[u32; 4]>().write_unaligned(values) };
            NO_ERROR.0
        });
        assert_eq!(rows.unwrap(), [7, 8]);

        assert!(read_table::<u32>(|_, _| 5).is_err());
    }

    #[test]
    fn account_name_is_complete() {
        let user = get_process_user(std::process::id());
        let (domain, name) = user.split_once('\\').expect("domain and name");
        assert_eq!(
            name.to_lowercase(),
            std::env::var("USERNAME").unwrap().to_lowercase()
        );
        assert_eq!(
            domain.to_lowercase(),
            std::env::var("USERDOMAIN").unwrap().to_lowercase()
        );
    }

    #[test]
    fn every_synthetic_record_is_flagged() {
        let flags: Vec<(String, Vec<String>)> = run_huntevil_checks(get_test_data())
            .into_iter()
            .map(|p| (p.pname, p.hunt_flags))
            .collect();
        let expected = [
            (
                "System",
                vec![
                    "System process should not have a path",
                    "System process should not have a parent (PPID should be 0)",
                    "Runs from a temporary folder",
                ],
            ),
            (
                "svchost.exe",
                vec![
                    "SvcHost should run from System32",
                    "SvcHost parent should be Services",
                    "SvcHost should have -k parameter in command line",
                    "Runs from a temporary folder",
                ],
            ),
            (
                "services.exe",
                vec![
                    "Services parent should be WinInit",
                    "Services should run as NT AUTHORITY\\SYSTEM",
                ],
            ),
        ]
        .map(|(name, flags)| {
            let flags = flags.into_iter().map(String::from).collect();
            (name.to_string(), flags)
        });
        assert_eq!(flags, expected);
    }
}
