use std::collections::HashMap;
use std::io;

use windows_sys::Win32::NetworkManagement::IpHelper::{
    CreateIpForwardEntry2, DeleteIpForwardEntry2, FreeMibTable, GetIpForwardTable2, GetIpInterfaceEntry,
    InitializeIpForwardEntry, InitializeIpInterfaceEntry, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
    MIB_IPINTERFACE_ROW,
};
use windows_sys::Win32::Networking::WinSock::{AF_UNSPEC, MIB_IPPROTO_NETMGMT};

use super::sockaddr::{from_ip, to_ip, unspecified};
use super::win32_error;
use crate::journal::RouteSpec;
use crate::routing::{IpPrefix, RouteRow, RouteTable};

pub struct WindowsRouteTable;

impl RouteTable for WindowsRouteTable {
    fn snapshot(&self) -> io::Result<Vec<RouteRow>> {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        // SAFETY: таблицу выделяет ОС, освобождаем через FreeMibTable.
        let rc = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) };
        if rc != 0 {
            return Err(win32_error(rc, "GetIpForwardTable2"));
        }
        let rows: Vec<MIB_IPFORWARD_ROW2> = unsafe {
            let n = (*table).NumEntries as usize;
            let first = (*table).Table.as_ptr();
            let v = std::slice::from_raw_parts(first, n).to_vec();
            FreeMibTable(table as *const _);
            v
        };

        // Windows выбирает маршрут по сумме метрик маршрута и интерфейса.
        let mut if_metrics: HashMap<(u16, u32), Option<u32>> = HashMap::new();
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            let family = unsafe { r.DestinationPrefix.Prefix.si_family };
            let Some(dest) = to_ip(&r.DestinationPrefix.Prefix) else { continue };
            let Some(prefix) = IpPrefix::new(dest, r.DestinationPrefix.PrefixLength) else { continue };
            let if_metric = *if_metrics
                .entry((family, r.InterfaceIndex))
                .or_insert_with(|| interface_metric(family, r.InterfaceIndex));
            // Интерфейс отключён или недоступен — маршрут не годится.
            let Some(if_metric) = if_metric else { continue };
            let next_hop = to_ip(&r.NextHop).filter(|ip| !ip.is_unspecified());
            out.push(RouteRow {
                prefix,
                if_index: r.InterfaceIndex,
                next_hop,
                metric: r.Metric.saturating_add(if_metric),
            });
        }
        Ok(out)
    }
}

fn interface_metric(family: u16, if_index: u32) -> Option<u32> {
    let mut row = MIB_IPINTERFACE_ROW::default();
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    row.Family = family;
    row.InterfaceIndex = if_index;
    let rc = unsafe { GetIpInterfaceEntry(&mut row) };
    (rc == 0 && row.Connected).then_some(row.Metric)
}

fn spec_to_row(r: &RouteSpec) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    unsafe { InitializeIpForwardEntry(&mut row) };
    let v6 = r.prefix.addr().is_ipv6();
    row.InterfaceIndex = r.if_index;
    row.DestinationPrefix.Prefix = from_ip(r.prefix.addr());
    row.DestinationPrefix.PrefixLength = r.prefix.prefix_len();
    row.NextHop = r.next_hop.map(from_ip).unwrap_or_else(|| unspecified(v6));
    row.Metric = r.metric;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row
}

/// Добавляет маршрут. `AlreadyExists` означает, что запись уже существует и
/// не принадлежит Bratsk: журнал не подтверждает владение и не удаляет её.
pub(super) fn add(r: &RouteSpec) -> io::Result<()> {
    let row = spec_to_row(r);
    let rc = unsafe { CreateIpForwardEntry2(&row) };
    if rc != 0 {
        return Err(win32_error(rc, &format!("добавление маршрута {r}")));
    }
    Ok(())
}

/// Удаляет маршрут, только если журнал подтвердил его создание Bratsk.
pub(super) fn delete(r: &RouteSpec) -> io::Result<()> {
    let row = spec_to_row(r);
    let rc = unsafe { DeleteIpForwardEntry2(&row) };
    if rc != 0 {
        return Err(win32_error(rc, &format!("удаление маршрута {r}")));
    }
    Ok(())
}
