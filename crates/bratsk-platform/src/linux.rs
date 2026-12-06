//! Select the active desktop for new changes, the saved backend for recovery.
use crate::{gnome::GnomeOps, kde::KdeOps, RouteSpec, SystemOps, SystemProxyState};
use std::io;
pub struct LinuxOps;
fn active() -> Box<dyn SystemOps> {
    if crate::gnome::is_gnome_session() {
        Box::new(GnomeOps)
    } else if crate::kde::is_kde_session() {
        Box::new(KdeOps)
    } else {
        Box::new(crate::journal::UnsupportedOps)
    }
}
impl SystemOps for LinuxOps {
    fn read_system_proxy(&self) -> io::Result<SystemProxyState> {
        active().read_system_proxy()
    }
    fn write_system_proxy(&self, s: &SystemProxyState) -> io::Result<()> {
        match (&s.gnome, &s.kde) {
            (Some(_), None) => GnomeOps.write_system_proxy(s),
            (None, Some(_)) => KdeOps.write_system_proxy(s),
            (None, None) => active().write_system_proxy(s),
            _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "Неоднозначный снимок системного прокси")),
        }
    }
    fn add_route(&self, r: &RouteSpec) -> io::Result<()> {
        crate::journal::UnsupportedOps.add_route(r)
    }
    fn delete_route(&self, r: &RouteSpec) -> io::Result<()> {
        crate::journal::UnsupportedOps.delete_route(r)
    }
    fn remove_tun_adapter(&self, name: &str) -> io::Result<()> {
        crate::journal::UnsupportedOps.remove_tun_adapter(name)
    }
}
