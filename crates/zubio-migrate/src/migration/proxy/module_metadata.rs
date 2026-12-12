//! Explicit replacement of reviewed Apache loading declarations by a fixed binary.
use super::{args, name};
use crate::discovery::{Report, Rule, SourceKind};

// Declarations only. Every active directive from these modules still needs its
// own qualified mapping; this list never enables CGI, filters, auth or a plugin.
const MODULES: &[&str] = &[
    "access_compat",
    "actions",
    "alias",
    "allowmethods",
    "auth_basic",
    "auth_digest",
    "authn_anon",
    "authn_core",
    "authn_dbd",
    "authn_dbm",
    "authn_file",
    "authn_socache",
    "authz_core",
    "authz_dbd",
    "authz_dbm",
    "authz_groupfile",
    "authz_host",
    "authz_owner",
    "authz_user",
    "autoindex",
    "brotli",
    "cache",
    "cache_disk",
    "cache_socache",
    "cgi",
    "cgid",
    "data",
    "dav",
    "dav_fs",
    "dav_lock",
    "dbd",
    "deflate",
    "dir",
    "dumpio",
    "echo",
    "env",
    "expires",
    "ext_filter",
    "filter",
    "headers",
    "http2",
    "include",
    "info",
    "lbmethod_bybusyness",
    "lbmethod_byrequests",
    "lbmethod_bytraffic",
    "lbmethod_heartbeat",
    "log_config",
    "logio",
    "lua",
    "macro",
    // Reviewed hamano/apache-mod-markdown declaration. Active handler/template
    // directives still require a separate explicit CommonMark conversion.
    "markdown",
    "mime",
    "mime_magic",
    "mpm_event",
    "mpm_prefork",
    "mpm_worker",
    "negotiation",
    "proxy",
    "proxy_ajp",
    "proxy_balancer",
    "proxy_connect",
    "proxy_express",
    "proxy_fcgi",
    "proxy_fdpass",
    "proxy_ftp",
    "proxy_hcheck",
    "proxy_http",
    "proxy_http2",
    "proxy_scgi",
    "proxy_uwsgi",
    "proxy_wstunnel",
    "remoteip",
    "reqtimeout",
    "request",
    "rewrite",
    "setenvif",
    "slotmem_plain",
    "slotmem_shm",
    "socache_dbm",
    "socache_memcache",
    "socache_redis",
    "socache_shmcb",
    "ssl",
    "status",
    "substitute",
    "suexec",
    "systemd",
    "unique_id",
    "unixd",
    "userdir",
    "version",
    "vhost_alias",
    "watchdog",
];

pub(super) fn supports(source: &Report, r: &Rule) -> bool {
    if source.source_kind != SourceKind::Apache
        || source.module_resolution.is_none()
        || r.block
        || r.parent.is_some()
        || name(source, r) != "loadmodule"
        || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
    {
        return false;
    }
    let [symbol, path] = args(source, r.id) else {
        return false;
    };
    let Some(module) = symbol.strip_suffix("_module") else {
        return false;
    };
    MODULES.contains(&module) && path == &format!("modules/mod_{module}.so")
}
