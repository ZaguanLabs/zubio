# Explicit FastCGI request identity

Native FastCGI defaults remain a configured HTTP_HOST/forwarding authority and
configured SERVER_NAME. Sites can independently opt into
`authority_policy='validated_request'` and
`server_name_policy='validated_name'` on a FastCGI handler.

The first uses the already validated request authority after listener/site/SNI
ownership checks, preserving accepted aliases, case and an explicit public port.
An unexpected port is rejected before body and upstream admission. The second
uses the normalized matched DNS name. SERVER_PORT stays the configured public
port; HTTPS/scheme stay the actual transport identity. Shared header sanitization
still discards supplied forwarding, Httpoxy and reserved attestation fields
before reconstructing CGI parameters. Parameter counts, byte bounds, duplicate
environment-name checks and control/namespace guards remain unchanged. Script,
root and socket selection stay explicitly configured, independent of Host.

Apache migration can separately choose
`parameter_policy='zubio_fastcgi_request_host_v1'` under `[sites.php]`. This retains
all existing approved-entry, fixed ProxyPassMatch, filename, body-counting,
authentication/header, transport and filesystem gates. It selects validated
HTTP_HOST and derives SERVER_NAME from the effective server/vhost canonical-name
policy: On uses the configured primary name, Off/default uses the matched name.
Unknown/DNS policy or unqualified overrides remain blocking. The existing
`zubio_fastcgi_v1` contract keeps both configured identities and its existing
parameter policy differences; migration never silently changes it.

The static contract still separately requires its qualified directory-redirect
policy. Directory settings used by static files do not override the CGI identity
of this proved proxy-namespace mapping. This contract does not add FilesMatch,
arbitrary PHP discovery, front-controller/.htaccess rewriting, tenant-derived
environment variables, REMOTE_USER, or nginx request-host parameter conversion.
Those require separate support before such applications can migrate.

Apache documents the relationship between canonical naming and CGI variables in
[UseCanonicalName](https://httpd.apache.org/docs/2.4/mod/core.html#usecanonicalname).
Proxy translation and its separate storage walk are described in
[mod_proxy.c](https://raw.githubusercontent.com/apache/httpd/2.4.x/modules/proxy/mod_proxy.c).
The explicit native policy retains fixed public ports and strict framing/path
handling rather than emulating arbitrary source input or physical-listener ports.

Tests inspect actual FastCGI parameters over TCP/Unix and TLS HTTP/2, covering
aliases, wildcard tenants, canonical/default policy, forwarding spoofing,
unexpected ports, fixed scripts and zero backend acquisitions on rejected
identities. Migration regressions cover both canonical modes/default, provenance,
unchanged legacy output and rejection of unknown source identity or script maps.
