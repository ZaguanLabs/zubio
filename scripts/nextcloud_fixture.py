"""Owned, disposable Nextcloud/FPM fixtures; never reads production config/data."""

import hashlib
import json
import os
from pathlib import Path
import posixpath
import re
import secrets
import signal
import socket
import stat
import subprocess
import tarfile
import time

from corex_benchmark_fixture import private_file, reserve, stage


VERSION = "34.0.2"


def write(path, text):
    with private_file(path) as stream:
        stream.write(text.encode())


def plain_path(path):
    if not path.is_absolute() or not re.fullmatch(r"[A-Za-z0-9/_.-]+", str(path)):
        raise ValueError("fixture paths require plain absolute components")
    return path


def environment(root):
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "PHP_INI_SCAN_DIR": str(root / "ini.d"), "TMPDIR": str(root)}


def directory(root, path):
    current = root
    for part in path.relative_to(root).parts:
        current /= part
        try:
            current.mkdir(mode=0o700)
        except FileExistsError:
            if current.is_symlink() or not current.is_dir():
                raise ValueError("archive directory collision")


def unpack(archive, expected, root):
    """Fresh namespace, bounded members, no archive ownership/special-file import."""
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise ValueError("require a verified archive SHA-256")
    if (root / "nextcloud").exists() or (root / "nextcloud").is_symlink():
        raise ValueError("application namespace must be new")
    links = []
    count = total = 0
    with archive.open("rb") as source:
        before = os.fstat(source.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 402_653_184:
            raise ValueError("archive size/type")
        digest = hashlib.sha256()
        read = 0
        for data in iter(lambda: source.read(1_048_576), b""):
            read += len(data)
            if read > 402_653_184:
                raise ValueError("archive grew beyond its limit")
            digest.update(data)
        if digest.hexdigest() != expected:
            raise ValueError("archive SHA-256 mismatch")
        source.seek(0)
        with tarfile.open(fileobj=source, mode="r|bz2") as members:
            for member in members:
                count += 1
                relative = Path(member.name)
                if (count > 100_000 or relative.is_absolute() or not relative.parts
                        or relative.parts[0] != "nextcloud" or ".." in relative.parts
                        or "\\" in member.name or not 0 <= member.size <= 134_217_728):
                    raise ValueError("archive namespace/member limit")
                total += member.size
                if total > 2_147_483_648:
                    raise ValueError("archive expansion limit")
                target = root / relative
                if member.isdir():
                    directory(root, target)
                elif member.isfile():
                    directory(root, target.parent)
                    with members.extractfile(member) as reader, private_file(target) as writer:
                        copied = 0
                        while True:
                            data = reader.read(65_536)
                            if not data:
                                break
                            copied += len(data)
                            if copied > member.size:
                                raise ValueError("archive member overflow")
                            writer.write(data)
                        if copied != member.size:
                            raise ValueError("truncated archive member")
                elif member.issym():
                    resolved = Path(posixpath.normpath(posixpath.join(
                        posixpath.dirname(member.name), member.linkname)))
                    if (member.linkname.startswith("/") or "\\" in member.linkname
                            or not resolved.parts or resolved.parts[0] != "nextcloud"
                            or ".." in resolved.parts):
                        raise ValueError("archive link escapes package")
                    links.append((target, member.linkname))
                else:
                    raise ValueError("archive special/hardlink member unsupported")
        after = os.fstat(source.fileno())
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
                after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
            raise ValueError("archive changed")
    # No archive-controlled link exists during regular-file creation.
    for path, target in links:
        directory(root, path.parent)
        path.symlink_to(target)
    app = root / "nextcloud"
    for path, _target in links:
        path.resolve(strict=True).relative_to(app)
    version = (app / "version.php").read_bytes()
    match = re.search(rb"\$OC_VersionString\s*=\s*['\"]([0-9.]+)['\"]", version)
    if match is None or match.group(1).decode() != VERSION:
        raise ValueError("unqualified Nextcloud release")
    if (app / "config/config.php").exists():
        raise ValueError("archive contains an existing application configuration")
    return app, {"sha256": expected, "members": count, "uncompressed_bytes": total,
                 "internal_symlinks": len(links), "version": VERSION,
                 "version_sha256": hashlib.sha256(version).hexdigest()}


class Process:
    def __init__(self, command, cwd, env, log):
        self.stopped = False
        with private_file(log) as output:
            self.child = subprocess.Popen(command, cwd=cwd, env=env,
                                          stdin=subprocess.DEVNULL, stdout=output,
                                          stderr=output, start_new_session=True)

    def close(self):
        if self.stopped:
            return
        self.stopped = True
        if self.child.poll() is not None:
            raise ValueError("fixture exited before requested shutdown")
        if self.child.poll() is None:
            os.killpg(self.child.pid, signal.SIGTERM)
            try:
                self.child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(self.child.pid, signal.SIGKILL)
                self.child.wait(timeout=3)
                raise ValueError("fixture graceful shutdown failed")
        if self.child.returncode != 0:
            raise ValueError("fixture process exited unsuccessfully")

    def ready(self, endpoint):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if self.child.poll() is not None:
                raise ValueError("fixture exited during startup; inspect private log")
            client = socket.socket(socket.AF_UNIX if isinstance(endpoint, Path) else socket.AF_INET)
            client.settimeout(.1)
            try:
                client.connect(str(endpoint) if isinstance(endpoint, Path) else endpoint)
                return
            except OSError:
                time.sleep(.02)
            finally:
                client.close()
        raise ValueError("fixture readiness deadline")


class Fixture:
    def __init__(self, args, root, output, stack):
        root, output = plain_path(root.resolve(strict=True)), plain_path(output.resolve(strict=True))
        plain_path(args.php_extensions)
        self.root, self.output, self.stack = root, output, stack
        self.php = root / "php"
        self.fpm_binary = root / "php-fpm"
        self.httpd = root / "httpd"
        self.zubio = root / "zubio"
        self.zubioctl = root / "zubioctl"
        self.identities = {}
        self.curl = None
        if args.curl:
            self.curl = root / "curl"
            self.identities["curl"] = stage(args.curl, self.curl)
            version = subprocess.run([str(self.curl), "-q", "--version"], env=environment(root),
                                     capture_output=True, timeout=5, check=True).stdout
            if len(version) > 8192 or b"HTTP2" not in version:
                raise ValueError("curl lacks the required HTTP/2 capability")
            write(output / "curl-version.txt", version.decode())
        for name, source, target in (("php", args.php, self.php), ("fpm", args.fpm, self.fpm_binary),
                                     ("httpd", args.httpd, self.httpd), ("zubio", args.zubio, self.zubio),
                                     ("zubioctl", args.zubioctl, self.zubioctl)):
            self.identities[name] = stage(source, target)
        self.app, self.archive = unpack(args.archive, args.archive_sha256, root)
        for name in ("ini.d", "sessions", "uploads", "data", "probe", "native"):
            (root / name).mkdir(mode=0o700)
        write(root / "probe/index.php", args.probe.read_text())
        self.ini = root / "php.ini"
        extensions = ["ctype", "curl", "dom", "fileinfo", "gd", "iconv", "intl", "mbstring",
                      "pdo", "pdo_sqlite", "phar", "posix", "simplexml", "sodium", "sqlite3",
                      "tokenizer", "xml", "xmlreader", "xmlwriter", "zip"]
        for name in extensions:
            if not (args.php_extensions / (name + ".so")).is_file():
                raise ValueError("missing required fixture PHP extension: " + name)
        self.identities["extensions"] = {name: hashlib.sha256((args.php_extensions / (name + ".so")).read_bytes()).hexdigest() for name in extensions}
        ini = f'''extension_dir = "{args.php_extensions}"
memory_limit = 512M
display_errors = Off
log_errors = On
error_log = "{output / 'php-error.log'}"
date.timezone = UTC
cgi.fix_pathinfo = 0
sys_temp_dir = "{root / 'uploads'}"
session.save_path = "{root / 'sessions'}"
session.cookie_secure = 1
session.cookie_httponly = 1
upload_tmp_dir = "{root / 'uploads'}"
upload_max_filesize = 4M
post_max_size = 8M
max_execution_time = 20
'''
        ini += "".join(f"extension = {name}.so\n" for name in extensions)
        write(self.ini, ini)
        # A CLI-only shim supplies argv in memory. Credentials never enter OS argv.
        self.driver = root / "console-input.php"
        write(self.driver, '''<?php
declare(strict_types=1);
$p = json_decode(stream_get_contents(STDIN), true, 512, JSON_THROW_ON_ERROR);
if ($p['mode'] === 'config') {
    $f = fopen($p['root'] . '/config/config.php', 'x');
    if ($f === false) { throw new RuntimeException('configuration must be new'); }
    $data = '<?php' . PHP_EOL . '$CONFIG = ' . var_export($p['config'], true) . ';' . PHP_EOL;
    if (fwrite($f, $data) !== strlen($data)) { throw new RuntimeException('short config write'); }
    fclose($f);
    chmod($p['root'] . '/config/config.php', 0600);
    exit;
}
$argv = $_SERVER['argv'] = array_merge([$p['root'] . '/occ'], $p['args']);
$argc = $_SERVER['argc'] = count($argv);
require $argv[0];
''')
        self.password = secrets.token_urlsafe(32)
        config = {"installed": False, "trusted_domains": ["public.test", "alias.test"],
                  "trusted_proxies": ["127.0.0.1"], "forwarded_for_headers": ["HTTP_X_FORWARDED_FOR"],
                  "overwriteprotocol": "https", "overwritehost": "public.test",
                  "overwrite.cli.url": "https://public.test", "appstoreenabled": False,
                  "updatechecker": False, "has_internet_connection": False,
                  "enable_previews": False, "skeletondirectory": "", "templatedirectory": "",
                  "tempdirectory": str(root / "uploads"), "datadirectory": str(root / "data"),
                  "debug": False, "loglevel": 3,
                  "mail_smtpmode": "null",
                  "upgrade.disable-web": True, "logfile": str(output / "nextcloud.log")}
        self.console("preseed", {"mode": "config", "config": config})
        self.console("install", {"args": ["maintenance:install", "--no-interaction", "--database", "sqlite",
                                         "--admin-user", "fixture", "--admin-pass=" + self.password,
                                         "--data-dir", str(root / "data")]})
        # Installation may choose localhost; make the explicit public fixture identity final.
        for name, value in (("trusted_domains", "public.test"),):
            self.console("public-domain", {"args": ["config:system:set", name, "0", "--value", value]})
        self.console("alias-domain", {"args": ["config:system:set", "trusted_domains", "1", "--value", "alias.test"]})
        self.console("htaccess", {"args": ["maintenance:update:htaccess"]})
        self.fpm_socket = root / "fpm.sock"
        self.native_fpm_socket = root / "native-fpm.sock"
        fpm_config = f'''[global]
daemonize = no
error_log = {output / 'fpm.log'}
pid = {root / 'fpm.pid'}
'''
        # Apache's legacy PATH_TRANSLATED processing and the native adapter's
        # fixed SCRIPT_FILENAME contract are deliberately separate test profiles.
        for name, endpoint, fix in (("apache", self.fpm_socket, 1), ("native", self.native_fpm_socket, 0)):
            fpm_config += f'''[{name}]
listen = {endpoint}
listen.mode = 0600
pm = static
pm.max_children = 1
pm.max_requests = 1000
request_terminate_timeout = 30s
clear_env = yes
catch_workers_output = yes
security.limit_extensions = .php
php_admin_value[cgi.fix_pathinfo] = {fix}
'''
        write(root / "fpm.conf", fpm_config)
        self.fpm = Process([str(self.fpm_binary), "-c", str(self.ini), "-F", "-y", str(root / "fpm.conf")],
                           root, environment(root), output / "fpm.stdout")
        stack.callback(self.fpm.close)
        self.fpm.ready(self.fpm_socket)
        self.fpm.ready(self.native_fpm_socket)

    def start_web(self, modules):
        root, output = self.root, self.output
        for path in (root, output, modules):
            plain_path(path)
        cert, key = root / "tls.pem", root / "tls.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-nodes", "-days", "1", "-subj", "/CN=public.test", "-addext",
                        "subjectAltName=DNS:public.test,DNS:alias.test,DNS:php.test", "-addext",
                        "basicConstraints=critical,CA:FALSE", "-keyout", str(key), "-out", str(cert)],
                       check=True, timeout=5, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       env=environment(root))
        self.certificate = cert
        reservations = [reserve() for _ in range(3)]
        self.baseline_port, self.backend_port, self.candidate_port = [s.getsockname()[1] for s in reservations]
        header = f'''ServerRoot "{root}"
DefaultRuntimeDir "{root}"
ServerName public.test
PidFile "{root / 'apache.pid'}"
ErrorLog "{output / 'apache.error'}"
LogLevel warn
Listen 127.0.0.1:{self.baseline_port}
Listen 127.0.0.1:{self.backend_port}
ServerLimit 1
ThreadsPerChild 4
MaxRequestWorkers 4
StartServers 1
MinSpareThreads 4
MaxSpareThreads 8
MaxConnectionsPerChild 0
Timeout 30
KeepAlive On
MaxKeepAliveRequests 0
KeepAliveTimeout 10
LimitRequestBody 8388608
TypesConfig "{root / 'mime.types'}"
SSLSessionCache none
ProxyRequests Off
SetEnv proxy-sendcl 1
SetEnvIf X-Forwarded-Proto "^https$" HTTPS=on
<Directory />
Require all denied
AllowOverride None
</Directory>
<FilesMatch "\\.php$">
SetHandler "proxy:unix:{self.fpm_socket}|fcgi://localhost"
</FilesMatch>
'''
        for port, https in ((self.baseline_port, True), (self.backend_port, False)):
            for name, document in (("public.test", self.app), ("php.test", root / "probe")):
                header += f'''<VirtualHost 127.0.0.1:{port}>
ServerName https://{name}:443
UseCanonicalName On
DocumentRoot "{document}"
'''
                if name == "public.test":
                    header += "ServerAlias alias.test\n"
                if https:
                    header += f'SSLEngine On\nSSLCertificateFile "{cert}"\nSSLCertificateKeyFile "{key}"\n'
                    if self.curl:
                        header += "Protocols h2 http/1.1\n"
                header += f'''<Directory "{document}">
Require all granted
CGIPassAuth On
AllowOverride All
Options +FollowSymLinks -Indexes
DirectoryIndex index.php
AcceptPathInfo On
</Directory>
</VirtualHost>
'''
        write(root / "apache.conf", header)
        write(root / "mime.types", "text/html html\ntext/css css\napplication/javascript js mjs\napplication/json json map\ntext/plain txt license\nimage/svg+xml svg\nimage/png png\nimage/jpeg jpg jpeg\nimage/x-icon ico\nfont/woff woff\nfont/woff2 woff2\n")
        write(output / "apache-config.txt", header)
        command = [str(self.httpd), "-X", "-f", str(root / "apache.conf")]
        loaded = ("mpm_event", "unixd", "authz_core", "authz_host", "alias", "dir", "mime", "headers",
                  "env", "setenvif", "rewrite", "proxy", "proxy_http", "proxy_fcgi", "ssl", "log_config")
        if self.curl:
            loaded += ("http2",)
        self.identities["apache_modules"] = {}
        for name in loaded:
            path = modules / ("mod_" + name + ".so")
            self.identities["apache_modules"][name] = hashlib.sha256(path.read_bytes()).hexdigest()
            command.extend(["-C", f'LoadModule {name}_module "{path}"'])
        for reservation in reservations[:2]:
            reservation.close()
        self.apache = Process(command, root, environment(root), output / "apache.stdout")
        self.stack.callback(self.apache.close)
        self.apache.ready(("127.0.0.1", self.baseline_port))
        native = f'''schema_version = 1
[runtime]
directory = {json.dumps(str(root / 'native'))}
[limits]
body_bytes = 8388608
progress_timeout_seconds = 30
shutdown_timeout_seconds = 3
spool_file_bytes = 8388608
spool_bytes = 16777216
spool_uploads = 2
[[listeners]]
name = 'fixture'
address = '127.0.0.1:{self.candidate_port}'
https = true
[[upstreams]]
name = 'apache'
protocol = 'http'
authority = 'public.test'
[upstreams.endpoint]
transport = 'tcp'
address = '127.0.0.1:{self.backend_port}'
[upstreams.pool]
connections = 2
idle_connections = 2
waiting_requests = 2
[[upstreams]]
name = 'php'
protocol = 'fastcgi'
[upstreams.endpoint]
transport = 'unix'
path = {json.dumps(str(self.native_fpm_socket))}
[upstreams.pool]
connections = 1
idle_connections = 0
reuse = false
waiting_requests = 1
[[sites]]
names = ['public.test', 'alias.test']
public_origin = 'https://public.test'
[sites.tls]
certificate = {json.dumps(str(cert))}
key = {json.dumps(str(key))}
[[sites.routes]]
prefix = '/'
[sites.routes.handler]
kind = 'apache_fallback'
upstream = 'apache'
[[sites]]
names = ['php.test']
public_origin = 'https://php.test'
[sites.tls]
certificate = {json.dumps(str(cert))}
key = {json.dumps(str(key))}
[[sites.routes]]
prefix = '/index.php'
[sites.routes.handler]
kind = 'fastcgi'
upstream = 'php'
script = {json.dumps(str(root / 'probe/index.php'))}
script_name = '/index.php'
document_root = {json.dumps(str(root / 'probe'))}
path_info = true
authorization = true
request_buffering = true
'''
        write(root / "zubio.toml", native)
        write(output / "zubio-config.txt", native)
        with private_file(output / "zubio-check.log") as diagnostics:
            subprocess.run([str(self.zubioctl), "check", "--config", str(root / "zubio.toml")],
                           cwd=root, env=environment(root), stdout=diagnostics, stderr=diagnostics,
                           timeout=10, check=True)
        reservations[2].close()
        self.native = Process([str(self.zubio), "run", "--config", str(root / "zubio.toml")],
                              root, environment(root), output / "zubio.stdout")
        self.stack.callback(self.native.close)
        self.native.ready(("127.0.0.1", self.candidate_port))

    def status(self):
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(3)
            client.connect(str(self.root / "native/control.sock"))
            client.sendall(b"status\n")
            data = bytearray()
            while len(data) <= 1_048_576:
                block = client.recv(65_536)
                if not block:
                    return json.loads(data)
                data.extend(block)
        raise ValueError("private status limit")

    def console(self, label, value):
        value = dict(value, root=str(self.app))
        value.setdefault("mode", "console")
        with private_file(self.output / ("console-" + label + ".log")) as output:
            child = subprocess.Popen([str(self.php), "-c", str(self.ini), str(self.driver)],
                                     cwd=self.app, env=environment(self.root), stdin=subprocess.PIPE,
                                     stdout=output, stderr=output, start_new_session=True)
            try:
                child.communicate(json.dumps(value).encode(), timeout=90)
            except BaseException:
                if child.stdin is not None:
                    child.stdin.close()
                if child.poll() is not None:
                    raise
                os.killpg(child.pid, signal.SIGTERM)
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait(timeout=3)
                raise
            if child.returncode != 0:
                raise ValueError("application console failed at " + label + "; inspect private log")
