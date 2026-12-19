#!/usr/bin/env python3
"""Bounded, disposable native SAPI probes with captured diagnostics and create-new evidence.

No network or production scripts. Use an explicitly built/inspected worker.
For sanitizer qualification build it with build_phpd_worker.py --sanitize first.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile


def frame(fields, body=b"", headers=()):
    metadata = b"".join(struct.pack("!I", len(value)) + value for value in fields)
    metadata += struct.pack("!I", len(headers))
    for name, value in headers:
        metadata += struct.pack("!I", len(name)) + name + struct.pack("!I", len(value)) + value
    return b"ZPH2\x01\0\0\0" + struct.pack("!II", len(metadata), len(body)) + metadata + body


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--extension", type=Path, action='append', default=[],
                        help="trusted PHP extension in dependency order; repeat up to 16")
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("run unprivileged")
    worker = args.worker.resolve(strict=True)
    if len(args.extension) > 16:
        parser.error('at most 16 trusted extensions')
    extensions = [str(p.absolute()) for p in args.extension]
    profile = base64.b64encode(json.dumps([p.stem for p in args.extension]).encode()).decode()
    profile_check = ("foreach (json_decode(base64_decode('"+profile+"'),true) as $module) {"
                     "if (!extension_loaded($module)) {throw new Exception('Missing fixture extension');}}")
    # Reserve evidence exclusively before spawning. Never overwrite a previous result.
    fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    results = []
    try:
        with tempfile.TemporaryDirectory(prefix="zubio-phpd-native-") as directory:
            root = Path(directory)
            (root / "index.php").write_text("<?php "+profile_check+" header('Content-Type: text/plain'); echo 'native-fixture';")
            fields = [b"GET", b"/", b"", b"", b"example.test", b"https", b"HTTP/2.0", b"example.test", b"443", b"192.0.2.44", b"12345", b"127.0.0.1", b""]
            valid = frame(fields)
            cases = [("reused-request-lifecycle", valid * 20, 0), ("clean-empty-eof", b"", 0)]
            authorized = fields.copy()
            authorized[12] = b"Basic Zml4dHVyZTpwYXNz"
            cases.append(("headers-auth-and-clean-module-shutdown", frame(authorized, headers=[(b"user-agent", b"fixture-agent"), (b"x-note", b"fixture")]) * 20, 0))
            for method in [b'PROPFIND', b'PROPPATCH', b'MKCOL', b'COPY', b'MOVE', b'LOCK',
                           b'UNLOCK', b'REPORT', b'MKCALENDAR', b'ACL', b'SEARCH']:
                dav = fields.copy()
                dav[0] = method
                cases.append((f'webdav-{method.decode()}', frame(dav) * 20, 0))
            for method in [b'TRACE', b'CONNECT', b'PRI', b'propfind', b'Propfind', b'CUSTOM', b'']:
                rejected = fields.copy()
                rejected[0] = method
                cases.append((f'rejected-method-{method.decode()}', frame(rejected), 74))
            for offset in [0, 3, 4, 5, 6]:
                broken = bytearray(valid)
                broken[offset] ^= 0xff
                cases.append((f"bad-header-{offset}", broken, 74))
            for count in [1, 7, 15, len(valid) - 1]:
                cases.append((f"truncated-{count}", valid[:count], 74))
            for offset, size in [(8, 16385), (12, 1048577), (8, 0xffffffff), (12, 0xffffffff)]:
                broken = bytearray(valid)
                broken[offset:offset+4] = struct.pack("!I", size)
                cases.append((f"oversize-{offset}-{size}", broken, 74))
            for target in [b"/x%0a", b"/x%00", b"/x%7f", b"//evil.test/", b"/x\x00y"]:
                malformed = fields.copy()
                malformed[1] = target
                cases.append((f"invalid-target-{len(cases)}", frame(malformed), 74))
            legacy = bytearray(valid)
            legacy[3] = ord('1')
            cases.append(("legacy-version-rejected", legacy, 74))
            for offset, value in [(5,b"ftp"), (6,b"HTTP/3.0"), (8,b"0"), (8,b"99999"), (9,b"not-an-ip"), (10,b"-1"), (11,b"not-an-ip")]:
                malformed = fields.copy()
                malformed[offset] = value
                cases.append((f"invalid-context-{offset}-{len(cases)}", frame(malformed), 74))
            for headers in [[(b"x_forwarded_proto",b"http")], [(b"x-forwarded_for",b"203.0.113.99")], [(b"x_real_ip",b"203.0.113.99")], [(b"proxy",b"x")], [(b"x-forwarded-for",b"203.0.113.99")], [(b"authorization",b"x")], [(b"x-a",b"one"),(b"x_a",b"two")], [(b"x-note",b"a\r\nb")], [(f"x-{i}".encode(),b"x") for i in range(33)]]:
                cases.append((f"invalid-headers-{len(cases)}", frame(fields, headers=headers), 74))
            for name, payload, status in cases:
                result = subprocess.run([str(worker), directory, "index.php", "/index.php", directory, *extensions],
                                        input=payload, capture_output=True, timeout=5,
                                        start_new_session=True)
                if result.returncode != status:
                    raise RuntimeError(f"{name}: unexpected exit {result.returncode}")
                if not result.stdout.startswith(b'ZPW1RDY\x00'):
                    raise RuntimeError(f"{name}: missing native worker readiness")
                remaining = result.stdout[8:]
                if status == 0:
                    if result.stderr:
                        raise RuntimeError(f"{name}: unexpected native diagnostics")
                    count = 0
                    while remaining:
                        if len(remaining) < 16 or remaining[:8] != b"ZPH2\x02\0\0\xc8":
                            raise RuntimeError(f"{name}: invalid response")
                        ml, bl = struct.unpack("!II", remaining[8:16])
                        if ml > 16384 or bl > 1048576 or len(remaining) < 16 + ml + bl:
                            raise RuntimeError(f"{name}: invalid response length")
                        if remaining[16+ml:16+ml+bl] != b"native-fixture":
                            raise RuntimeError(f"{name}: unexpected body")
                        remaining = remaining[16+ml+bl:]
                        count += 1
                    if count != (20 if payload else 0):
                        raise RuntimeError(f"{name}: incorrect completion count")
                else:
                    # Only our bounded source-location failure is permitted, never sanitizer output.
                    lines = result.stderr.splitlines()
                    if len(lines) != 1 or not lines[0].startswith(b"PHP worker boundary failure at line ") or remaining:
                        raise RuntimeError(f"{name}: unexpected native failure diagnostics/output")
                results.append({"case": name, "passed": True, "exit": status})
            extension = root / 'extension.so'
            extension.write_text('never loaded')
            extension.chmod(0o666)
            link = root / 'extension-link.so'
            link.symlink_to(extension)
            for name, paths in [('extension-relative', ['extension.so']), ('extension-writable', [str(extension)]),
                                ('extension-symlink', [str(link)]), ('extension-directory', [str(root)]),
                                ('extension-count', [str(extension)] * 17)]:
                result = subprocess.run([str(worker), directory, 'index.php', '/index.php', directory, *paths],
                    input=valid, capture_output=True, timeout=5, start_new_session=True)
                lines = result.stderr.splitlines()
                if result.returncode != 74 or result.stdout or len(lines) != 1 or not lines[0].startswith(b'PHP worker boundary failure at line '):
                    raise RuntimeError(f'{name}: invalid extension admission')
                results.append({'case': name, 'passed': True, 'exit': 74})
            # The public URL name differs from the actual fixed entrypoint. A .php
            # suffix in PATH_INFO must never select another file for execution.
            (root / 'other.php').write_text("<?php echo 'wrong-script';")
            (root / 'index.php').write_text("<?php "+profile_check+" header('Content-Type: application/json'); echo json_encode(["
                "'method'=>$_SERVER['REQUEST_METHOD'], 'info'=>$_SERVER['PATH_INFO']??null,"
                "'self'=>$_SERVER['PHP_SELF'], 'name'=>$_SERVER['SCRIPT_NAME'],"
                "'file'=>$_SERVER['SCRIPT_FILENAME'], 'executed'=>__FILE__]);")
            def path_info_run(name, targets, expected, options=('--path-info',), public_name='/remote.php'):
                payload = b''
                for target in targets:
                    request = fields.copy()
                    request[0], request[1] = b'PROPFIND', target
                    payload += frame(request)
                result = subprocess.run([str(worker), directory, 'index.php', public_name, directory, *extensions, *options],
                    input=payload, capture_output=True, timeout=5, start_new_session=True)
                if result.returncode != (74 if expected is None else 0):
                    raise RuntimeError(f'{name}: unexpected path-info exit {result.returncode}')
                data = result.stdout
                if expected is not None:
                    if result.stderr or not data.startswith(b'ZPW1RDY\0'):
                        raise RuntimeError(f'{name}: invalid path-info startup')
                    data = data[8:]
                    for info in expected:
                        if len(data) < 16 or data[:8] != b'ZPH2\x02\0\0\xc8':
                            raise RuntimeError(f'{name}: invalid path-info response')
                        ml, bl = struct.unpack('!II', data[8:16])
                        value = json.loads(data[16+ml:16+ml+bl])
                        want = {'method':'PROPFIND', 'info':info,
                            'self':public_name+(info or ''), 'name':public_name,
                            'file':str(root/'index.php'), 'executed':str(root/'index.php')}
                        if value != want:
                            raise RuntimeError(f'{name}: path-info metadata or script changed')
                        data = data[16+ml+bl:]
                    if data:
                        raise RuntimeError(f'{name}: unexpected extra response')
                elif data not in (b'', b'ZPW1RDY\0') or not result.stderr.startswith(b'PHP worker boundary failure at line '):
                    raise RuntimeError(f'{name}: invalid path-info rejection')
                results.append({'case':name, 'passed':True, 'exit':result.returncode})
            path_info_run('path-info-reuse-query-reset-fixed-script',
                [b'/remote.php/dav/a%20b?depth=1', b'/remote.php/other.php', b'/remote.php', b'/remote.php/',
                 b'/remote.php/dav/caf%C3%A9', b'/remote.php/dav/100%25'],
                ['/dav/a b', '/other.php', '', '/', '/dav/caf\u00e9', '/dav/100%'])
            path_info_run('path-info-disabled-by-default', [b'/remote.php/dav/a%20b'], [None], options=())
            path_info_run('path-info-maximum-target', [b'/remote.php/'+b'a'*8180], ['/'+('a'*8180)])
            for target in [b'/other.php/dav', b'/remote.phpx/dav', b'/%72emote.php/dav',
                           b'/remote.php/a%2fb', b'/remote.php/a%2Fb', b'/remote.php/a%5cb',
                           b'/remote.php/../config', b'/remote.php/%2e%2e/config', b'/remote.php/./dav',
                           b'/remote.php/dav//files', b'/remote.php/dav/%', b'/remote.php/dav/%Q0',
                           b'/remote.php/%00', b'/remote.php/%0D', b'/remote.php/%7f']:
                path_info_run(f'path-info-invalid-{len(results)}', [target], None)
            path_info_run('path-info-duplicate-flag', [b'/remote.php'], None, options=('--path-info','--path-info'))
            for name in ['/remote.php/', '//remote.php', '/a/../remote.php', '/a/./remote.php', '/%72emote.php', '/remote.php?x=1']:
                path_info_run(f'path-info-invalid-name-{len(results)}', [b'/remote.php'], None, public_name=name)
            for name, value, expected in [('zero', '0', 0), ('zeros', '000', 0),
                                          ('nonzero', '1', 74), ('negative', '-0', 74),
                                          ('list', '0, 0', 74), ('empty', '', 74)]:
                (root / 'index.php').write_text("<?php "+profile_check+
                    " http_response_code(204); header('Content-Length: "+value+"');")
                result = subprocess.run([str(worker), directory, 'index.php', '/index.php', directory, *extensions],
                    input=valid, capture_output=True, timeout=5, start_new_session=True)
                if result.returncode != expected:
                    raise RuntimeError(f'204-length-{name}: unexpected exit {result.returncode}')
                if expected == 0:
                    data = result.stdout[8:]
                    if result.stderr or not result.stdout.startswith(b'ZPW1RDY\0') or len(data) < 16 or data[:8] != b'ZPH2\x02\0\0\xcc':
                        raise RuntimeError(f'204-length-{name}: invalid response')
                    ml, bl = struct.unpack('!II', data[8:16])
                    if bl or len(data) != 16+ml or b'content-length:' in data[16:].lower():
                        raise RuntimeError(f'204-length-{name}: forbidden framing retained')
                elif result.stdout != b'ZPW1RDY\0' or not result.stderr.startswith(b'PHP worker boundary failure at line '):
                    raise RuntimeError(f'204-length-{name}: invalid rejection')
                results.append({'case':'204-length-'+name, 'passed':True, 'exit':result.returncode})
            # Version 3 is an explicit trusted startup mode, never a body-limit increase on ZPH2.
            options=['--spool-body-bytes=4194304','--spool-directory='+directory]
            def spooled(name,payload,expected,bodies=(),script=None,flags=None):
                (root/'index.php').write_text("<?php "+profile_check+(script or
                    " header('Content-Type: application/octet-stream');$f=fopen('php://input','rb');while(!feof($f)){echo fread($f,65536);}fclose($f);"))
                result=subprocess.run([str(worker),directory,'index.php','/index.php',directory,*extensions,*(options if flags is None else flags)],
                    input=payload,capture_output=True,timeout=15,start_new_session=True)
                if result.returncode != expected:
                    raise RuntimeError(f'{name}: unexpected spooled exit {result.returncode}')
                if expected==0:
                    data=result.stdout
                    if result.stderr or not data.startswith(b'ZPW3RDY\0'):raise RuntimeError(f'{name}: invalid startup')
                    data=data[8:]
                    for body in bodies:
                        if len(data)<16 or data[:8]!=b'ZPH3\x02\0\0\xc8':raise RuntimeError(f'{name}: invalid response')
                        ml,bl=struct.unpack('!II',data[8:16]);end=16+ml+bl
                        if bl!=len(body) or data[16+ml:end]!=body or data[end:end+8]!=b'ZPW3END\0':
                            raise RuntimeError(f'{name}: incorrect payload or completion acknowledgement')
                        data=data[end+8:]
                    if data:raise RuntimeError(f'{name}: trailing data')
                elif result.stdout not in (b'',b'ZPW3RDY\0') or not result.stderr.startswith(b'PHP worker boundary failure at line '):
                    raise RuntimeError(f'{name}: unexpected rejection')
                results.append({'case':name,'passed':True,'exit':result.returncode})
            binary=bytes(range(256))*8192
            def v3(body=b''):
                data=frame(fields,body);return data[:3]+b'3'+data[4:]
            spooled('spooled-binary-reuse-reset',v3(binary)*2+v3(),0,[binary,binary,b''])
            spooled('spooled-exact-four-mib',v3(binary*2),0,[binary*2])
            dav=fields.copy();dav[1]=b'/index.php/dav/files/a%20b';data=frame(dav,binary)
            spooled('spooled-path-info-and-extension-capacity',data[:3]+b'3'+data[4:],0,[binary],flags=options+['--path-info'])
            spooled('spooled-generated-response',v3(),0,[b'z'*4194304],
                    " header('Content-Type: application/octet-stream');for($i=0;$i<64;$i++){echo str_repeat('z',65536);}")
            spooled('spooled-output-overflow',v3(),74,script="for($i=0;$i<65;$i++){echo str_repeat('z',65536);}")
            spooled('spooled-legacy-refused',valid,74)
            spooled('spooled-truncated-body',v3(binary)[:-1],74)
            huge=bytearray(v3());huge[12:16]=struct.pack('!I',0xffffffff)
            spooled('spooled-oversize-before-allocation',huge,74)
            for flagset in [[options[0]],[options[1]],options+[options[0]],
                            ['--spool-body-bytes=1048576',options[1]],
                            ['--spool-body-bytes=67108865',options[1]],
                            ['--spool-body-bytes=99999999999999999',options[1]],
                            [options[0],'--spool-directory=relative']]:
                spooled('spooled-invalid-options-'+str(len(results)),v3(),74,flags=flagset)
            # Standalone --upload-tmp-dir validation, INI/locale hardening, and CVE-2024-8928-class
            # aborted-request upload temp-file cleanup (without supervisor assistance).
            upload_dir = root / 'upload-slot'
            upload_dir.mkdir(mode=0o700)
            bad_upload_writable = root / 'upload-writable'
            bad_upload_writable.mkdir(mode=0o755)
            bad_upload_writable.chmod(0o755)
            bad_upload_link = root / 'upload-link'
            bad_upload_link.symlink_to(upload_dir)
            bad_upload_file = root / 'upload-file'
            bad_upload_file.write_text('not-a-dir')
            for name, flags in [
                ('upload-dir-relative', ['--upload-tmp-dir=upload-slot']),
                ('upload-dir-writable', [f'--upload-tmp-dir={bad_upload_writable}']),
                ('upload-dir-symlink', [f'--upload-tmp-dir={bad_upload_link}']),
                ('upload-dir-file', [f'--upload-tmp-dir={bad_upload_file}']),
                ('upload-dir-duplicate', [f'--upload-tmp-dir={upload_dir}', f'--upload-tmp-dir={upload_dir}']),
                ('upload-dir-quote', [f'--upload-tmp-dir={upload_dir}"bad']),
            ]:
                result = subprocess.run([str(worker), directory, 'index.php', '/index.php', directory, *extensions, *flags],
                    input=valid, capture_output=True, timeout=5, start_new_session=True)
                lines = result.stderr.splitlines()
                if result.returncode != 74 or result.stdout or len(lines) != 1 or not lines[0].startswith(b'PHP worker boundary failure at line '):
                    raise RuntimeError(f'{name}: invalid upload-tmp-dir rejection')
                results.append({'case': name, 'passed': True, 'exit': 74})
            (root / 'index.php').write_text("<?php " + profile_check +
                " header('Content-Type: application/json');"
                " $before = setlocale(LC_ALL, '0'); setlocale(LC_ALL, 'POSIX');"
                " echo json_encode(['locale'=>$before, 'upload_tmp_dir'=>ini_get('upload_tmp_dir'),"
                " 'session_save_path'=>ini_get('session.save_path'), 'allow_url_include'=>ini_get('allow_url_include')]);")
            result = subprocess.run([str(worker), directory, 'index.php', '/index.php', directory, *extensions, f'--upload-tmp-dir={upload_dir}'],
                input=valid * 2, capture_output=True, timeout=5, start_new_session=True)
            if result.returncode != 0 or result.stderr or not result.stdout.startswith(b'ZPW1RDY\0'):
                raise RuntimeError('upload-dir-and-locale-reset: unexpected exit/stderr')
            rem = result.stdout[8:]
            for idx in range(2):
                ml, bl = struct.unpack('!II', rem[8:16])
                info = json.loads(rem[16+ml:16+ml+bl])
                if (info['locale'] != 'C' or info['upload_tmp_dir'] != str(upload_dir)
                        or info['session_save_path'] != directory or info['allow_url_include'] not in ('', '0')):
                    raise RuntimeError(f'upload-dir-and-locale-reset[{idx}]: unexpected hardening state {info}')
                rem = rem[16+ml+bl:]
            if rem:
                raise RuntimeError('upload-dir-and-locale-reset: trailing bytes')
            results.append({'case': 'upload-dir-and-locale-reset', 'passed': True, 'exit': 0})
            multipart = (b'--zphprobe\r\nContent-Disposition: form-data; name="payload"; filename="abort.bin"\r\n'
                         b'Content-Type: application/octet-stream\r\n\r\nabort-test-bytes\r\n--zphprobe--\r\n')
            upload_fields = fields.copy()
            upload_fields[0] = b'POST'
            upload_fields[2] = b'multipart/form-data; boundary=zphprobe'
            upload_frame = frame(upload_fields, multipart)
            for name, script in [
                ('aborted-upload-overflow-cleans-temp', "echo str_repeat('x', 1048577);"),
                ('aborted-upload-bad-header-cleans-temp', "http_response_code(204); header('Content-Length: 1');"),
            ]:
                (root / 'index.php').write_text("<?php " + profile_check + " " + script)
                result = subprocess.run([str(worker), directory, 'index.php', '/index.php', directory, *extensions, f'--upload-tmp-dir={upload_dir}'],
                    input=upload_frame, capture_output=True, timeout=5, start_new_session=True)
                lines = result.stderr.splitlines()
                if result.returncode != 74 or result.stdout != b'ZPW1RDY\0' or len(lines) != 1 or not lines[0].startswith(b'PHP worker boundary failure at line '):
                    raise RuntimeError(f'{name}: unexpected abort outcome')
                leftovers = list(upload_dir.iterdir())
                if leftovers:
                    raise RuntimeError(f'{name}: orphaned upload temp files remained: {leftovers}')
                results.append({'case': name, 'passed': True, 'exit': 74})
        report = {"scope": "disposable native worker framing/lifecycle; no production qualification",
                  "worker": str(worker), "sha256": hashlib.sha256(worker.read_bytes()).hexdigest(),
                  "extensions": extensions,
                  "passed": True, "cases": results}
    except Exception as error:
        report = {"passed": False, "cases": results, "failure": str(error)}
        raise
    finally:
        with os.fdopen(fd, "w") as output:
            json.dump(report, output, indent=2)
            output.write("\n")
    print(f"{len(results)} native worker probes passed; evidence: {args.output}")


if __name__ == "__main__":
    main()
