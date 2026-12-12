#!/usr/bin/env python3
"""Qualify disposable PHP isolation with a transient systemd service and distinct existing UIDs.

Requires unprivileged invocation and passwordless sudo for narrowly scoped transient
service/chown/cleanup operations. No persistent accounts, installed units, production data or
public listeners are changed. Native artifacts and PHP library must be inspected.
"""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import pwd
import shutil
import socket
import struct
import subprocess
import tempfile
import time


def run(command, **kwargs):
    return subprocess.run(command, check=True, capture_output=True, text=True, timeout=30, **kwargs)


def frame():
    fields = [b'GET', b'/', b'', b'', b'php.test', b'http', b'HTTP/1.1', b'php.test', b'80', b'127.0.0.1', b'19000', b'127.0.0.1', b'']
    metadata = b''.join(struct.pack('!I', len(value)) + value for value in fields) + bytes(4)
    return b'ZPH2\x01\0\0\0' + struct.pack('!II', len(metadata), 0) + metadata + b'ZPH2\x03' + bytes(11)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['daemon', 'supervisor', 'worker', 'php-library', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--worker-uid', type=int, default=65534, help='existing unprivileged test identity; no per-UID limits are changed')
    parser.add_argument('--warm-spare', action='store_true', help='include the opt-in extra standby process in the same cgroup')
    parser.add_argument('--unauthorized-uid', type=int, default=100002)
    args = parser.parse_args()
    uid, gid = os.geteuid(), os.getegid()
    if uid == 0 or args.worker_uid in [0,uid] or args.unauthorized_uid in [0,uid,args.worker_uid]:
        parser.error('use an unprivileged frontend and two distinct unused non-root UIDs')
    pwd.getpwuid(args.worker_uid)  # systemd needs a resolvable stable identity for openat2.
    running = subprocess.run(['ps', '-u', str(args.worker_uid), '-o', 'pid='], capture_output=True, text=True, timeout=5)
    if running.stdout.strip():
        parser.error('test UID has existing processes; choose an idle dedicated identity')
    for candidate in [args.unauthorized_uid]:
        try:
            pwd.getpwuid(candidate)
        except KeyError:
            continue
        parser.error('test UIDs must not belong to existing accounts')
    artifacts = {name: getattr(args, name).resolve(strict=True) for name in ['daemon', 'supervisor', 'worker', 'php_library']}
    fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    report = {'passed': False, 'scope': 'disposable local identity/filesystem/network/cgroup qualification', 'frontend_uid': uid, 'warm_spare': args.warm_spare}
    base = Path(tempfile.mkdtemp(prefix='zubio-phpd-isolation-', dir='/var/tmp'))
    base.chmod(0o710)
    unit = 'zubio-phpd-isolation-' + base.name.rsplit('-', 1)[-1]
    endpoint = Path('/run') / (unit + '-sock') / 'php.sock'
    frontend = None
    service_started = False
    try:
        run(['sudo', '-n', 'true'])
        for name, source in artifacts.items():
            destination = base / ('lib/libphp.so' if name == 'php_library' else name)
            destination.parent.mkdir(exist_ok=True)
            shutil.copyfile(source, destination)
            destination.chmod(0o644 if name == 'php_library' else 0o755)
        for name in ['jail', 'app', 'frontend']:
            (base / name).mkdir()
        (base / 'jail').chmod(0o755)
        (base / 'app').chmod(0o777)
        (base / 'frontend').chmod(0o700)
        (base / 'lib').chmod(0o755)
        secret = base / 'daemon-secret'
        secret.write_text('publicly-readable synthetic host marker, deliberately outside jail')
        secret.chmod(0o644)
        readonly = base / 'app/readonly-probe'
        readonly.write_text('unchanged')
        php = r'''<?php
header('Content-Type: application/json');
$state='/tmp/zubio-state/requests';$n=(int)@file_get_contents($state)+1;file_put_contents($state,(string)$n);
$status=file_get_contents('/proc/self/status');preg_match('/^Uid:\s+(\d+)/m',$status,$uid);
$errno=0;$error='';$network=@stream_socket_client('tcp://127.0.0.1:9',$errno,$error,0.1);
$networkProbe="import socket\ntry:\n socket.socket(socket.AF_INET); print(0)\nexcept OSError as error: print(error.errno)";
$process=proc_open(['/usr/bin/python3','-c',$networkProbe],[['pipe','r'],['pipe','w'],['pipe','w']],$pipes);
fclose($pipes[0]);$socketErrno=(int)stream_get_contents($pipes[1]);fclose($pipes[1]);$probeError=substr(stream_get_contents($pipes[2]),0,160);fclose($pipes[2]);proc_close($process);
$result=['n'=>$n,'uid'=>(int)$uid[1],'host_visible'=>is_readable(HOST_MARKER),'app_write'=>@file_put_contents('/app/readonly-probe','changed')!==false,'state_private'=>((fileperms('/tmp/zubio-state')&0777)===0700),'network_open'=>$network!==false,'network_errno'=>$errno,'network_socket_errno'=>$socketErrno,'network_probe_error'=>$probeError,'network_namespace'=>readlink('/proc/self/ns/net'),'tmp_total'=>disk_total_space('/tmp'),'caps_empty'=>(bool)preg_match('/^CapEff:\s+0+$/m',$status),'no_new_privs'=>(bool)preg_match('/^NoNewPrivs:\s+1$/m',$status)];
if (isset($_GET['fill'])) {$file=fopen('/tmp/zubio-state/fill','w');$total=0;for($i=0;$i<144;$i++){ $written=@fwrite($file,str_repeat('x',65536));if(!$written)break;$total+=$written;}fclose($file);unlink('/tmp/zubio-state/fill');$result['tmp_written']=$total;}
echo json_encode($result,JSON_THROW_ON_ERROR);
'''.replace('HOST_MARKER', json.dumps(str(secret)))
        (base / 'app/index.php').write_text(php)
        (base / 'app/index.php').chmod(0o644)
        readonly.chmod(0o666)
        properties = [f'User={args.worker_uid}', f'Group={gid}', f'RuntimeDirectory={unit}-sock', 'RuntimeDirectoryMode=0710', 'UMask=0077', f'RootDirectory={base / "jail"}',
                      f'BindReadOnlyPaths=/usr /lib /lib64 {base / "supervisor"}:/supervisor {base / "worker"}:/worker {base / "lib"}:/php/lib {base / "app"}:/app',
                      f'BindPaths={endpoint.parent}:/socket', 'MountAPIVFS=yes', 'ProtectSystem=strict', 'ProtectHome=yes', 'PrivateDevices=yes',
                      'TemporaryFileSystem=/tmp:rw,nosuid,nodev,noexec,size=8M,mode=1777', 'ReadWritePaths=/socket /tmp',
                      'PrivateNetwork=yes', 'RestrictAddressFamilies=AF_UNIX', 'NoNewPrivileges=yes', 'CapabilityBoundingSet=', 'AmbientCapabilities=',
                      'ProtectKernelTunables=yes', 'ProtectKernelModules=yes', 'ProtectKernelLogs=yes', 'ProtectControlGroups=yes',
                      'ProtectProc=invisible', 'ProcSubset=pid', 'RestrictNamespaces=yes', 'RestrictSUIDSGID=no', 'LockPersonality=yes',
                      'SystemCallArchitectures=native', 'SystemCallFilter=@system-service', 'SystemCallFilter=~@mount @privileged',
                      'KillMode=control-group', 'TimeoutStopSec=10', 'MemoryAccounting=yes', 'MemoryHigh=256M', 'MemoryMax=384M', 'MemorySwapMax=0',
                      'TasksAccounting=yes', 'TasksMax=32', 'CPUAccounting=yes', 'CPUQuota=100%', 'LimitNOFILE=256', 'LimitCORE=0']
        command = ['sudo', '-n', 'systemd-run', '--quiet', '--collect', '--unit', unit]
        for prop in properties:
            command += ['--property', prop]
        command += ['/supervisor', '--socket', '/socket/php.sock', '--state-directory', '/tmp/zubio-state', '--create-state-directory',
                    '--frontend-uid', str(uid), '--worker', '/worker', '--document-root', '/app', '--script', 'index.php', '--workers', '2']
        if args.warm_spare:
            command.append('--warm-spare')
        run(command)
        service_started = True
        deadline = time.monotonic() + 10
        while not endpoint.exists():
            if time.monotonic() > deadline:
                raise RuntimeError('isolated companion startup failed')
            time.sleep(.02)
        with socket.socket(socket.AF_UNIX) as peer:
            peer.connect(str(endpoint))
            _, worker_uid, _ = struct.unpack('3i', peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        assert worker_uid == args.worker_uid
        report['worker_uid'] = worker_uid
        # A distinct UID with the shared socket group can connect, but must be rejected before parsing/PHP.
        outsider = "import socket,sys,json; s=socket.socket(socket.AF_UNIX);s.settimeout(2);s.connect(sys.argv[1]);\ntry:\n s.sendall(bytes.fromhex(sys.argv[2])); n=len(s.recv(16))\nexcept (ConnectionResetError,BrokenPipeError): n=0\nprint(json.dumps({'connected':True,'received':n}))"
        rejected = json.loads(run(['sudo', '-n', 'setpriv', f'--reuid={args.unauthorized_uid}', f'--regid={gid}', '--clear-groups', '/usr/bin/python3', '-c', outsider, str(endpoint), frame().hex()]).stdout)
        assert rejected == {'connected': True, 'received': 0}
        reserved = socket.socket(); reserved.bind(('127.0.0.1', 0)); port = reserved.getsockname()[1]
        config = base / 'frontend.conf'
        config.write_text(f'''schema 1
runtime {{
    directory {json.dumps(str(base / 'frontend'))}
}}
limits {{
    body_bytes 1048576
    progress_timeout_seconds 5
}}
listener test 127.0.0.1:{port}
upstream php phpd {{
    unix {json.dumps(str(endpoint))}
    pool {{
        reuse false
        idle_connections 0
        connections 2
        waiting_requests 0
    }}
}}
site php.test {{
    origin "http://php.test"
    limits {{
        body_bytes 1048576
    }}
    route / {{
        phpd php {{
            peer_uid {worker_uid}
        }}
    }}
}}
''')
        config.chmod(0o600)
        reserved.close()
        frontend = subprocess.Popen([str(base / 'daemon'), 'run', '--config', str(config)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 10
        while not (base / 'frontend/control.sock').exists():
            if frontend.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError('frontend startup failed')
            time.sleep(.02)
        def request(path):
            client = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
            try:
                client.request('GET', path, headers={'Host':'php.test'})
                response = client.getresponse()
                body = response.read(1048577)
                if response.status != 200:
                    raise RuntimeError(f'isolated PHP returned {response.status}')
                return json.loads(body)
            finally:
                client.close()
        first = request('/')
        report['first_request'] = first
        assert first['n'] == 1 and first['uid'] == worker_uid and first['state_private']
        assert not first['host_visible'] and not first['app_write'] and not first['network_open']
        assert first['network_socket_errno'] in [1,97] and first['network_namespace'] != os.readlink('/proc/self/ns/net')
        assert first['caps_empty'] and first['no_new_privs'] and first['tmp_total'] <= 8*1024*1024
        filled = request('/?fill=1')
        assert filled['n'] == 2 and 0 < filled['tmp_written'] < 9*1024*1024
        assert readonly.read_text() == 'unchanged'
        info = run(['sudo', '-n', 'systemctl', 'show', unit, '--property=ControlGroup,MemoryMax,MemoryHigh,MemorySwapMax,TasksMax,CPUQuotaPerSecUSec,MainPID']).stdout
        values = dict(line.split('=',1) for line in info.splitlines())
        assert values['MemoryMax'] == str(384*1024*1024) and values['MemorySwapMax'] == '0' and values['TasksMax'] == '32'
        cgroup = Path('/sys/fs/cgroup') / values['ControlGroup'].lstrip('/')
        assert (cgroup / 'memory.max').read_text().strip() == str(384*1024*1024)
        assert (cgroup / 'memory.high').read_text().strip() == str(256*1024*1024)
        assert (cgroup / 'memory.swap.max').read_text().strip() == '0'
        assert (cgroup / 'pids.max').read_text().strip() == '32'
        quota, period = (cgroup / 'cpu.max').read_text().split()
        assert quota == period
        report['cgroup_samples'] = {name: int((cgroup / name).read_text().strip())
                                   for name in ['memory.current', 'memory.peak', 'pids.current', 'pids.peak'] if (cgroup / name).exists()}
        report.update(passed=True, peer_rejection=rejected, first_request=first, tmp_written=filled['tmp_written'], resource_properties=values,
                      artifact_sha256={name:hashlib.sha256(path.read_bytes()).hexdigest() for name,path in artifacts.items()})
    except Exception as error:
        report['failure'] = type(error).__name__ + ': ' + str(error)
        raise
    finally:
        if frontend is not None:
            frontend.terminate()
            try: frontend.wait(timeout=5)
            except subprocess.TimeoutExpired: frontend.kill(); frontend.wait(timeout=5)
        try:
            if service_started:
                subprocess.run(['sudo','-n','systemctl','stop',unit],capture_output=True,timeout=20)
                state = subprocess.run(['sudo','-n','systemctl','show',unit,'--property=ActiveState','--value'],capture_output=True,text=True,timeout=10)
                if state.stdout.strip() in ['active','activating','deactivating','reloading']:
                    raise RuntimeError('transient service still active; retain fixture mounts for recovery')
            # Never recurse into a jail until the owning unit has stopped/unmounted its binds.
            subprocess.run(['sudo','-n','/usr/bin/python3','-c',"import pathlib,shutil,sys;p=pathlib.Path(sys.argv[1]);assert p.parent==pathlib.Path('/var/tmp') and p.name.startswith('zubio-phpd-isolation-');shutil.rmtree(p)",str(base)],check=True,capture_output=True,timeout=20)
            report['cleanup_complete'] = True
        except Exception as cleanup_error:
            report.update(passed=False, cleanup_complete=False, retained_fixture=str(base), cleanup_failure=str(cleanup_error))
            raise
        finally:
            report['transient_unit'] = unit
            with os.fdopen(fd,'w') as output: json.dump(report,output,indent=2); output.write('\n')
    print('isolated native PHP passed: distinct UIDs, rejected peer, read-only app, hidden host, denied network, bounded tmpfs and cgroup limits')


if __name__ == '__main__':
    main()
