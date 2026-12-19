#!/usr/bin/env python3
"""Compare inspected PHP 8.5 companion/FPM artifacts on disposable local fixtures.

Uses the same synthetic app, HTTP/1 keepalive client, Unix transport, worker count,
request recycling and fully buffered frontend policy. No live services are touched.
Not a framework, production sandbox, capacity or release qualification.
"""
import argparse
import concurrent.futures
import contextlib
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import platform
import resource
import signal
import socket
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / 'tests/fixtures/php_backends/index.php'
MAX_RESPONSE = 1048576


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def exchange(connection, case, method='GET', body=None, headers=None):
    request_headers = {'Host': 'php.test', **(headers or {})}
    connection.request(method, '/index.php?case=' + case, body, request_headers)
    response = connection.getresponse()
    data = response.read(MAX_RESPONSE + 1)
    require(len(data) <= MAX_RESPONSE, 'response exceeded comparison limit')
    return response.status, response.getheaders(), data


def header_values(response, name):
    return [value for key, value in response[1] if key.lower() == name.lower()]


def decoded(response, status=200):
    require(response[0] == status, f'unexpected status {response[0]}, wanted {status}')
    return json.loads(response[2])


def corpus(port):
    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
    results = {}
    try:
        results['profile'] = decoded(exchange(connection, 'profile'))
        results['inspect'] = decoded(exchange(connection, 'inspect&x=a%2Bb&nested[k]=value', headers={
            'X-Note': 'fixture-note', 'Proxy': 'http://untrusted.invalid',
            'Authorization': 'Basic Zml4dHVyZTpwYXNz', 'Cookie': 'fixture=one%20two'}))
        server = results['inspect']['server']
        require(server['HTTP_PROXY'] is None and server['HTTP_X_NOTE'] == 'fixture-note', 'header filtering failed')
        require(results['inspect']['headers']['Host'] == 'php.test' and results['inspect']['headers']['Proxy'] is None
            and results['inspect']['headers_alias'], 'header API snapshot or alias failed')
        require(server['PHP_AUTH_USER'] == 'fixture' and server['PHP_AUTH_PW'] == 'pass', 'basic auth metadata differs')
        form = b'name=Jane+Doe&value=%25&items%5B%5D=one&items%5B%5D=two'
        results['form'] = decoded(exchange(connection, 'inspect', 'POST', form,
            {'Content-Type': 'application/x-www-form-urlencoded'}))
        require(results['form']['post']['items'] == ['one', 'two'], 'form parsing failed')
        data = b'{"message":"synthetic","n":42}'
        results['json'] = decoded(exchange(connection, 'inspect', 'POST', data,
            {'Content-Type': 'application/json'}))
        require(results['json']['raw'] == data.hex(), 'raw JSON bytes changed')
        binary = bytes(range(256)) * 256
        multipart = (b'--zubio_compare\r\nContent-Disposition: form-data; name="label"\r\n\r\nfixture\r\n'
            b'--zubio_compare\r\nContent-Disposition: form-data; name="document"; filename="fixture.bin"\r\n'
            b'Content-Type: application/octet-stream\r\n\r\n' + binary + b'\r\n--zubio_compare--\r\n')
        results['upload'] = decoded(exchange(connection, 'upload', 'POST', multipart,
            {'Content-Type': 'multipart/form-data; boundary=zubio_compare'}))
        require(results['upload'] == {'error': 0, 'size': len(binary), 'name': 'fixture.bin',
            'uploaded': True, 'sha256': hashlib.sha256(binary).hexdigest(), 'label': 'fixture'}, 'upload mismatch')
        first = exchange(connection, 'session')
        require(decoded(first) == {'visits': 1}, 'new session failed')
        cookie = next(value.split(';', 1)[0] for value in header_values(first, 'set-cookie') if value.startswith('PHPSESSID='))
        require(decoded(exchange(connection, 'session', headers={'Cookie': cookie})) == {'visits': 2}, 'session persistence failed')
        results['session'] = {'visits': [1, 2]}
        cookies = exchange(connection, 'cookies')
        require(decoded(cookies) == {'ok': True}, 'cookie response failed')
        results['cookies'] = header_values(cookies, 'set-cookie')
        require(len(results['cookies']) == 2, 'duplicate cookies lost')
        redirect = exchange(connection, 'redirect')
        require(redirect[0] == 303 and not redirect[2], 'redirect failed')
        results['redirect'] = header_values(redirect, 'location')
        require(results['redirect'] == ['/next?x=1'], 'redirect location changed')
        empty = exchange(connection, 'empty')
        require(empty[0] == 204 and empty[2] == b'', '204 body semantics failed')
        head = exchange(connection, 'head', 'HEAD')
        require(head[0] == 200 and head[2] == b'' and header_values(head, 'content-length') == ['7'], 'HEAD semantics failed')
        results['bodyless'] = True
        baseline = decoded(exchange(connection, 'clean'))
        for _ in range(4):
            decoded(exchange(connection, 'mutate'))
            clean = exchange(connection, 'clean')
            value = decoded(clean)
            require(value == baseline and not header_values(clean, 'x-corpus-leak'), 'request state leaked')
        results['request_reset'] = baseline
        failure = exchange(connection, 'failure')
        require(failure[0] == 500 and b'synthetic failure' not in failure[2], 'failure details exposed or status changed')
        require(decoded(exchange(connection, 'clean')) == baseline, 'worker did not recover after PHP exception')
        results['failure_recovery'] = True
        for case in ['trivial', 'compute']:
            response = exchange(connection, case)
            require(response[0] == 200, 'workload failed')
            results[case] = response[2].hex()
        return results
    finally:
        connection.close()


def compare(left, right):
    # SAPI-specific functions are reported explicitly; all compared output must agree.
    differences = {key: {'phpd': left[key], 'fpm': right[key]}
        for key in left if key != 'profile' and left[key] != right[key]}
    lp, rp = left['profile'], right['profile']
    require(lp['sapi'] == 'zubio' and rp['sapi'] == 'fpm-fcgi', 'unexpected PHP SAPI')
    # FPM registers its own cgi-fcgi SAPI module, not an additional PHP extension.
    require(sorted(lp['modules']) == sorted(value for value in rp['modules'] if value != 'cgi-fcgi'),
        'PHP profiles differ: modules; refusing a performance comparison')
    for key in ['version', 'zend', 'ini', 'opcache']:
        require(lp[key] == rp[key], f'PHP profiles differ: {key}; refusing a performance comparison')
    return differences


def process_tree(pid):
    records = {}
    pending = [pid]
    while pending:
        current = pending.pop()
        try:
            proc = Path('/proc') / str(current)
            fields = (proc / 'stat').read_text().rsplit(')', 1)[1].split()
            # Waited child CPU remains charged when a worker recycles.
            cpu = sum(int(fields[i]) for i in [11, 12, 13, 14]) / os.sysconf('SC_CLK_TCK')
            status = dict(line.split(':', 1) for line in (proc / 'status').read_text().splitlines())
            try:
                pss = next(int(line.split()[1]) for line in (proc / 'smaps_rollup').read_text().splitlines()
                           if line.startswith('Pss:'))
            except PermissionError:
                pss = None
            records[current] = {'cpu_seconds': cpu, 'rss_kib': int(status['VmRSS'].split()[0]),
                'pss_kib': pss,
                'fds': len(list((proc / 'fd').iterdir()))}
            for task in (proc / 'task').iterdir():
                pending.extend(int(value) for value in (task / 'children').read_text().split())
        except (FileNotFoundError, ProcessLookupError):
            continue
    return {'cpu_seconds': sum(r['cpu_seconds'] for r in records.values()),
        'rss_sum_kib': sum(r['rss_kib'] for r in records.values()),
        'pss_sum_kib': sum(r['pss_kib'] for r in records.values()) if all(r['pss_kib'] is not None for r in records.values()) else None,
        'fds': sum(r['fds'] for r in records.values()), 'processes': len(records), 'pids': sorted(records)}


def verify_php_library(supervisor, library):
    workers = []
    for pid in process_tree(supervisor.pid)['pids']:
        if pid == supervisor.pid:
            continue
        paths = [line.split(maxsplit=5)[-1].strip() for line in
            (Path('/proc') / str(pid) / 'maps').read_text().splitlines() if 'libphp.so' in line]
        require(paths and all(os.path.samefile(path, library) for path in paths),
            'worker did not map the selected PHP library')
        workers.append(pid)
    require(workers, 'no live native PHP worker found')
    return workers


def workload(port, case, count, expected):
    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
    times = []
    try:
        for _ in range(count):
            start = time.perf_counter()
            response = exchange(connection, case)
            require(response[0] == 200 and response[2] == expected, 'benchmark output mismatch or rejection')
            times.append((time.perf_counter() - start) * 1000)
    finally:
        connection.close()
    return times


def measure(port, case, count, concurrency, expected, frontend, backend):
    before = {'frontend': process_tree(frontend.pid), 'backend': process_tree(backend.pid)}
    client_before = resource.getrusage(resource.RUSAGE_SELF)
    start = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = [pool.submit(workload, port, case, count // concurrency + (i < count % concurrency), expected)
            for i in range(concurrency)]
        times = sorted(value for future in futures for value in future.result())
    duration = time.perf_counter() - start
    client_after = resource.getrusage(resource.RUSAGE_SELF)
    after = {'frontend': process_tree(frontend.pid), 'backend': process_tree(backend.pid)}
    require(len(times) == count, 'incomplete benchmark')
    require(frontend.poll() is None and backend.poll() is None, 'fixture process exited')
    require(all(after[key]['cpu_seconds'] >= before[key]['cpu_seconds'] for key in before),
        'worker exit/reap race made CPU accounting incomplete; discard sample')
    return {'requests': count, 'concurrency': concurrency, 'elapsed_seconds': duration,
        'requests_per_second': count / duration,
        'latency_ms': {name: times[max(0, math.ceil(count * fraction) - 1)]
            for name, fraction in [('p50', .5), ('p95', .95), ('p99', .99)]},
        'resources_before': before, 'resources_after': after,
        'cpu_seconds': {key: after[key]['cpu_seconds'] - before[key]['cpu_seconds'] for key in before},
        'client_cpu_seconds': (client_after.ru_utime + client_after.ru_stime - client_before.ru_utime - client_before.ru_stime),
        'validated': count, 'rejected': 0, 'partial': 0}


@contextlib.contextmanager
def child(command, log):
    with log.open('xb') as stream:
        process = subprocess.Popen([str(value) for value in command], stdout=stream,
            stderr=subprocess.STDOUT, start_new_session=True)
        try:
            yield process
        finally:
            # Even if the parent exited, retire remaining members of its fixture group.
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=5)


def wait_ready(process, connect, label):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        require(process.poll() is None, label + ' exited; inspect private fixture logs')
        try:
            connect()
            return
        except (OSError, http.client.HTTPException):
            time.sleep(.02)
    raise TimeoutError(label + ' startup deadline')


def unix_ready(path):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(.2)
        sock.connect(str(path))


def warm_workers(port, count):
    def request():
        connection = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
        try:
            return decoded(exchange(connection, 'warm'))['pid']
        finally:
            connection.close()
    with concurrent.futures.ThreadPoolExecutor(max_workers=count) as pool:
        pids = list(pool.map(lambda _: request(), range(count)))
    require(len(set(pids)) == count, 'warmup did not exercise every PHP worker')
    return pids


def frontend_config(base, root, socket_path, kind, port, workers):
    handler = (
        "        phpd php {\n            authorization true\n        }"
        if kind == 'phpd'
        else f"""        fastcgi php {{
            script {json.dumps(str(root / 'index.php'))}
            script_name "/index.php"
            document_root {json.dumps(str(root))}
            authorization true
            request_buffering true
            response_buffering {{
                memory_bytes 1048576
                max_bytes 1048576
                timeout_seconds 10
            }}
        }}"""
    )
    return f"""schema 1
runtime {{
    directory {json.dumps(str(base / 'runtime'))}
    frontend_workers 1
}}
limits {{
    buffered_bytes 33554432
    body_bytes 1048576
    progress_timeout_seconds 10
    shutdown_timeout_seconds 1
}}
logging {{
    access false
}}
listener local 127.0.0.1:{port}
upstream php {kind if kind == 'phpd' else 'fastcgi'} {{
    unix {json.dumps(str(socket_path))}
    pool {{
        connections {workers}
        waiting_requests 0
        reuse false
        idle_connections 0
        connect_timeout_seconds 1
    }}
}}
site php.test {{
    origin "http://php.test"
    route / {{
{handler}
    }}
}}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['daemon', 'supervisor', 'worker', 'php-library', 'fpm', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--requests', type=int, default=512)
    parser.add_argument('--rounds', type=int, default=3)
    parser.add_argument('--workers', type=int, default=2)
    parser.add_argument('--warm-spare', action='store_true',
                        help='opt into one extra companion process, with unchanged execution concurrency')
    parser.add_argument('--max-requests', type=int, default=100,
                        help='same recycling interval for both backends; does not change service defaults')
    parser.add_argument('--concurrency', nargs='+', type=int, default=[1, 2])
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error('run as an unprivileged user')
    if not (1 <= args.workers <= 4 and 1 <= args.max_requests <= 10000 and 1 <= args.rounds <= 5 and 16 <= args.requests <= 16384
            and len(args.concurrency) <= 4 and all(1 <= n <= args.workers for n in args.concurrency)):
        parser.error('bounded workload required; concurrency must not exceed PHP workers')
    artifacts = {name: getattr(args, name).resolve(strict=True) for name in ['daemon', 'supervisor', 'worker', 'php_library', 'fpm']}
    with open(args.output, 'x', opener=lambda path, flags: os.open(path, flags, 0o600)) as evidence:
        report = {'passed': False, 'scope': 'local synthetic PHP behavior and HTTP/1 microbenchmark; no production qualification',
            'host': platform.platform(), 'artifacts': {key: {'path': str(value), 'sha256': hashlib.sha256(value.read_bytes()).hexdigest()}
                for key, value in artifacts.items()}, 'app_sha256': hashlib.sha256(APP.read_bytes()).hexdigest(),
            'policy': {'workers': args.workers, 'max_requests': args.max_requests, 'frontend_workers': 1,
                'warm_spare': args.warm_spare, 'extra_companion_process_budget': int(args.warm_spare),
                'transport': 'unix', 'request_response_buffered': True,
                'same_uid': True, 'sandbox': False},
            'measurement_limits': ['Includes Python/client/runtime costs; no capacity or real framework claim.',
                'RSS double-counts shared pages; summed proportional PSS is included when readable. Both are sampled before/after only.',
                'CPU uses Linux ticks, including reaped children; short samples have coarse resolution.',
                'No TLS, HTTP/2, production extensions, database or isolated service profile.'],
            'rows': []}
        # Keep private logs/configs on failure; remove only after successful cleanup.
        base = Path(tempfile.mkdtemp(prefix='zubio-php-compare-'))
        report['fixture_directory'] = str(base)
        try:
            with contextlib.ExitStack() as stack:
                processes, ports = {}, {}
                for kind in ['phpd', 'fpm']:
                    directory = base / kind
                    directory.mkdir(mode=0o700)
                    for name in ['app', 'runtime', 'state']:
                        (directory / name).mkdir(mode=0o700)
                    (directory / 'app/index.php').write_bytes(APP.read_bytes())
                    endpoint = directory / 'php.sock'
                    if kind == 'phpd':
                        command = [artifacts['supervisor'], '--socket', endpoint, '--worker', artifacts['worker'],
                            '--document-root', directory / 'app', '--script', 'index.php',
                            '--state-directory', directory / 'state', '--workers', str(args.workers), '--max-requests', str(args.max_requests)]
                        if args.warm_spare:
                            command.append('--warm-spare')
                    else:
                        config = directory / 'fpm.conf'
                        config.write_text(f"""[global]
daemonize=no
error_log={directory}/fpm.log
[fixture]
listen={endpoint}
listen.mode=0600
pm=static
pm.max_children={args.workers}
pm.max_requests={args.max_requests}
clear_env=yes
catch_workers_output=yes
security.limit_extensions=.php
request_terminate_timeout=10s
chdir={directory}/app
""" + ''.join(f'php_admin_value[{key}]={value}\n' for key, value in {
                            'memory_limit': '128M', 'post_max_size': '1M', 'upload_max_filesize': '1M',
                            'max_execution_time': '0', 'output_buffering': '0', 'variables_order': 'GPCS',
                            'expose_php': '0', 'register_argc_argv': '0', 'display_errors': '0', 'log_errors': '0',
                            'allow_url_include': '0', 'opcache.jit': 'disable', 'opcache.jit_buffer_size': '0',
                            'session.save_path': str(directory / 'state'), 'upload_tmp_dir': str(directory / 'state'),
                            'cgi.fix_pathinfo': '0'}.items()))
                        command = [artifacts['fpm'], '-n', '-F', '-y', config]
                    backend = stack.enter_context(child(command, directory / 'backend.log'))
                    wait_ready(backend, lambda: unix_ready(endpoint), kind)
                    with socket.socket() as reserved:
                        reserved.bind(('127.0.0.1', 0))
                        port = reserved.getsockname()[1]
                    config = directory / 'zubio.conf'
                    config.write_text(frontend_config(directory, directory / 'app', endpoint, kind, port, args.workers))
                    frontend = stack.enter_context(child([artifacts['daemon'], 'run', '--config', config], directory / 'frontend.log'))
                    wait_ready(frontend, lambda: unix_ready(directory / 'runtime/control.sock'), 'frontend ' + kind)
                    ports[kind] = port
                    processes[kind] = (frontend, backend)
                report['corpus'] = {}
                for kind in ports:
                    report['corpus'][kind] = corpus(ports[kind])
                report['warm_worker_pids'] = {kind: warm_workers(ports[kind], args.workers) for kind in ports}
                report['native_library_verified_pids'] = verify_php_library(processes['phpd'][1], artifacts['php_library'])
                report['differences'] = compare(report['corpus']['phpd'], report['corpus']['fpm'])
                require(not report['differences'], 'application behavior differs; refusing performance comparison')
                report['policy']['opcache'] = report['corpus']['phpd']['profile']['opcache']
                report['measurement_limits'].append('OPcache is shared by FPM children; separately started companion workers have independent caches.')
                for round_number in range(args.rounds):
                    order = ['phpd', 'fpm'] if round_number % 2 == 0 else ['fpm', 'phpd']
                    for case in ['trivial', 'compute']:
                        for concurrency in args.concurrency:
                            for kind in order:
                                expected = bytes.fromhex(report['corpus'][kind][case])
                                workload(ports[kind], case, 16, expected)
                                row = measure(ports[kind], case, args.requests, concurrency, expected, *processes[kind])
                                row.update({'round': round_number + 1, 'backend': kind, 'case': case})
                                report['rows'].append(row)
            report['cleanup_complete'] = True
            import shutil
            shutil.rmtree(base)
            report['passed'] = True
        except Exception as error:
            report['error'] = str(error)
            raise
        finally:
            json.dump(report, evidence, indent=2)
            evidence.write('\n')
    print(json.dumps({'passed': True, 'rows': len(report['rows']), 'output': str(args.output)}))


if __name__ == '__main__':
    main()
