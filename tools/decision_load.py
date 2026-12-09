"""Compare two local Bouncer binaries against identical synthetic LAPI responses.

Run with Python 3 and psutil. No external CrowdSec or Zoraxy is used.
"""
import argparse
import http.client
import json
import queue
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import urllib.parse
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import psutil

STEADY_IP = '192.0.2.6'
DELTA_IP = '198.51.100.1'
FULL_IP = '198.51.100.2'
MIB = 1024 * 1024


def decision(decision_id, value, scope='Ip'):
    return {'id': decision_id, 'value': value, 'scope': scope, 'type': 'ban',
            'duration': '4h', 'origin': 'lists', 'scenario': 'load-fixture'}


def encoded(value):
    return json.dumps(value, separators=(',', ':')).encode()


def write_fixture(file, count):
    with file.open('wb') as out:
        out.write(b'{"new":[')
        for i in range(count - 2):
            value = f'10.{i >> 16}.{(i >> 8) & 255}.{i & 255}'
            out.write(encoded(decision(i + 1, value)) + b',')
        out.write(encoded(decision(count - 1, '2001:db8::1')) + b',')
        out.write(encoded(decision(count, '192.0.2.0/24', 'Range')))


def sniff(conn, ip):
    conn.request('POST', '/d_sniff/', encoded({'client_ip': ip, 'hostname': 'load.fixture'}))
    response = conn.getresponse()
    response.read()
    return response.status


def p99(samples):
    values = sorted(samples)
    return round(values[min(len(values) - 1, int(len(values) * .99))], 3)


def measure(binary, count, fixture):
    pulls = queue.Queue()
    pending = queue.Queue()
    full_count = 0
    initial_marker = encoded(decision(count + 1, FULL_IP))
    batch = encoded({'new': [decision(count + 2, DELTA_IP)],
                     'deleted': [{'id': i + 1} for i in range(1000)]})
    samples = {'steady': [], 'full': []}
    memory = {'steady': [], 'startup': [], 'full': []}
    wrong_results = []
    probe_errors = []
    phase = 'startup'
    done = threading.Event()

    class LAPI(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            nonlocal full_count, phase
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            body_file = None
            code = 200
            if query.get('startup') == ['true']:
                full_count += 1
                if full_count > 1:
                    phase = 'full'
                pulls.put(('full', time.perf_counter(), cpu_seconds()))
                # Keep the base fixture byte-identical. Expose the replacement
                # with one previously unseen marker at the end of its array.
                body = (b',' + initial_marker if full_count > 1 else b'') + b'],"deleted":[]}'
                body_file = fixture
            else:
                try:
                    task = pending.get_nowait()
                except queue.Empty:
                    task = None
                if task == 'delta':
                    pulls.put(('delta', time.perf_counter(), cpu_seconds()))
                    body = batch
                elif task == 'recover':
                    code, body = 503, b''
                else:
                    body = b'{"new":[],"deleted":[]}'
            self.send_response(code)
            self.send_header('Content-Length', str(len(body) + (body_file.stat().st_size if body_file else 0)))
            self.end_headers()
            if body_file:
                with body_file.open('rb') as data:
                    shutil.copyfileobj(data, self.wfile, length=MIB)
            self.wfile.write(body)

    def cpu_seconds():
        cpu = proc.cpu_times()
        return cpu.user + cpu.system

    def wait_for_sync(mode, ip, code):
        actual_mode, started, cpu_before = pulls.get(timeout=30)
        assert actual_mode == mode, (mode, actual_mode)
        with closing(http.client.HTTPConnection('127.0.0.1', port, timeout=5)) as conn:
            while time.perf_counter() - started < 20:
                try:
                    if sniff(conn, ip) == code:
                        return round((time.perf_counter() - started) * 1000, 2), round(cpu_seconds() - cpu_before, 3)
                except ConnectionError:
                    conn.close()
                time.sleep(0.002)
        raise TimeoutError(f'{mode} did not reach marker at {ip}')

    def probe():
        try:
            with closing(http.client.HTTPConnection('127.0.0.1', port, timeout=5)) as conn:
                while not done.is_set():
                    current = phase
                    if current in samples:
                        started = time.perf_counter()
                        code = sniff(conn, STEADY_IP)
                        samples[current].append((time.perf_counter() - started) * 1000)
                        if code != 200:
                            wrong_results.append((current, code))
                    memory[current].append(proc.memory_info().rss / MIB)
                    done.wait(.005)
        except (OSError, http.client.HTTPException, psutil.Error) as error:
            probe_errors.append(error)

    with tempfile.TemporaryDirectory(prefix='bouncer-load-') as folder, ThreadingHTTPServer(('127.0.0.1', 0), LAPI) as lapi:
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        Path(folder, 'config.yaml').write_text(
            f'api_key: benchmark-fixture\nagent_url: http://127.0.0.1:{lapi.server_port}\n'
            'stream_update_frequency: 250ms\nlog_level: error\n', encoding='utf-8')
        process = subprocess.Popen([str(binary), '-configure=' + json.dumps({'port': port})],
                                   cwd=folder, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        proc = psutil.Process(process.pid)
        lapi_worker = threading.Thread(target=lapi.serve_forever, daemon=True)
        sampler = threading.Thread(target=probe, daemon=True)
        lapi_worker.start()
        sampler.start()
        try:
            startup_ms, startup_cpu = wait_for_sync('full', STEADY_IP, 200)
            phase = 'steady'
            cpu_before = cpu_seconds()
            time.sleep(2)
            steady_cpu = round(cpu_seconds() - cpu_before, 3)
            steady_rss = memory['steady'][-1]
            pending.put('delta')
            delta_ms, delta_cpu = wait_for_sync('delta', DELTA_IP, 200)
            with closing(http.client.HTTPConnection('127.0.0.1', port, timeout=5)) as conn:
                assert sniff(conn, '10.0.0.0') == 501, 'delta deletion did not apply'
            pending.put('recover')
            full_ms, full_cpu = wait_for_sync('full', FULL_IP, 200)
            done.set()
            sampler.join(timeout=6)
            assert not probe_errors, probe_errors
            assert not wrong_results, wrong_results[:3]
            return {'decisions': count, 'startup_ms': startup_ms, 'startup_cpu_s': startup_cpu,
                    'delta_ms': delta_ms, 'delta_cpu_s': delta_cpu, 'full_ms': full_ms, 'full_cpu_s': full_cpu,
                    'steady_2s_cpu_s': steady_cpu, 'steady_rss_mib': round(steady_rss, 1),
                    'full_peak_rss_mib': round(max(memory['full']), 1),
                    'steady_p99_ms': p99(samples['steady']), 'full_p99_ms': p99(samples['full']),
                    'steady_samples': len(samples['steady']), 'full_samples': len(samples['full'])}
        finally:
            done.set()
            sampler.join(timeout=6)
            process.terminate()
            process.wait(timeout=5)
            lapi.shutdown()
            lapi_worker.join(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binaries', type=Path, nargs='+')
    parser.add_argument('--sizes', type=int, nargs='+', default=[600_000, 1_000_000])
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='lapi-load-') as folder:
        for count in args.sizes:
            fixture = Path(folder, 'decisions.json')
            write_fixture(fixture, count)
            for binary in args.binaries:
                result = measure(binary.resolve(), count, fixture)
                print(json.dumps({'binary': binary.name, **result}), flush=True)


if __name__ == '__main__':
    main()
