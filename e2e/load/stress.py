"""stress.py <test> <server build> <sealed|plain|mixed> <devices> [...]; before = this branch's server, after = with the
patches; plain = clients without sealing, sealed = with it, mixed = every other device.
scale  <build> <mode> <n> <ramp> <secs>              n devices registering every 15 s (also for LOSS / DELAY)
storm  <build> <mode> <n> <ramp>                     the server restarts under n registered devices
swap   <build> <mode> <n> <ramp> <other build>       it restarts as the other build
flood  <build> <mode> <n> <kind> <pps> <secs>        a flood while n devices register
outage <build> <mode> <n> <ramp> <secs>              nothing gets through for that long, the server stays up
soak   <build> <mode> <n> <secs> <interval>          for hours, with CHURN
CLIENT=old|new picks the client's half (default: old for the build "old"); PROBE=<calls a second>, see sealload.
capacity <build> <mode> <n> <step secs> <ms,ms,...>   the same devices register faster and faster
PIN=0-1:2-3 keeps the server on cores 0-1 and the load on 2-3. RMEM=<bytes> asks for a larger receive buffer. Processor time and memory are read from /proc every 5 s."""
import os, re, shutil, signal, subprocess, sys, threading, time
W = os.environ['W']; T = sys.argv[1]; BUILD, MODE, N = sys.argv[2], sys.argv[3], int(sys.argv[4])
RUN = '/tmp/srv'; LOG = '/tmp/hbbs.log'; ADDR = '127.0.0.1:21116'; HZ = os.sysconf('SC_CLK_TCK')
shutil.rmtree(RUN, ignore_errors=True); os.makedirs(RUN); open(LOG, 'w').close()
P = (os.environ.get('PIN') or '').split(':'); PIN = {'srv': ['taskset', '-c', P[0]], 'load': ['taskset', '-c', P[1]]} if len(P) == 2 else {'srv': [], 'load': []}
TOOL = W + '/sealload-' + (os.environ.get('CLIENT') or ('old' if BUILD == 'old' else 'new')); os.environ['DEVICES'] = str(N)
srv = None; ended = None; samples = []; others = []; loads = []; stop = False
def start():
    global srv
    args = PIN['srv'] + [W + '/hbbs-' + BUILD, '-r', '127.0.0.1:21117'] + (['-M', os.environ['RMEM']] if os.environ.get('RMEM') else [])
    # KEY is for the load tool: the server would take it for its -k, a public key only, and run without sealing.
    srv = subprocess.Popen(args, cwd=RUN, env={k: v for k, v in os.environ.items() if k != 'KEY'}, stdout=open(LOG, 'a'), stderr=subprocess.STDOUT)
def cpu(pid):
    f = open('/proc/%d/stat' % pid).read().rsplit(')', 1)[1].split()
    return (int(f[11]) + int(f[12])) / HZ
def busy():
    f = [int(x) for x in open('/proc/stat').readline().split()[1:]]; return (sum(f[:8]) - f[3] - f[4]) / HZ
def loadcpu():
    t = 0
    for d in os.listdir('/proc'):
        if d.isdigit():
            try:
                if open('/proc/%s/comm' % d).read().strip().startswith('sealload'): t += cpu(int(d))
            except OSError: pass
    return t
def sample():
    last = lb = None
    global ended
    while not stop:
        if srv.poll() not in (None, -9) and not ended: ended = (time.time(), srv.returncode)
        try:
            pid = srv.pid; c = cpu(pid); nb = (busy(), loadcpu(), c, time.time())
            if lb and nb[1] >= lb[1] and nb[2] >= lb[2]: others.append(((nb[0] - lb[0]) - (nb[1] - lb[1]) - (nb[2] - lb[2])) / (nb[3] - lb[3]) * 100)
            if lb and nb[1] >= lb[1]: loads.append((nb[1] - lb[1]) / (nb[3] - lb[3]) * 100)
            lb = nb
            rss = int(re.search(r'VmRSS:\s+(\d+)', open('/proc/%d/status' % pid).read()).group(1)) / 1024
            if last and last[0] == pid: samples.append((time.time(), (c - last[1]) / (time.time() - last[2]) * 100, rss))
            last = (pid, c, time.time())
        except Exception: last = None
        time.sleep(5)
def drops():
    for line in open('/proc/net/snmp'):
        if line.startswith('Udp:') and line.split()[1].isdigit(): return int(line.split()[5])
def key():
    for _ in range(100):
        try:
            k = open(RUN + '/id_ed25519.pub').read().strip()
            if k: return k
        except OSError: pass
        time.sleep(.2)
    sys.exit('the server made no key: ' + open(LOG, errors='replace').read()[-800:])
def load(secs, ramp, every=15): return subprocess.Popen(PIN['load'] + [TOOL, ADDR, CK, str(N), str(int(secs)), str(ramp), '1', str(every)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
def done(p):
    out = p.stdout.read().splitlines(); p.wait()
    odd = [l for l in out if not re.match(r' *\d+s online|SUMMARY|TIMES', l)]
    if odd or p.returncode: print('LOAD TOOL: exit %s, %d other lines, first: %s' % (p.returncode, len(odd), odd[:2]))
    return [l for l in out if re.match(r' *\d+s online', l)], [l for l in out if re.match('SUMMARY|TIMES', l)]
start(); K = os.environ['KEY'] = key(); time.sleep(3); threading.Thread(target=sample, daemon=True).start()
CK = {'sealed': K, 'mixed': '~' + K}.get(MODE, '-')
d0 = drops(); print('== %s%s' % (' '.join(sys.argv[1:]), ''.join(' %s=%s' % (k, os.environ[k]) for k in ('LOSS', 'DELAY', 'CHURN', 'RMEM', 'PIN', 'CLIENT', 'PROBE') if os.environ.get(k))), flush=True)
if T == 'scale':
    lines, end = done(load(sys.argv[6], sys.argv[5])); lines = lines[::4]
elif T in ('storm', 'swap'):
    ramp = float(sys.argv[5]); p = load(ramp + (420 if T == 'swap' else 300), ramp); time.sleep(ramp + 60)
    srv.send_signal(signal.SIGKILL); srv.wait(); time.sleep(1)
    if T == 'swap': BUILD = sys.argv[6]
    start(); t = ramp + 61; lines, end = done(p)
    print('server killed, started again as "%s" at about %d s' % (BUILD, t))
    lines = [l for l in lines if float(l.split('s')[0]) >= t - 8]; lines = lines[:14] + lines[14::6]
elif T == 'outage':
    ramp, secs = float(sys.argv[5]), float(sys.argv[6]); os.environ['OUTAGE'] = '%g,%g' % (ramp + 60, secs)
    lines, end = done(load(ramp + 60 + secs + 120, ramp)); print('nothing got through from %g s to %g s' % (ramp + 60, ramp + 60 + secs))
    lines = [l for l in lines if float(l.split('s')[0]) >= ramp + 50]
elif T == 'flood':
    kind, pps, secs = sys.argv[5], sys.argv[6], int(sys.argv[7]); p = load(secs + 120, 10); time.sleep(45)
    print(subprocess.run([TOOL, 'flood', ADDR, K, pps, str(secs), kind], capture_output=True, text=True).stdout.strip())
    lines, end = done(p); lines = lines[7::3]
elif T == 'capacity':
    step, ms = float(sys.argv[5]), sys.argv[6]; os.environ['STEPS'] = '%g:%s' % (step, ms); ms = [int(x) for x in ms.split(',')]; t0 = time.time()
    lines, end = done(load(40 + step * len(ms), 20)); got = [(float(l.split('s')[0]), int(re.search(r'rounds/s (\d+) lost (\d+) p50 ([\d.]+) ms p99 ([\d.]+)', l).group(1)), l) for l in lines]; lines = []
    for i, m in enumerate(ms):
        a, b = 40 + i * step + 9, 40 + (i + 1) * step + 1; g = [x for x in got if a < x[0] <= b]; c = [s[1] for s in samples if a < s[0] - t0 <= b]
        r = [re.search(r'lost (\d+) p50 ([\d.]+) ms p99 ([\d.]+)', x[2]).groups() for x in g]
        lines.append('   asked %6d rounds/s: answered %6d, lost %6d, p50 %s ms, p99 %s ms, server cpu %3.0f%% of a core' % (N * 1000 / m, sum(x[1] for x in g) / max(1, len(g)), sum(int(x[0]) for x in r), r[-1][1] if r else '-', r[-1][2] if r else '-', sum(c) / max(1, len(c))))
elif T == 'soak':
    lines, end = done(load(sys.argv[5], 30, sys.argv[6])); lines = lines[::60]
stop = True; print('\n'.join(lines + end))
mem = [s[2] for s in samples] or [0]; q = len(mem) // 4 or 1; c = [s[1] for s in samples] or [0]
print('server alive: %s; cpu %% of a core avg %.0f max %.0f; memory MB by quarter of the run %s, max %.0f; datagrams its socket dropped %d; panics in its log %d' % (srv.poll() is None, sum(c) / len(c), max(c),
    ' '.join('%.0f' % (sum(x) / len(x)) for x in (mem[i * q:(i + 1) * q] for i in range(4)) if x), max(mem), drops() - d0, open(LOG, errors='replace').read().count('panicked')))
print('everything else on the machine, %% of a core: avg %.0f max %.0f; the load tool avg %.0f max %.0f' % (sum(others) / max(1, len(others)), max(others or [0]), sum(loads) / max(1, len(loads)), max(loads or [0])), flush=True)
if ended: print('THE SERVER ENDED by itself %d s before the end of the run, exit status %s' % (time.time() - ended[0], ended[1]))
log = [re.sub(r'^\[[^]]*?(\d\d:\d\d:\d\d)[^]]*\]', r'\1', l)[:170] for l in open(LOG, errors='replace') if 'update_pk' not in l and 'instead of insert' not in l and not re.search(r'IP change|Key:', l)]
print('server log, last lines:\n  ' + '\n  '.join(x.rstrip() for x in log[-4:]), flush=True)
srv.kill(); srv.wait()
