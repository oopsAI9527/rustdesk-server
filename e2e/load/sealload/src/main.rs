//! sealload <server ip:port> <server key base64 | - | ~key for every other device> <devices> <secs> <ramp secs> <seed> [interval secs]
//! Each device has a socket and an address (127.x.y.z) of its own and registers as the client does: with a key two
//! hellos a second apart and then plaintext, a hello again beside the 4th plaintext round and then every 64th; "-" is
//! a client without sealing. Prints a line every 5 s and a summary. Environment: LOSS=0.2 drops that share of the
//! datagrams each way, DELAY=20-200 holds each one sent for that many milliseconds (so they also swap places),
//! CHURN=0.02,0.01 is the chance a round that the device gets a new port, or starts again. OUTAGE=120,5 loses everything
//! for 5 s from second 120 on. PROBE=200 asks the server that many times a second to call a device (PunchHoleRequest over
//! TCP, three tries a second apart) and counts the devices that could read it, KEY being the server's key.
use hbb_common::{
    protobuf::Message as _,
    rand,
    rendezvous_proto::*,
    sodiumoxide::{self, base64, crypto::sign},
    tokio::{self, net::UdpSocket, time::{sleep, timeout, Duration, Instant}},
    tcp::FramedStream,
    udp_seal::{is_cookie, is_sealed, ClientSeal, ServerKey},
};
use std::sync::{atomic::{AtomicU64, Ordering::Relaxed}, Arc, Mutex, OnceLock};

#[derive(Default)]
struct Stats { unproven: AtomicU64, online: AtomicU64, sealed: AtomicU64, plain: AtomicU64, answers: AtomicU64, lost: AtomicU64, hellos: AtomicU64, cookies: AtomicU64, refused: AtomicU64, reached: AtomicU64, offline: AtomicU64, dead: AtomicU64, expired: AtomicU64, longest: AtomicU64, rebinds: AtomicU64, restarts: AtomicU64, lat: Mutex<Vec<u32>> }

/// The client's `seal_state::Mode`; a client without sealing stays in `Fallback`.
#[derive(PartialEq, Clone, Copy)]
enum M { Probing(u8), Fallback(u8), Sealed, Resealing }
static CALLS: OnceLock<Vec<AtomicU64>> = OnceLock::new();
static T0: OnceLock<Instant> = OnceLock::new();

#[derive(Default)]
struct Net { loss: f64, delay: (u64, u64), rebind: f64, restart: f64, outage: (f64, f64) }
static NET: OnceLock<Net> = OnceLock::new();
/// The pause between rounds, in ms: STEPS=40:6000,4000,... shortens it every 40 s once all devices have started.
static EVERY: AtomicU64 = AtomicU64::new(15_000);
fn net() -> &'static Net {
    NET.get_or_init(|| {
        let pair = |name: &str, sep: char| std::env::var(name).ok().and_then(|v| v.split_once(sep).map(|(a, b)| (a.parse::<f64>().unwrap(), b.parse::<f64>().unwrap()))).unwrap_or_default();
        let (d, c, o) = (pair("DELAY", '-'), pair("CHURN", ','), pair("OUTAGE", ','));
        Net { loss: std::env::var("LOSS").map_or(0., |v| v.parse().unwrap()), delay: (d.0 as u64, d.1 as u64), rebind: c.0, restart: c.1, outage: (o.0, o.0 + o.1) }
    })
}
fn chance(p: f64) -> bool { p > 0. && rand::random::<f64>() < p }
fn lost() -> bool {
    let n = net();
    if n.outage.1 > 0. { let t = T0.get().unwrap().elapsed().as_secs_f64(); if t >= n.outage.0 && t < n.outage.1 { return true } }
    chance(n.loss)
}
async fn tx(sock: &Arc<UdpSocket>, d: &[u8], to: std::net::SocketAddr) {
    let net = net();
    if lost() { return }
    if net.delay.1 == 0 { sock.send_to(d, to).await.ok(); return }
    let ms = net.delay.0 + (rand::random::<f64>() * (net.delay.1 - net.delay.0) as f64) as u64;
    let (sock, d) = (sock.clone(), d.to_vec());
    tokio::spawn(async move { sleep(Duration::from_millis(ms)).await; sock.send_to(&d, to).await.ok(); });
}

async fn device(n: u32, seed: u32, server: std::net::SocketAddr, key: Option<sign::PublicKey>, start: Duration, end: Instant, st: Arc<Stats>) {
    sleep(start).await;
    let ip = if std::env::var("ONEIP").is_ok() { std::net::Ipv4Addr::LOCALHOST } else { std::net::Ipv4Addr::new(127, 1 + (n >> 16) as u8, (n >> 8) as u8, n as u8) };
    let mut sock = match UdpSocket::bind((ip, 0)).await { Ok(s) => Arc::new(s), Err(e) => { eprintln!("bind {e}"); return } };
    let mut s32 = [0u8; 32]; s32[..4].copy_from_slice(&n.to_be_bytes()); s32[4..8].copy_from_slice(&seed.to_be_bytes());
    let (pk, sk) = sign::keypair_from_seed(&sign::Seed(s32));
    let mut seal = key.map(|k| ClientSeal::new(&k, Some(sk.clone())).unwrap());
    let mut mode = if seal.is_some() { M::Probing(0) } else { M::Fallback(0) };
    let id = format!("ld{seed}x{n:07}");
    let peer = { let mut m = RendezvousMessage::new(); m.set_register_peer(RegisterPeer { id: id.clone(), ..Default::default() }); m.write_to_bytes().unwrap() };
    let rpk = { let mut m = RendezvousMessage::new(); m.set_register_pk(RegisterPk { id, uuid: s32[..16].to_vec().into(), pk: pk.0.to_vec().into(), ..Default::default() }); m.write_to_bytes().unwrap() };
    let (mut up, mut was_sealed, mut was_unproven) = (false, false, false);
    let mut set = |on: bool, sealed: bool, st: &Stats| {
        if on != up { if on { st.online.fetch_add(1, Relaxed) } else { st.online.fetch_sub(1, Relaxed) }; up = on; }
        let s = on && sealed;
        if s != was_sealed { if s { st.sealed.fetch_add(1, Relaxed) } else { st.sealed.fetch_sub(1, Relaxed) }; was_sealed = s; }
    };
    // A registration under the session carries its 64-byte proof until the server holds it.
    let mut data = |seal: &mut ClientSeal, msg: &[u8], st: &Stats| {
        let d = seal.seal(msg).unwrap();
        let u = d.len() > msg.len() + 64;
        if u != was_unproven { if u { st.unproven.fetch_add(1, Relaxed); } else { st.unproven.fetch_sub(1, Relaxed); } was_unproven = u; }
        d
    };
    let mut buf = [0u8; 2048];
    // The register loop of the client's start_udp: its timer ticks once a second, and it reads all the time.
    let phase = Instant::now();
    let tick = |t: Instant| phase + Duration::from_millis((t.saturating_duration_since(phase).as_millis() as u64).div_ceil(1000) * 1000);
    let (mut last_sent, mut last_resp): (Option<Instant>, Option<Instant>) = (None, None);
    let (mut fails, mut last_dns, mut round, mut last_ok) = (0, phase, phase, None::<Instant>);
    while Instant::now() < end {
        let waits = seal.as_ref().is_some_and(|s| !matches!(mode, M::Fallback(_)) && !s.has_session());
        let every = EVERY.load(Relaxed);
        let due = match (last_sent, last_resp) {
            (Some(t), _) => tick(t + Duration::from_millis(if waits { 800 } else { 3000 })),
            (None, Some(t)) if every >= 15_000 => tick(t + Duration::from_millis(every)),
            (None, Some(_)) => round + Duration::from_millis(every),
            (None, None) => phase,
        };
        let now = Instant::now();
        if now >= due {
            let timed_out = last_sent.is_some();
            if timed_out { st.lost.fetch_add(1, Relaxed); set(false, false, &st); }
            mode = match mode {
                M::Probing(n) if timed_out && n + 1 >= 2 => M::Fallback(60),
                M::Probing(n) if timed_out => M::Probing(n + 1),
                M::Sealed if timed_out => M::Resealing,
                M::Fallback(r) if timed_out => M::Fallback(((r + 1) % 64).max(60)),
                M::Fallback(r) => M::Fallback((r + 1) % 64),
                mode => mode,
            };
            if timed_out && !waits {
                fails += 1;
                if fails >= 4 && last_dns.elapsed().as_secs() > 60 {
                    last_dns = now;
                    if let Ok(s) = UdpSocket::bind((ip, 0)).await { sock = Arc::new(s) }
                    if let Some(seal) = seal.as_mut() { seal.reset() }
                    if matches!(mode, M::Sealed | M::Resealing) { mode = M::Probing(0) }
                }
            }
            if chance(net().restart) {
                // A start under a key kept as unanswered begins fallen back, with a hello beside its first registration.
                st.restarts.fetch_add(1, Relaxed); (fails, last_dns) = (0, now);
                if let Ok(s) = UdpSocket::bind((ip, 0)).await { sock = Arc::new(s) }
                if seal.is_some() { mode = if matches!(mode, M::Fallback(_)) { M::Fallback(63) } else { M::Probing(0) }; seal = key.map(|k| ClientSeal::new(&k, Some(sk.clone())).unwrap()); }
            } else if chance(net().rebind) {
                // Its NAT gives it another port.
                st.rebinds.fetch_add(1, Relaxed);
                if let Ok(s) = UdpSocket::bind((ip, 0)).await { sock = Arc::new(s) }
            }
            let hello_alone = seal.as_ref().is_some_and(|s| !matches!(mode, M::Fallback(_)) && !s.has_session());
            if !hello_alone {
                let d = match (seal.as_mut(), mode) { (Some(seal), M::Sealed | M::Resealing | M::Probing(_)) => data(seal, &peer, &st), _ => { st.plain.fetch_add(1, Relaxed); peer.clone() } };
                tx(&sock, &d, server).await;
            }
            if let Some(seal) = seal.as_mut().filter(|_| hello_alone || matches!(mode, M::Resealing | M::Fallback(63))) {
                st.hellos.fetch_add(1, Relaxed); let h = seal.hello(b"").unwrap(); tx(&sock, &h, server).await;
            }
            round = now; last_sent = Some(Instant::now());
            continue;
        }
        let Ok(Ok((len, _))) = timeout((due - now).min(end - now), sock.recv_from(&mut buf)).await else { continue };
        if lost() { continue }
        let d = &buf[..len];
        let sealed = is_sealed(d);
        let plain = if sealed {
            let Some(seal) = seal.as_mut() else { continue };
            if is_cookie(d) {
                st.cookies.fetch_add(1, Relaxed);
                if let Some(again) = seal.on_cookie(d) { tx(&sock, &again, server).await; if waits { last_sent = Some(Instant::now()) } }
                continue
            }
            let Some(p) = seal.open(d) else { continue };
            mode = M::Sealed;
            if p.is_empty() { let d = data(seal, &peer, &st); tx(&sock, &d, server).await; last_sent = Some(Instant::now()); continue }
            p
        } else if matches!(mode, M::Fallback(_)) { d.to_vec() } else { continue };
        let Ok(m) = RendezvousMessage::parse_from_bytes(&plain) else { continue };
        let ok = match m.union {
            Some(rendezvous_message::Union::RegisterPeerResponse(r)) => {
                if r.request_pk {
                    let d = match seal.as_mut().filter(|_| sealed) { Some(seal) => data(seal, &rpk, &st), None => rpk.clone() };
                    tx(&sock, &d, server).await;
                }
                !r.request_pk
            }
            Some(rendezvous_message::Union::RegisterPkResponse(r)) => {
                let ok = r.result.enum_value() == Ok(register_pk_response::Result::OK);
                if !ok { st.refused.fetch_add(1, Relaxed); }
                ok
            }
            Some(rendezvous_message::Union::PunchHole(_)) | Some(rendezvous_message::Union::FetchLocalAddr(_)) => { CALLS.get().unwrap()[n as usize].fetch_add(1, Relaxed); continue }
            _ => continue,
        };
        (last_resp, last_sent, fails) = (Some(Instant::now()), None, 0);
        if ok {
            if let Some(gap) = last_ok.map(|t| t.elapsed().as_millis() as u64) { st.longest.fetch_max(gap, Relaxed); if gap > 30_000 { st.expired.fetch_add(1, Relaxed); } }
            last_ok = Some(Instant::now());
            st.answers.fetch_add(1, Relaxed); st.lat.lock().unwrap().push(round.elapsed().as_micros() as u32);
            set(true, !matches!(mode, M::Fallback(_)), &st);
        }
    }
}

/// Asks the server to call device after device, as a controller does; each should read one of three calls.
async fn callers(n: u32, seed: u32, rate: u32, server: std::net::SocketAddr, st: Arc<Stats>) {
    let key = std::env::var("KEY").unwrap_or_default();
    let mut every = tokio::time::interval(Duration::from_micros(1_000_000 / rate as u64));
    let mut i = 0u32;
    loop {
        every.tick().await;
        i = (i + 7919) % n;
        let (i, key, st) = (i, key.clone(), st.clone());
        tokio::spawn(async move {
            let calls = &CALLS.get().unwrap()[i as usize];
            let before = calls.load(Relaxed);
            for _ in 0..3 {
                let Ok(mut s) = FramedStream::new(server, None, 3000).await else { sleep(Duration::from_secs(1)).await; continue };
                let mut m = RendezvousMessage::new();
                m.set_punch_hole_request(PunchHoleRequest { id: format!("ld{seed}x{i:07}"), licence_key: key.clone(), nat_type: NatType::ASYMMETRIC.into(), ..Default::default() });
                if s.send(&m).await.is_err() { continue }
                for _ in 0..10 {
                    // The server answers the caller itself only if the device is offline to it.
                    if let Some(Ok(_)) = s.next_timeout(100).await { st.offline.fetch_add(1, Relaxed); return }
                    if calls.load(Relaxed) > before { st.reached.fetch_add(1, Relaxed); return }
                }
            }
            st.dead.fetch_add(1, Relaxed);
        });
    }
}

/// Sessions of no device that each spend their proof checks on a registered ID.
async fn flood_proofs(server: std::net::SocketAddr, key: sign::PublicKey, per_sec: u64, secs: u64) {
    let n: u64 = std::env::var("DEVICES").map_or(1000, |v| v.parse().unwrap());
    let (sent, t0) = (Arc::new(AtomicU64::new(0)), Instant::now());
    let tasks: Vec<_> = (0..512u32).map(|i| { let sent = sent.clone(); tokio::spawn(async move {
        let ip = if std::env::var("ONEIP").is_ok() { std::net::Ipv4Addr::LOCALHOST } else { std::net::Ipv4Addr::new(127, 200, (i >> 8) as u8, i as u8) };
        let s = UdpSocket::bind((ip, 0)).await.unwrap();
        let mut buf = [0u8; 2048]; let mut every = tokio::time::interval(Duration::from_micros(3 * 512 * 1_000_000 / per_sec));
        while t0.elapsed().as_secs() < secs {
            every.tick().await;
            let mut c = ClientSeal::new(&key, Some(sign::gen_keypair().1)).unwrap();
            s.send_to(&c.hello(b"").unwrap(), server).await.ok();
            while let Ok(Ok((len, _))) = timeout(Duration::from_millis(500), s.recv_from(&mut buf)).await {
                if is_cookie(&buf[..len]) { if let Some(again) = c.on_cookie(&buf[..len]) { s.send_to(&again, server).await.ok(); } continue }
                if c.open(&buf[..len]).is_none() || !c.has_session() { continue }
                for _ in 0..3 {
                    let mut m = RendezvousMessage::new(); m.set_register_peer(RegisterPeer { id: format!("ld1x{:07}", rand::random::<u64>() % n), ..Default::default() });
                    s.send_to(&c.seal(&m.write_to_bytes().unwrap()).unwrap(), server).await.ok(); sent.fetch_add(1, Relaxed);
                }
                break;
            }
        }
    }) }).collect();
    for t in tasks { t.await.ok(); }
    println!("flood proof sent {} in {} s", sent.load(Relaxed), secs);
}

/// flood <server> <server key> <packets a second> <secs> <hello | junk | data | plain>, from 512 addresses
async fn flood(a: &[String]) {
    let server: std::net::SocketAddr = a[2].parse().unwrap();
    let key = sign::PublicKey::from_slice(&base64::decode(&a[3], base64::Variant::Original).unwrap()).unwrap();
    let (pps, secs): (u64, u64) = (a[4].parse().unwrap(), a[5].parse().unwrap());
    if a[6] == "proof" { return flood_proofs(server, key, pps, secs).await }
    let mut hellos = vec![];
    for _ in 0..2000 { hellos.push(ClientSeal::new(&key, None).unwrap().hello(b"").unwrap()); }
    let mut socks = vec![];
    for i in 0..512u32 { socks.push(std::net::UdpSocket::bind((std::net::Ipv4Addr::new(127, 200, (i >> 8) as u8, i as u8), 0)).unwrap()); }
    let t0 = Instant::now(); let mut sent = 0u64; let mut x = 0x1234_5678_9abc_def1u64;
    while t0.elapsed().as_secs() < secs {
        let due = (t0.elapsed().as_secs_f64() * pps as f64) as u64;
        while sent < due {
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            let s = &socks[sent as usize % socks.len()];
            match a[6].as_str() {
                "hello" => { s.send_to(&hellos[sent as usize % hellos.len()], server).ok(); }
                "junk" => { let mut d = vec![0, b'R', b'Z', 1, 1 + (x % 6) as u8]; for i in 0..150 { d.push((x >> (i % 56)) as u8) } s.send_to(&d, server).ok(); }
                "data" => { let mut d = vec![0, b'R', b'Z', 1, 3]; d.extend_from_slice(&(x % 100_000).to_be_bytes()); for i in 0..80 { d.push((x >> (i % 56)) as u8) } s.send_to(&d, server).ok(); }
                _ => { let mut m = RendezvousMessage::new(); m.set_register_peer(RegisterPeer { id: format!("f{}", x % 1_000_000_000), ..Default::default() }); s.send_to(&m.write_to_bytes().unwrap(), server).ok(); }
            }
            sent += 1;
        }
        sleep(Duration::from_millis(1)).await;
    }
    println!("flood {} sent {} in {} s", a[6], sent, secs);
}

/// What one message costs the server, one after another on one thread.
fn bench() {
    let (pk, sk) = sign::gen_keypair(); let (dpk, dsk) = sign::gen_keypair();
    let server = ServerKey::new(&sk, [7; 32]).unwrap(); let n = 20_000u64;
    let mut c: Vec<_> = (0..n).map(|_| ClientSeal::new(&pk, Some(dsk.clone())).unwrap()).collect();
    let hellos: Vec<_> = c.iter_mut().map(|c| c.hello(b"").unwrap()).collect();
    let per = |t: std::time::Instant| t.elapsed().as_secs_f64() * 1e6 / n as f64;
    let t = std::time::Instant::now();
    let welcomes: Vec<_> = hellos.iter().enumerate().map(|(i, h)| { let (_, mut r) = server.open(h, || i as u64).unwrap(); server.seal(&mut r, 1, b"", || 0).unwrap() }).collect();
    let hello = per(t);
    for (c, w) in c.iter_mut().zip(&welcomes) { c.open(w).unwrap(); }
    let data: Vec<_> = c.iter_mut().map(|c| c.seal(&[1; 30]).unwrap()).collect();
    let t = std::time::Instant::now();
    let opened: Vec<_> = data.iter().enumerate().map(|(i, d)| { let (o, mut r) = server.open(d, || 0).unwrap(); server.seal(&mut r, 1, &[1; 10], || i as u64).unwrap(); o }).collect();
    let round = per(t);
    let t = std::time::Instant::now(); assert!(opened.iter().all(|o| o.proven_by(&dpk.0)));
    println!("COST to the server: hello and welcome {hello:.0} us, a registration opened and its answer sealed {round:.1} us, a proof {:.0} us", per(t));
}

fn pct(v: &mut Vec<u32>, p: f64) -> f64 { if v.is_empty() { return 0. } v.sort_unstable(); v[((v.len() - 1) as f64 * p) as usize] as f64 / 1000. }

#[tokio::main]
async fn main() {
    if std::env::var("NOINIT").is_err() { sodiumoxide::init().unwrap(); }
    let a: Vec<String> = std::env::args().collect();
    if a[1] == "bench" { return bench() }
    if a[1] == "flood" { return flood(&a).await }
    let server = a[1].parse().unwrap();
    let half = a[2].starts_with('~');
    let k64 = a[2].trim_start_matches('~').to_owned();
    let key = (k64 != "-").then(|| sign::PublicKey::from_slice(&base64::decode(&k64, base64::Variant::Original).unwrap()).unwrap());
    let (n, secs, ramp, seed): (u32, u64, f64, u32) = (a[3].parse().unwrap(), a[4].parse().unwrap(), a[5].parse().unwrap(), a[6].parse().unwrap());
    EVERY.store(a.get(7).map_or(15, |x| x.parse::<u64>().unwrap()) * 1000, Relaxed);
    let steps: Option<(f64, Vec<u64>)> = std::env::var("STEPS").ok().map(|v| { let (s, l) = v.split_once(':').unwrap(); (s.parse().unwrap(), l.split(',').map(|x| x.parse().unwrap()).collect()) });
    let st = Arc::new(Stats::default());
    let t0 = Instant::now(); let end = t0 + Duration::from_secs(secs); T0.set(t0).ok();
    CALLS.set((0..n).map(|_| AtomicU64::new(0)).collect()).ok();
    let tasks: Vec<_> = (0..n).map(|i| tokio::spawn(device(i, seed, server, key.filter(|_| !half || i % 2 == 0), Duration::from_secs_f64(ramp * i as f64 / n as f64), end, st.clone()))).collect();
    if let Ok(rate) = std::env::var("PROBE") {
        let st = st.clone(); tokio::spawn(async move { sleep(Duration::from_secs_f64(ramp + 20.)).await; callers(n, seed, rate.parse().unwrap(), server, st).await });
    }
    let calls = |st: &Stats| [&st.reached, &st.offline, &st.dead].map(|c| c.load(Relaxed));
    let (mut all_up, mut all_sealed, mut lats, mut last, mut called) = (None, None, vec![], (0, 0), [0; 3]);
    while Instant::now() < end {
        for _ in 0..25 { sleep(Duration::from_millis(200)).await;
            let t = t0.elapsed().as_secs_f64();
            if let Some((len, list)) = &steps { let i = (t - ramp - 20.) / len; if i >= 0. { EVERY.store(list[(i as usize).min(list.len() - 1)], Relaxed) } }
            if all_up.is_none() && st.online.load(Relaxed) >= n as u64 * 999 / 1000 { all_up = Some(t) }
            if all_sealed.is_none() && st.sealed.load(Relaxed) >= n as u64 * 999 / 1000 / if half { 2 } else { 1 } { all_sealed = Some(t) } }
        let mut l = std::mem::take(&mut *st.lat.lock().unwrap());
        let c = calls(&st);
        let (ans, lost) = (st.answers.load(Relaxed), st.lost.load(Relaxed));
        println!("{:6.0}s online {} sealed {} rounds/s {} lost {} p50 {:.1} ms p99 {:.1} ms max {:.0} ms, without proof {}, calls: read {} offline {} unread {}", t0.elapsed().as_secs_f64(), st.online.load(Relaxed), st.sealed.load(Relaxed), (ans - last.0) / 5, lost - last.1, pct(&mut l, 0.5), pct(&mut l, 0.99), pct(&mut l, 1.0), st.unproven.load(Relaxed), c[0] - called[0], c[1] - called[1], c[2] - called[2]);
        called = c; last = (ans, lost); lats.append(&mut l);
    }
    println!("TIMES a device went over 30 s without an answer (shows offline): {}, longest {:.0} s; new ports {}, restarts {}", st.expired.load(Relaxed), st.longest.load(Relaxed) as f64 / 1000., st.rebinds.load(Relaxed), st.restarts.load(Relaxed));
    let c = calls(&st); println!("TIMES a device was called: read {}, offline {}, shown online but unread {}", c[0], c[1], c[2]);
    println!("SUMMARY devices {n} sealing {} 99.9% online after {:?} s, sealed after {:?} s, rounds {} lost {} hellos {} cookies {} plaintext rounds {} refused {} p50 {:.1} p99 {:.1} p99.9 {:.1} ms", key.is_some(), all_up.map(|x: f64| x.round()), all_sealed.map(|x: f64| x.round()), last.0, last.1, st.hellos.load(Relaxed), st.cookies.load(Relaxed), st.plain.load(Relaxed), st.refused.load(Relaxed), pct(&mut lats, 0.5), pct(&mut lats, 0.99), pct(&mut lats, 0.999));
    for t in tasks { t.abort(); }
}
