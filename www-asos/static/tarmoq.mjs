// Tarmoq simulyatori yadrosi. Kadrlar qurilmadan qurilmaga o'tadi: ARP, MAC jadvali, VLAN, STP,
// marshrutlash (static, OSPF, EIGRP), ACL, NAT, HSRP, DHCP, ICMP va TCP. Brauzer ham, server ham shu faylni ishlatadi.
// Soddalashtirilgan joylari: vaqt qadamlarda o'lchanadi, dinamik protokollar natijasi darhol hisoblanadi,
// BGP, MPLS, tunnel, VRF va IPv6 paketlari yurmaydi.
import { ifName, toN, toS, plen, ip as isIp, isMask, vset } from './ios.mjs';
const BC = 'ff:ff:ff:ff:ff:ff', VBC = 2 ** 32 - 1, MAXEV = 4000;
const netOf = (n, l) => l ? Math.floor(n / 2 ** (32 - l)) * 2 ** (32 - l) : 0, inNet = (a, n, l) => netOf(toN(a), l) === n;
const and = (a, w) => (a & ~w) >>> 0;
export const maskOf = l => toS(l ? VBC - (2 ** (32 - l) - 1) : 0);
export const qisqa = n => n.replace('GigabitEthernet', 'g').replace('FastEthernet', 'f').replace('Loopback', 'lo').replace('Ethernet0', 'NIC');
const hash = s => { let h = 2166136261; for (const c of s) h = Math.imul(h ^ c.codePointAt(0), 16777619) >>> 0; return h; };
export const macOf = (d, i) => { const h = hash(d + '|' + i.split('.')[0]), g = hash(i.split('.')[0] + d) % 256; return ['02', g, h >>> 24, h >>> 16 & 255, h >>> 8 & 255, h & 255].map(x => typeof x === 'string' ? x : x.toString(16).padStart(2, '0')).join(':'); };
export const ciscoMac = m => m.replace(/:/g, '').replace(/(.{4})(?=.)/g, '$1.');
const cp = o => structuredClone(o);

// ---------- ACL ----------
const PORT = { ftp: 21, ssh: 22, telnet: 23, smtp: 25, domain: 53, bootps: 67, bootpc: 68, www: 80, http: 80, https: 443, ntp: 123, snmp: 161, syslog: 514 };
function aclLine(l, std) {
  const w = l.trim().split(/\s+/), act = w.shift(); if (act !== 'permit' && act !== 'deny') return null; let i = 0;
  const addr = () => { if (w[i] === 'any') { i++; return [0, VBC]; } if (w[i] === 'host') { i += 2; return [toN(w[i - 1]), 0]; } if (!isIp(w[i] || '')) return null; const a = toN(w[i++]); return isIp(w[i] || '') ? [a, toN(w[i++])] : std ? [a, 0] : null; };
  const port = () => { const op = w[i]; if (!['eq', 'gt', 'lt', 'neq', 'range'].includes(op)) return null; i++; const v = () => { const x = w[i++]; return PORT[x] ?? +x; }; const a = v(); return op === 'range' ? [op, a, v()] : [op, a]; };
  if (std) { const s = addr(); return s && { act, proto: 'ip', s, d: [0, VBC], l }; }
  const proto = w[i++], s = addr(); if (!s) return null; const sp = port(), d = addr(); if (!d) return null; const dp = port(); return { act, proto, s, sp, d, dp, est: w.includes('established'), ic: proto === 'icmp' ? w[i] : null, l };
}
function aclOf(q, name) {
  const st = q.s.get('ip access-list standard ' + name), ex = q.s.get('ip access-list extended ' + name);
  if (st || ex) return (st || ex).map(l => aclLine(l, !!st)).filter(Boolean);
  const L = q.g.filter(x => x.startsWith(`access-list ${name} `)).map(x => x.split(' ').slice(2).join(' ')); if (!L.length) return null; const std = +name < 100 || (+name >= 1300 && +name < 2000); return L.map(l => aclLine(l, std)).filter(Boolean);
}
const okP = (r, v) => !r || (r[0] === 'eq' ? v === r[1] : r[0] === 'neq' ? v !== r[1] : r[0] === 'gt' ? v > r[1] : r[0] === 'lt' ? v < r[1] : v >= r[1] && v <= r[2]);
export function aclTest(q, name, p) { // null — bunday ro'yxat yo'q (hammasi o'tadi)
  const A = aclOf(q, name); if (!A || !A.length) return null; const pr = p.icmp ? 'icmp' : p.tcp ? 'tcp' : p.udp ? 'udp' : 'ip', t = p.tcp || p.udp;
  for (const r of A) if ((r.proto === 'ip' || r.proto === pr) && and(toN(p.src), r.s[1]) === and(r.s[0], r.s[1]) && and(toN(p.dst), r.d[1]) === and(r.d[0], r.d[1]) && (!r.sp || (t && okP(r.sp, t.sp))) && (!r.dp || (t && okP(r.dp, t.dp))) && (!r.est || (p.tcp && /ACK|RST/.test(p.tcp.fl))) && (!r.ic || (r.ic === 'echo' ? p.icmp.t === 8 : r.ic === 'echo-reply' ? p.icmp.t === 0 : true))) return { ok: r.act === 'permit', l: r.l };
  return { ok: false, l: "oxiridagi yashirin deny" };
}

// ---------- Tarmoq ----------
export class Tarmoq {
  // devs: {nom: Qurilma}, hosts: {nom: {type, ip, mask, gw, xizmat:[80]}}, links: [[a, aPort, b, bPort], ...]
  constructor({ devs = {}, hosts = {}, links = [] }) { this.devs = devs; this.hosts = hosts; this.links = links; this.lease = {}; this.seq = 1; this.tozala(); }
  tozala() { this.arp = {}; this.mac = {}; this.nat = {}; this.V = null; }
  sw(d) { return this.devs[d]?.type === 'switch'; }
  // Sozlamadan hozirgi holatni o'qish
  ko() {
    if (this.V) return this.V; const V = this.V = { peer: new Map(), raw: {}, p: {}, l3: {}, stp: {}, rt: {} }, K = (d, i) => d + '|' + i;
    for (const [a, ai, b, bi] of this.links) { V.peer.set(K(a, ai), [b, bi]); V.peer.set(K(b, bi), [a, ai]); }
    for (const [d, q] of Object.entries(this.devs)) { V.raw[d] = {}; for (const [k, v] of q.s) if (k.startsWith('interface ')) V.raw[d][k.slice(10)] = v; }
    const on = (d, i) => !!this.hosts[d] || (V.raw[d]?.[i] && !V.raw[d][i].includes('shutdown')); V.up = (d, i) => { const p = V.peer.get(K(d, i)); return !!p && on(d, i) && on(...p); };
    const val = (L, p) => L.find(x => x.startsWith(p))?.slice(p.length).trim();
    for (const [d, q] of Object.entries(this.devs)) if (q.type === 'switch') {
      const own = new Set([1]); for (const k of q.s.keys()) if (k.startsWith('vlan ')) own.add(+k.slice(5)); V.vl = V.vl || {}; V.vl[d] = own; V.p[d] = {};
      for (const [i, v] of Object.entries(V.raw[d])) { if (!/Ethernet/.test(i)) continue; let L = v; const g = val(v, 'channel-group ')?.split(' ')[0], pr = V.peer.get(K(d, i)), pg = pr && this.sw(pr[0]) ? val(V.raw[pr[0]]?.[pr[1]] || [], 'channel-group ') : null;
        if (g && pg) { const pc = V.raw[d]['Port-channel' + g]; if (pc?.some(x => x.startsWith('switchport'))) L = pc; }
        const mode = val(L, 'switchport mode '), pv = pr && this.sw(pr[0]) ? V.raw[pr[0]]?.[pr[1]] || [] : [], dtp = !mode && pv.includes('switchport mode trunk') && !pv.includes('switchport nonegotiate') && !L.includes('switchport nonegotiate'), al = val(L, 'switchport trunk allowed vlan ');
        V.p[d][i] = { trunk: mode === 'trunk' || dtp, acc: +(val(L, 'switchport access vlan ') || 1), nat: +(val(L, 'switchport trunk native vlan ') || 1), al: !al || /tashqari/.test(al) ? null : al === 'none' ? new Set() : vset(al), no: /\((.+) dan/.exec(al || '') ? vset(/\((.+) dan/.exec(al)[1]) : null, g: g && pg ? g : null, trust: L.includes('ip dhcp snooping trust') || v.includes('ip dhcp snooping trust') }; }
      const seen = new Set(); for (const [i, p] of Object.entries(V.p[d])) { p.up = V.up(d, i); if (p.g && p.up) { if (seen.has(p.g)) p.up = false, p.extra = true; else seen.add(p.g); } }
    }
    for (const [d, q] of Object.entries(this.devs)) { const L = V.l3[d] = []; for (const [i, v] of Object.entries(V.raw[d])) {
        const a = val(v, 'ip address ')?.split(' '), o = { d, n: i, ip: a?.[0], len: a ? plen(a[1]) : 0, mac: macOf(d, i), phys: i.split('.')[0], vlan: null, in: val(v, 'ip access-group ')?.endsWith(' in') ? null : null, v }; for (const x of v) { const m = /^ip access-group (\S+) (in|out)$/.exec(x); if (m) o[m[2]] = m[1]; }
        o.natS = v.includes('ip nat inside') ? 'in' : v.includes('ip nat outside') ? 'out' : null; o.help = v.filter(x => x.startsWith('ip helper-address ')).map(x => x.split(' ')[2]); o.cost = +(val(v, 'ip ospf cost ') || 0); o.mtu = +(val(v, 'ip mtu ') || 1500); if (a) o.net = netOf(toN(a[0]), o.len);
        if (v.some(x => x.startsWith('vrf forwarding')) || /^(Tunnel|Port)/.test(i)) continue; const dn = v.includes('shutdown');
        if (/^Loopback/.test(i)) o.up = !dn; else if (/^Vlan/.test(i)) { if (q.type !== 'switch') continue; o.svi = +i.slice(4); o.up = !dn && V.vl[d].has(o.svi) && Object.values(V.p[d]).some(p => p.up && this.olib(p, o.svi)); }
        else if (q.type === 'switch') continue; else { const e = val(v, 'encapsulation dot1q ')?.split(' '); if (i.includes('.')) { o.vlan = e ? +e[0] : null; o.native = e?.[1] === 'native'; o.up = !!e && !dn && V.up(d, o.phys); } else o.up = V.up(d, i); }
        for (const x of v) { const m = /^standby (\d+) ip (\S+)$/.exec(x); if (m) { o.hs = { g: +m[1], ip: m[2], pr: +(val(v, `standby ${m[1]} priority `) || 100), v2: v.includes('standby version 2') }; { const tk = /^standby \d+ track (\d+) decrement (\d+)$/.exec(v.find(z => z.startsWith(`standby ${m[1]} track `)) || ''), ti = tk && [...q.s.keys()].map(k => /^track (\d+) interface (\S+) line-protocol$/.exec(k)).find(z => z?.[1] === tk[1]); if (ti && !V.up(d, ti[2])) o.hs.pr -= +tk[2]; } o.hs.mac = o.hs.v2 ? '00:00:0c:9f:f' + (o.hs.g >> 8 & 15).toString(16) + ':' + (o.hs.g & 255).toString(16).padStart(2, '0') : '00:00:0c:07:ac:' + (o.hs.g & 255).toString(16).padStart(2, '0'); } }
        L.push(o); } }
    for (const L of Object.values(V.l3)) for (const o of L) if (o.hs && o.up && o.ip) { const R = this.domen(o).filter(x => x.i?.hs && x.i.hs.g === o.hs.g && x.i.hs.ip === o.hs.ip).map(x => x.i).concat(o); o.hs.act = R.sort((a, b) => b.hs.pr - a.hs.pr || toN(b.ip) - toN(a.ip))[0] === o; }
    this.dinamik(V); return V;
  }
  olib(p, v) { return p.trunk ? (!p.al || p.al.has(v)) && !p.no?.has(v) : p.acc === v; }
  // Bitta VLAN uchun STP: yopiq portlar ro'yxati
  yopiq(v) {
    const V = this.V; if (V.stp[v]) return V.stp[v]; const S = Object.keys(V.p).filter(d => V.vl[d].has(v)), bid = {}, E = [], out = V.stp[v] = { b: new Set(), root: null, rp: {} };
    for (const d of S) { let pr = 32768; for (const x of this.devs[d].g) { const m = /^spanning-tree vlan (\S+) priority (\d+)/.exec(x); if (m && vset(m[1]).has(v)) pr = +m[2]; } bid[d] = (pr + v).toString().padStart(6, '0') + macOf(d, 'Vlan1'); }
    for (const [a, ai, b, bi] of this.links) if (bid[a] && bid[b] && V.p[a][ai]?.up && V.p[b][bi]?.up && this.olib(V.p[a][ai], v) && this.olib(V.p[b][bi], v)) E.push([a, ai, b, bi]);
    const done = new Set(); for (const s of [...S].sort((x, y) => bid[x] < bid[y] ? -1 : 1)) { if (done.has(s)) continue; out.root ??= s; const dist = { [s]: 0 }, Q = [s]; while (Q.length) { const x = Q.shift(); done.add(x); for (const [a, , b] of E) for (const [p, n] of [[a, b], [b, a]]) if (p === x && dist[n] === undefined) { dist[n] = dist[x] + 1; Q.push(n); } }
      const rp = {}; for (const d of Object.keys(dist)) if (d !== s) { const C = []; E.forEach((e, k) => { const [a, ai, b, bi] = e; if (a === d && dist[b] === dist[d] - 1) C.push([bid[b], bi, ai, k]); if (b === d && dist[a] === dist[d] - 1) C.push([bid[a], ai, bi, k]); }); C.sort((x, y) => x[0] + x[1] < y[0] + y[1] ? -1 : 1); rp[d] = C[0][3]; out.rp[d] = C[0][2]; }
      E.forEach(([a, ai, b, bi], k) => { if (dist[a] === undefined) return; const aD = dist[a] < dist[b] || (dist[a] === dist[b] && bid[a] < bid[b]), [x, xi] = aD ? [b, bi] : [a, ai]; if (rp[x] !== k) out.b.add(x + '|' + xi); }); }
    return out;
  }
  // Interfeysdan chiqqan broadcast qaysi L3 interfeys va kompyuterlarga yetadi
  domen(o) {
    const V = this.V, out = [], seen = new Set(), Q = []; const go = (d, i, vl) => { const p = V.peer.get(d + '|' + i); if (p && V.up(d, i)) Q.push([...p, vl]); };
    const flood = (d, from, v) => { const k = d + '#' + v; if (seen.has(k)) return; seen.add(k); for (const s of V.l3[d] || []) if (s.svi === v && s !== o && s.up) out.push({ d, i: s }); for (const [i, p] of Object.entries(V.p[d])) if (i !== from && p.up && this.olib(p, v) && !this.yopiq(v).b.has(d + '|' + i)) go(d, i, p.trunk && v !== p.nat ? v : null); };
    if (o.svi) flood(o.d, null, o.svi); else go(o.d, o.phys, o.vlan && !o.native ? o.vlan : null);
    while (Q.length) { const [d, i, vl] = Q.shift(); if (this.hosts[d]) { if (vl === null) out.push({ d, h: 1 }); } else if (this.sw(d)) { const p = V.p[d][i]; if (!p?.up) continue; const v = p.trunk ? vl ?? p.nat : vl === null ? p.acc : null; if (v && V.vl[d].has(v) && this.olib(p, v) && !this.yopiq(v).b.has(d + '|' + i)) flood(d, i, v); } else { const s = this.kir(d, i, vl); if (s) out.push({ d, i: s }); } }
    return out;
  }
  kir(d, i, vl) { const L = this.V.l3[d].filter(s => s.phys === i && s.up); return vl === null ? L.find(s => s.n.includes('.') && s.native) || L.find(s => !s.n.includes('.')) : L.find(s => s.n.includes('.') && s.vlan === vl); }
  // OSPF va EIGRP: qo'shnilar va eng qisqa yo'llar
  dinamik(V) {
    V.nb = []; const P = [];
    for (const [d, q] of Object.entries(this.devs)) for (const [k, L] of q.s) { const m = /^router (ospf|eigrp) (\d+)$/.exec(k); if (!m) continue; if (q.type === 'switch' && !q.g.includes('ip routing')) continue;
        const pd = L.includes('passive-interface default'), A = [], ups = V.l3[d].filter(i => i.up && i.ip), lo = ups.filter(i => /^Loop/.test(i.n)), rid = L.find(x => /^(eigrp )?router-id/.test(x))?.split(' ').pop() || (lo.length ? lo : ups).map(i => i.ip).sort((a, b) => toN(b) - toN(a))[0];
        for (const i of ups) { let best = null; for (const x of L) { const n = /^network (\S+)(?: (\S+))?(?: area (\d+))?$/.exec(x); if (!n) continue; const b = +n[1].split('.')[0], wc = n[2] ? toN(n[2]) : b < 128 ? 2 ** 24 - 1 : b < 192 ? 2 ** 16 - 1 : 255; if (and(toN(i.ip), wc) === and(toN(n[1]), wc) && (!best || wc < best.wc)) best = { wc, ar: +(n[3] || 0) }; }
          if (best) A.push({ i, ar: best.ar, pas: pd ? !L.includes('no passive-interface ' + i.n) : L.includes('passive-interface ' + i.n) }); }
        P.push({ d, t: m[1], as: m[2], L, A, rid, ref: +(L.find(x => x.startsWith('auto-cost'))?.split(' ')[2] || 100) }); }
    const lb = i => /^Loop/.test(i.n), cost = (p, i) => i.cost || (lb(i) ? 1 : Math.max(1, Math.floor(p.ref / 1000)));
    for (const p of P) { p.nb = []; for (const a of p.A) { if (a.pas || lb(a.i)) continue; for (const x of this.domen(a.i)) { if (!x.i?.ip) continue; const r = P.find(y => y.d === x.d && y.t === p.t && (p.t === 'ospf' || y.as === p.as)), b = r?.A.find(y => y.i === x.i); if (!b || b.pas || x.i.net !== a.i.net || x.i.len !== a.i.len) continue; if (p.t === 'ospf') { const st = y => y.L.some(l => l.startsWith(`area ${a.ar} stub`)); if (b.ar !== a.ar || x.i.mtu !== a.i.mtu || st(p) !== st(r) || p.rid === r.rid) continue; } p.nb.push({ p: r, via: x.i.ip, out: a.i }); V.nb.push({ d: p.d, t: p.t, as: p.as, rid: r.rid, via: x.i.ip, out: a.i, nd: r.d, pr: 1 }); } } }
    for (const p of P) { const R = [], D = new Map([[p, { c: 0, dl: 0, bw: 0 }]]), done = new Set(); // dl/bw — EIGRP uchun
      const val = (x, i) => p.t === 'ospf' ? null : { dl: x.dl + (lb(i) ? 500 : 1), bw: Math.max(x.bw, lb(i) ? 1 : 10) }, met = x => p.t === 'ospf' ? x.c : 256 * (x.bw + x.dl);
      while (true) { let u = null; for (const [k, x] of D) if (!done.has(k) && (!u || met(x) < met(D.get(u)))) u = k; if (!u) break; done.add(u); const x = D.get(u);
        for (const a of u.A) if (u !== p) { const y = p.t === 'ospf' ? { c: x.c + cost(u, a.i) } : val(x, a.i), ospfLo = p.t === 'ospf' && lb(a.i); R.push({ net: ospfLo ? toN(a.i.ip) : a.i.net, len: ospfLo ? 32 : a.i.len, via: x.via, out: x.out, ad: p.t === 'ospf' ? 110 : 90, m: met(y), k: p.t === 'ospf' ? (p.A.some(z => z.ar === a.ar) ? 'O' : 'O IA') : 'D' }); }
        if (u !== p && p.t === 'ospf' && u.L.includes('default-information originate') && this.devs[u.d].g.some(g => g.startsWith('ip route 0.0.0.0 0.0.0.0'))) R.push({ net: 0, len: 0, via: x.via, out: x.out, ad: 110, m: 1, k: 'O*E2' });
        for (const n of u.nb) { const y = p.t === 'ospf' ? { c: x.c + cost(u, n.out) } : val(x, n.out), o = D.get(n.p); if (done.has(n.p) || (o && met(o) <= met(y))) continue; D.set(n.p, { ...y, via: u === p ? n.via : x.via, out: u === p ? n.out : x.out }); } }
      (V.dyn ||= {})[p.d] = (V.dyn[p.d] || []).concat(R); }
  }
  marshrut(d) {
    const V = this.ko(); if (V.rt[d]) return V.rt[d]; const q = this.devs[d], R = [], L = V.l3[d].filter(i => i.up && i.ip); for (const i of L) R.push({ net: i.net, len: i.len, out: i, ad: 0, m: 0, k: 'C' }, { net: toN(i.ip), len: 32, out: i, ad: 0, m: 0, k: 'L' });
    if (q.type === 'switch' && !q.g.includes('ip routing')) { const g = q.g.find(x => x.startsWith('ip default-gateway '))?.split(' ')[2], o = g && L.find(i => inNet(g, i.net, i.len)); if (o) R.push({ net: 0, len: 0, via: g, out: o, ad: 1, m: 0, k: 'GW' }); return V.rt[d] = R; }
    R.push(...(V.dyn?.[d] || []));
    const S = q.g.filter(x => /^ip route \d/.test(x)).map(x => x.split(' ')); for (let t = 0; t < 4; t++) for (const s of S) { if (s.ok) continue; const net = toN(s[2]), len = plen(s[3]), v = s[4], ad = /^\d+$/.test(s[5] || '') ? +s[5] : 1; let r = null; if (v === 'null0') r = { nul: 1 }; else if (isIp(v)) { const h = this.top(R, v, true); if (h?.out) r = { via: h.k === 'C' ? v : h.via || v, out: h.out, hv: v }; } else { const o = L.find(i => i.n === v); if (o) r = { out: o }; } if (r) { s.ok = 1; R.push({ net, len, ad, m: 0, k: len ? 'S' : 'S*', ...r }); } }
    const B = new Map(); for (const r of R) { const k = r.net + '/' + r.len, o = B.get(k); if (!o || r.ad < o.ad || (r.ad === o.ad && r.m < o.m)) B.set(k, r); } return V.rt[d] = [...B.values()].sort((a, b) => a.net - b.net || a.len - b.len);
  }
  top(R, a, noLocal) { let b = null; for (const r of R) if (inNet(a, r.net, r.len) && !(noLocal && r.k === 'L') && (!b || r.len > b.len || (r.len === b.len && r.ad < b.ad))) b = r; return b; }
  // ---------- voqealar ----------
  ev(o) { if (this.E.length < MAXEV) this.E.push(o); else this.ortiq = true; }
  ish(d, f, n, ...m) { if (n === 'tashla' && /mening manzilim emas|e'tiborsiz qoldir|DHCP server emas|boshqa kompyuter uchun|boshqa qurilma uchun|allaqachon tanlangan|boshqa DHCP serverni/.test(m.at(-1))) n = 'chet'; this.ev({ k: 'i', t: this.t, d, f: cp(f), n, m }); }
  tx(d, i, f) { const p = this.V.peer.get(d + '|' + i); if (!p || !this.V.up(d, i)) return this.ish(d, f, 'tashla', `${qisqa(i)} porti ishlamayapti (kabel yo'q yoki port o'chiq).`); if (this.ortiq) return; this.ev({ k: 'u', t: this.t, a: [d, i], b: p, f: cp(f) }); this.Q.push({ t: this.t + 1, d: p[0], i: p[1], f: cp(f) }); }
  yur() {
    while (true) { while (this.Q.length && !this.ortiq) { const x = this.Q.shift(); this.t = x.t; this.rx(x.d, x.i, x.f); }
      const w = this.W.splice(0); if (!w.length || this.ortiq) break; this.t++; for (const x of w) { this.ish(x.d, x.f, 'tashla', `${x.nh} manzilining MAC'i topilmadi: ARP so'roviga hech kim javob bermadi.`); if (x.fwd) this.xato(x.d, x.f.ip, 3, 1, `${x.f.ip.src} ga "host unreachable" xabari qaytariladi.`); else this.javob({ x: 'arp', nh: x.nh }, x.f.ip); } }
  }
  rx(d, i, f) { if (this.hosts[d]) return this.hostRx(d, f); if (this.sw(d)) return this.swRx(d, i, f); const s = this.kir(d, i, f.vlan ?? null); if (!s || !s.ip) return this.ish(d, f, 'tashla', f.vlan ? `VLAN ${f.vlan} yorlig'i uchun subinterfeys topilmadi.` : `${qisqa(i)} portida IP manzil yo'q.`); this.l3Rx(d, s, f); }
  swRx(d, i, f) {
    const V = this.V, p = V.p[d][i]; if (!p?.up) return; let v; if (p.trunk) v = f.vlan ?? p.nat; else if (f.vlan != null) return this.ish(d, f, 'tashla', `${qisqa(i)} access port, lekin kadr VLAN ${f.vlan} yorlig'i bilan keldi.`); else v = p.acc;
    if (!V.vl[d].has(v)) return this.ish(d, f, 'tashla', `VLAN ${v} bu switch'da yaratilmagan.`); if (!this.olib(p, v)) return this.ish(d, f, 'tashla', `VLAN ${v} ${qisqa(i)} trunk portining ruxsat ro'yxatida yo'q.`); if (this.yopiq(v).b.has(d + '|' + i)) return;
    const q = this.devs[d], M = this.mac[d] ||= new Map(), m = [], k = v + '|' + f.s, o = M.get(k); if (o !== i) m.push(`${f.s} manzili ${qisqa(i)} portida ekanini eslab qoldi (VLAN ${v}).`); M.set(k, i);
    if (f.ip?.udp?.sp === 67 && q.g.includes('ip dhcp snooping') && q.g.some(x => x.startsWith('ip dhcp snooping vlan ') && vset(x.split(' ')[4]).has(v)) && !p.trust) return this.ish(d, f, 'tashla', `DHCP Snooping: ${qisqa(i)} ishonchli port emas, DHCP server javobi to'sildi.`);
    const s = V.l3[d].find(x => x.svi === v && x.up), mine = s && f.d === s.mac || V.l3[d].some(x => x.hs?.act && x.svi === v && x.hs.mac === f.d); this.swOut(d, v, f, i, m, mine ? [] : null); if (s && (mine || f.d === BC)) this.l3Rx(d, s, { ...f, vlan: null });
  }
  swOut(d, v, f, from, m, only) {
    const V = this.V, g = { ...f }; delete g.vlan; if (only) { if (m.length) this.ish(d, f, 'ok', ...m, "Kadr switch'ning o'ziga (SVI) kelgan."); return; }
    const M = this.mac[d] ||= new Map(), ok = i => { const p = V.p[d][i]; return i !== from && p.up && this.olib(p, v) && !this.yopiq(v).b.has(d + '|' + i); }, kn = f.d !== BC && M.get(v + '|' + f.d); let O;
    if (kn) { if (kn === from) return this.ish(d, f, 'tashla', ...m, "Qabul qiluvchi shu portning o'zida, uzatish kerak emas."); O = ok(kn) ? [kn] : []; m.push(`${f.d} MAC jadvalida bor: faqat ${qisqa(kn)} portiga uzatildi.`); } else { O = Object.keys(V.p[d]).filter(ok); m.push(f.d === BC ? `Broadcast: VLAN ${v} dagi qolgan portlarga tarqatildi (${O.map(qisqa).join(', ') || "boshqa port yo'q"}).` : `${f.d} jadvalda yo'q: VLAN ${v} ning hamma portiga tarqatildi (${O.map(qisqa).join(', ') || "boshqa port yo'q"}).`); }
    for (const i of O) if (V.p[d][i].trunk && v !== V.p[d][i].nat) { m.push(`Trunk ${qisqa(i)}: 802.1Q yorlig'i VLAN ${v} qo'yildi.`); break; } this.ish(d, f, O.length ? 'ok' : 'tashla', ...m);
    for (const i of O) { const p = V.p[d][i]; this.tx(d, i, p.trunk && v !== p.nat ? { ...g, vlan: v } : g); }
  }
  chiq(d, s, f) { if (s.svi) { const g = { ...f }; this.swOut(d, s.svi, g, null, [], null); } else this.tx(d, s.phys, s.vlan && !s.native ? { ...f, vlan: s.vlan } : f); }
  // L3 qurilma
  ega(d, a) { return this.V.l3[d].some(i => i.up && (i.ip === a || (i.hs?.act && i.hs.ip === a))); }
  l3Rx(d, s, f) {
    const q = this.devs[d], own = f.d === s.mac || (s.hs?.act && f.d === s.hs.mac); if (f.d !== BC && !own) return this.ish(d, f, 'tashla', `Kadr boshqa MAC'ga (${f.d}) yo'llangan, router uni e'tiborsiz qoldirdi.`); const A = this.arp[d] ||= new Map();
    if (f.arp) { const a = f.arp, nb = inNet(a.sip, s.net, s.len); if (a.op === 1) { const vip = s.hs?.act && s.hs.ip === a.tip, st = this.statNat(d).some(x => x.ig === a.tip); let who = a.tip === s.ip || st ? s.mac : vip ? s.hs.mac : null, pr = ''; if (!who && q.type !== 'switch') { const r = this.top(this.marshrut(d), a.tip); if (r && r.out && r.out !== s && r.k !== 'L') { who = s.mac; pr = ' (proxy ARP: manzil boshqa tarmoqda, lekin router yo\'lni biladi)'; } }
        if (!who) return this.ish(d, f, 'tashla', `ARP so'rovi ${a.tip} haqida, bu mening manzilim emas.`); if (nb) A.set(a.sip, { m: a.smac, i: s.n }); this.ish(d, f, 'qabul', `"${a.tip} kimda?" so'roviga javob beradi: ${who}${pr}.`); return this.chiq(d, s, { s: who, d: a.smac, arp: { op: 2, smac: who, sip: a.tip, tmac: a.smac, tip: a.sip } }); }
      if (nb) A.set(a.sip, { m: a.smac, i: s.n }); this.ish(d, f, 'qabul', `ARP jadvaliga yozdi: ${a.sip} = ${a.smac}.`); return this.kutgan(d, a.sip, a.smac); }
    const p = cp(f.ip), m = []; if (s.in) { const r = aclTest(q, s.in, p); if (r) { if (!r.ok) { this.ish(d, f, 'tashla', `Kirishdagi ACL ${s.in} to'sdi: ${r.l}.`); return this.xato(d, p, 3, 13); } m.push(`Kirishdagi ACL ${s.in} ruxsat berdi: ${r.l}.`); } }
    if (p.udp && (p.udp.dp === 67 || p.udp.dp === 68)) return this.dhcpRx(d, s, f, p, m);
    if (s.natS === 'out') { const t = this.natIn(d, p); if (t) m.push(t); }
    if (this.ega(d, p.dst)) return this.local(d, s, f, p, m); if (p.dst === '255.255.255.255' || (s.len < 31 && p.dst === toS(s.net + 2 ** (32 - s.len) - 1))) return this.ish(d, f, 'qabul', 'Broadcast paketni oldi, boshqa tarmoqqa uzatmaydi.');
    if (q.type === 'switch' && !q.g.includes('ip routing')) return this.ish(d, f, 'tashla', "ip routing yoqilmagan, switch paketni boshqa tarmoqqa uzatmaydi.");
    if (p.ttl <= 1) { this.ish(d, f, 'tashla', ...m, 'TTL 1 dan 0 ga tushdi, paket tashlandi.', `${p.src} ga "time exceeded" xabari qaytariladi.`); return this.xato(d, p, 11, 0); }
    const r = this.top(this.marshrut(d), p.dst); if (!r) { this.ish(d, f, 'tashla', ...m, `Marshrut jadvalida ${p.dst} uchun yo'l yo'q.`); return this.xato(d, p, 3, 0); } if (r.nul) return this.ish(d, f, 'tashla', ...m, `Yo'l Null0 ga ko'rsatilgan, paket ataylab tashlandi.`);
    p.ttl--; m.push(`Yo'l tanlandi: ${toS(r.net)}/${r.len} (${r.k}), ${qisqa(r.out.n)}${r.via ? ` orqali ${r.via}` : ', bevosita ulangan'}.`, `TTL ${p.ttl + 1} dan ${p.ttl} ga tushdi.`);
    if (s.natS === 'in' && r.out.natS === 'out') { const t = this.natOut(d, p); if (t) m.push(t); }
    if (r.out.out) { const a = aclTest(q, r.out.out, p); if (a) { if (!a.ok) { this.ish(d, f, 'tashla', ...m, `Chiqishdagi ACL ${r.out.out} to'sdi: ${a.l}.`); return this.xato(d, cp(f.ip), 3, 13); } m.push(`Chiqishdagi ACL ${r.out.out} ruxsat berdi: ${a.l}.`); } }
    const nh = r.via || p.dst, c = A.get(nh); m.push(c ? `Yangi kadr: manba MAC ${r.out.mac}, manzil MAC ${c.m}.` : `${nh} ning MAC'i noma'lum, avval ARP so'raydi.`); this.ish(d, f, 'ok', ...m); this.yubor(d, r.out, nh, p, true);
  }
  yubor(d, s, nh, p, fwd) { const A = this.arp[d] ||= new Map(), c = A.get(nh), f = { s: s.mac, d: c?.m, ip: p }; if (c) return this.chiq(d, s, f); const w = this.W.some(x => x.d === d && x.nh === nh); this.W.push({ d, s, nh, f, fwd }); if (!w) this.chiq(d, s, { s: s.mac, d: BC, arp: { op: 1, smac: s.mac, sip: s.ip, tmac: '00:00:00:00:00:00', tip: nh } }); }
  kutgan(d, a, m) { const L = this.W.filter(x => x.d === d && x.nh === a); this.W = this.W.filter(x => !L.includes(x)); for (const x of L) { x.f.d = m; this.hosts[d] ? this.tx(d, 'Ethernet0', x.f) : this.chiq(d, x.s, x.f); } }
  xato(d, p, t, c) { if (p.icmp && p.icmp.t !== 8 && p.icmp.t !== 0) return; if (toN(p.src) === 0) return; const r = this.top(this.marshrut(d), p.src); if (!r?.out) return; this.yubor(d, r.out, r.via || p.src, this.pkt({ src: r.out.ip, dst: p.src, ttl: 255, icmp: { t, c, asl: cp(p) } })); }
  pkt(o) { return { id: this.seq = (this.seq + 1) % 65536, ...o }; }
  local(d, s, f, p, m) {
    if (p.icmp?.t === 8) { this.ish(d, f, 'qabul', ...m, "Manzil o'zimniki. Echo so'roviga echo javobi yuboraman."); return this.orqaga(d, p, { ttl: 255, icmp: { ...p.icmp, t: 0 } }); }
    if (p.icmp) { this.ish(d, f, 'qabul', ...m, icmpNom(p.icmp) + ' keldi.'); return this.icmpJ(d, p); }
    if (p.tcp) return this.tcpRx(d, f, p, m); this.ish(d, f, 'qabul', ...m, "Paket qurilmaning o'ziga keldi.");
  }
  orqaga(d, p, o) { const y = this.pkt({ src: p.dst, dst: p.src, ...o }); this.jonat(d, y); }
  jonat(d, p) { // qurilmaning o'zi yaratgan paket
    const h = this.hosts[d]; if (!h) { const r = this.top(this.marshrut(d), p.dst); if (!r || r.nul) { this.ish(d, { ip: p }, 'tashla', `Marshrut jadvalida ${p.dst} uchun yo'l yo'q.`); return this.javob({ x: 'yol' }, p); } p.src ||= r.out.ip; return this.yubor(d, r.out, r.via || p.dst, p); }
    p.src ||= h.ip; const l = plen(h.mask), lo = inNet(p.dst, netOf(toN(h.ip), l), l), nh = lo ? p.dst : h.gw, s = { mac: macOf(d, 'Ethernet0'), ip: h.ip, n: 'Ethernet0' }, f = { s: s.mac, ip: p };
    if (!nh || !isIp(nh)) { this.ish(d, f, 'tashla', `${p.dst} boshqa tarmoqda, lekin gateway kiritilmagan.`); return this.javob({ x: 'gw' }, p); }
    const A = this.arp[d] ||= new Map(), c = A.get(nh); this.ish(d, { ...f, d: c?.m }, 'ok', lo ? `${p.dst} o'z tarmog'imda (${toS(netOf(toN(h.ip), l))}/${l}), to'g'ridan-to'g'ri yuboraman.` : `${p.dst} boshqa tarmoqda, gateway ${nh} ga yuboraman.`, c ? `Manzil MAC ARP jadvalida bor: ${c.m}.` : `${nh} ning MAC'i noma'lum, avval ARP so'rayman.`);
    if (c) return this.tx(d, 'Ethernet0', { ...f, d: c.m }); const w = this.W.some(x => x.d === d && x.nh === nh); this.W.push({ d, s, nh, f }); if (!w) this.tx(d, 'Ethernet0', { s: s.mac, d: BC, arp: { op: 1, smac: s.mac, sip: h.ip, tmac: '00:00:00:00:00:00', tip: nh } });
  }
  // Kompyuter va server
  hostRx(d, f) {
    const h = this.hosts[d], me = macOf(d, 'Ethernet0'); if (f.vlan != null) return this.ish(d, f, 'tashla', `Kadrda VLAN ${f.vlan} yorlig'i bor, oddiy kompyuter uni tushunmaydi.`); if (f.d !== BC && f.d !== me) return this.ish(d, f, 'tashla', `Kadr boshqa MAC'ga (${f.d}) yo'llangan, e'tiborsiz qoldirdi.`); const A = this.arp[d] ||= new Map();
    if (f.arp) { const a = f.arp; if (a.op === 1) { if (!h.ip || a.tip !== h.ip) return this.ish(d, f, 'tashla', `ARP so'rovi ${a.tip} haqida, bu mening manzilim emas.`); A.set(a.sip, { m: a.smac }); this.ish(d, f, 'qabul', `"${a.tip} kimda?" so'roviga javob beradi: ${me}.`); return this.tx(d, 'Ethernet0', { s: me, d: a.smac, arp: { op: 2, smac: me, sip: h.ip, tmac: a.smac, tip: a.sip } }); } A.set(a.sip, { m: a.smac }); this.ish(d, f, 'qabul', `ARP jadvaliga yozdi: ${a.sip} = ${a.smac}.`); return this.kutgan(d, a.sip, a.smac); }
    const p = f.ip; if (p.udp?.dp === 68) return this.dhcpH(d, f, p); if (p.udp?.dp === 67) return this.ish(d, f, 'tashla', "DHCP so'rovi, bu qurilma DHCP server emas."); if (p.dst !== h.ip) return this.ish(d, f, 'tashla', `Paket ${p.dst} ga, mening manzilim ${h.ip || "yo'q"}.`);
    if (p.icmp?.t === 8) { this.ish(d, f, 'qabul', "Echo so'rovi yetib keldi, echo javobi yuboraman."); return this.orqaga(d, p, { ttl: h.type === 'server' ? 64 : 128, icmp: { ...p.icmp, t: 0 } }); } if (p.icmp) { this.ish(d, f, 'qabul', icmpNom(p.icmp) + ' keldi.'); return this.icmpJ(d, p); } if (p.tcp) return this.tcpRx(d, f, p, []);
  }
  icmpJ(d, p) { if (p.icmp.t === 0) return this.javob({ ok: 1, src: p.src, ttl: p.ttl, t: this.t }, p, d); this.javob({ x: p.icmp.t === 11 ? 'ttl' : 'uzoq', c: p.icmp.c, src: p.src, t: this.t }, p.icmp.asl, d); }
  javob(r, p) { if (!this.N || this.N.r) return; const n = this.N, o = p?.icmp && p.icmp.id === n.id && p.icmp.q === n.q || p?.tcp && (p.tcp.sp === n.sp || p.tcp.dp === n.sp) || !p?.icmp && !p?.tcp || p?.nat; if (o) n.r = r; }
  tcpRx(d, f, p, m) {
    const t = p.tcp, h = this.hosts[d], q = this.devs[d], ochiq = h ? h.type === 'server' && (h.xizmat || [80, 443]).includes(t.dp) : t.dp === 22 && q.g.some(x => x.startsWith('crypto key')) && [...q.s].some(([k, v]) => k.startsWith('line vty') && !v.some(x => /^transport input (telnet|none)$/.test(x))), ans = (fl, o = {}) => this.orqaga(d, p, { ttl: h ? (h.type === 'server' ? 64 : 128) : 255, tcp: { sp: t.dp, dp: t.sp, fl, sq: t.ak || 0, ak: t.sq + (t.data?.length || 0) + (/SYN|FIN/.test(t.fl) ? 1 : 0), ...o } });
    if (t.fl === 'SYN') { if (!ochiq) { this.ish(d, f, 'qabul', ...m, `${t.dp}-portda hech qanday xizmat yo'q, RST bilan rad etadi.`); return ans('RST,ACK'); } this.ish(d, f, 'qabul', ...m, `${t.dp}-port ochiq, SYN-ACK bilan javob beradi.`); return ans('SYN,ACK', { sq: 5000 }); }
    if (t.fl === 'SYN,ACK') { this.ish(d, f, 'qabul', ...m, 'Ulanish qabul qilindi, ACK bilan yakunlaydi.'); if (t.sp !== 80) this.javob({ ok: 1, src: p.src, ttl: p.ttl, t: this.t }, p); ans('ACK'); if (t.sp === 80) ans('PSH,ACK', { data: `GET / HTTP/1.1\r\nHost: ${p.src}\r\n\r\n` }); return; }
    if (/RST/.test(t.fl)) { this.ish(d, f, 'qabul', ...m, 'Ulanish rad etildi (RST).'); return this.javob({ x: 'rst', src: p.src }, p); }
    if (t.data?.startsWith('GET')) { this.ish(d, f, 'qabul', ...m, "Veb so'rovni oldi, sahifani yuboradi."); return ans('PSH,ACK', { data: 'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 14\r\n\r\n<h1>Salom</h1>' }); }
    if (t.data?.startsWith('HTTP')) { this.ish(d, f, 'qabul', ...m, 'Veb sahifa yetib keldi: 200 OK.'); this.javob({ ok: 1, src: p.src, ttl: p.ttl, t: this.t }, p); return ans('ACK'); }
    this.ish(d, f, 'qabul', ...m, 'TCP tasdig\'ini (ACK) oldi.');
  }
  // NAT
  statNat(d) { return this.devs[d].g.map(x => { let m = /^ip nat inside source static (\d\S+) (\S+)$/.exec(x); if (m) return { il: m[1], ig: m[2] }; m = /^ip nat inside source static tcp (\S+) (\d+) (\S+) (\d+)$/.exec(x); return m && { il: m[1], ilp: +m[2], ig: m[3], igp: +m[4], pr: 'tcp' }; }).filter(Boolean); }
  natOut(d, p) {
    const src = p.src, pr = p.icmp ? 'icmp' : p.tcp ? 'tcp' : 'udp', x = p.tcp || p.udp, port = p.icmp ? p.icmp.id : x?.sp, st = this.statNat(d).find(s => s.il === src && (!s.pr || (s.pr === pr && s.ilp === port)));
    const T = this.nat[d] ||= [], put = (ig, igp) => { p.src = ig; if (p.icmp && igp !== undefined && p.icmp.id !== undefined) p.icmp.id = igp; else if (x) x.sp = igp ?? x.sp; return `NAT: manba ${src}:${port ?? ''} o'rniga ${ig}:${igp ?? port ?? ''} yozildi.`; };
    if (st) return put(st.ig, st.igp); if (port === undefined) return null;
    for (const g of this.devs[d].g) { const m = /^ip nat inside source list (\S+) interface (\S+) overload$/.exec(g); if (!m) continue; if (!aclTest(this.devs[d], m[1], p)?.ok) continue; const i = this.V.l3[d].find(y => y.n === m[2]); if (!i?.ip) continue; let e = T.find(y => y.pr === pr && y.il === src && y.ilp === port); if (!e) { let gp = port; while (T.some(y => y.pr === pr && y.igp === gp)) gp++; T.push(e = { pr, il: src, ilp: port, ig: i.ip, igp: gp, og: p.dst }); } return put(e.ig, e.igp); } return null;
  }
  natIn(d, p) {
    const T = this.nat[d] || [], inn = p.icmp?.asl, pr = p.icmp && !inn ? 'icmp' : p.tcp ? 'tcp' : p.udp ? 'udp' : '', x = p.tcp || p.udp, old = p.dst;
    if (inn) { const ipx = inn.icmp ? 'icmp' : inn.tcp ? 'tcp' : 'udp', y = inn.tcp || inn.udp, e = T.find(z => z.pr === ipx && z.ig === inn.src && z.igp === (inn.icmp ? inn.icmp.id : y?.sp)); if (!e) return null; inn.src = e.il; if (inn.icmp) inn.icmp.id = e.ilp; else y.sp = e.ilp; p.dst = e.il; return `NAT: manzil ${old} o'rniga ${e.il} yozildi.`; }
    const port = p.icmp ? p.icmp.id : x?.dp, e = T.find(z => z.pr === pr && z.ig === p.dst && z.igp === port) || this.statNat(d).find(s => s.ig === p.dst && (!s.pr || (s.pr === pr && s.igp === port))); if (!e) return null; p.dst = e.il; if (e.ilp !== undefined) { if (p.icmp) p.icmp.id = e.ilp; else x.dp = e.ilp; } return `NAT: manzil ${old}:${port ?? ''} o'rniga ${e.il}:${e.ilp ?? port ?? ''} yozildi.`;
  }
  // DHCP
  havza(d, net) { const q = this.devs[d]; for (const [k, L] of q.s) { if (!k.startsWith('ip dhcp pool ')) continue; const n = L.find(x => x.startsWith('network '))?.split(' '); if (n && inNet(net, netOf(toN(n[1]), plen(n[2])), plen(n[2]))) return { net: netOf(toN(n[1]), plen(n[2])), len: plen(n[2]), gw: L.find(x => x.startsWith('default-router '))?.split(' ')[1] || '', dns: L.find(x => x.startsWith('dns-server '))?.split(' ')[1] || '' }; } return null; }
  taklif(d, h, mac) { const L = this.lease[d] ||= [], o = L.find(x => x.mac === mac && inNet(x.ip, h.net, h.len)); if (o) return o.ip; const X = this.devs[d].g.filter(x => x.startsWith('ip dhcp excluded-address ')).map(x => x.split(' ').slice(3).map(toN)), /* server taklifdan oldin ping bilan band manzilni aniqlaydi */ own = new Set([...Object.values(this.V.l3).flat().filter(i => i.up).map(i => i.ip), ...Object.values(this.hosts).filter(y => !y.dhcp).map(y => y.ip)]); for (let a = h.net + 1; a < h.net + Math.min(2 ** (32 - h.len), 70000) - 1; a++) { const s = toS(a); if (X.some(([p, r]) => a >= p && a <= (r ?? p)) || own.has(s) || L.some(y => y.ip === s)) continue; return s; } return null; }
  dhcpRx(d, s, f, p, m) {
    const b = p.udp.dhcp; if (p.udp.dp === 67 && (b.op === 'DISCOVER' || b.op === 'REQUEST')) { const key = b.gi || s.ip, h = this.havza(d, key); if (h && (!p.dst.startsWith('255') || !b.gi)) { if (b.op === 'REQUEST' && b.sid && !this.ega(d, b.sid)) return this.ish(d, f, 'tashla', "Mijoz boshqa DHCP serverni tanladi."); const a = this.taklif(d, h, b.mac); if (!a) return this.ish(d, f, 'tashla', "DHCP havzasida bo'sh manzil qolmagan."); if (b.op === 'REQUEST') { const L = this.lease[d] ||= []; if (!L.some(x => x.ip === a)) L.push({ ip: a, mac: b.mac }); }
        this.ish(d, f, 'qabul', b.op === 'DISCOVER' ? `DHCP havzasidan ${a} manzilini taklif qiladi.` : `${a} manzilini shu mijozga biriktirdi.`); const r = { op: b.op === 'DISCOVER' ? 'OFFER' : 'ACK', mac: b.mac, ip: a, mask: maskOf(h.len), gw: h.gw, dns: h.dns, gi: b.gi, x: b.x }; if (b.gi) { r.sid = s.ip; return this.jonat(d, this.pkt({ src: s.ip, dst: b.gi, ttl: 255, udp: { sp: 67, dp: 67, dhcp: r } })); } r.sid = s.ip; return this.chiq(d, s, { s: s.mac, d: BC, ip: this.pkt({ src: s.ip, dst: '255.255.255.255', ttl: 255, udp: { sp: 67, dp: 68, dhcp: r } }) }); }
      if (!b.gi && s.help.length) { this.ish(d, f, 'ok', ...m, `DHCP relay: broadcast so'rovni ${s.help.join(', ')} serveriga unicast qilib uzatadi.`); for (const a of s.help) this.jonat(d, this.pkt({ src: s.ip, dst: a, ttl: 255, udp: { sp: 67, dp: 67, dhcp: { ...b, gi: s.ip } } })); return; }
      if (b.gi && !this.ega(d, p.dst)) return this.otkaz(d, s, f, p); return this.ish(d, f, 'tashla', `${key} tarmog'i uchun DHCP havzasi ham, ip helper-address ham yo'q.`); }
    if (b.gi && this.ega(d, b.gi) && p.udp.dp === 67) { const o = this.V.l3[d].find(i => i.ip === b.gi); this.ish(d, f, 'ok', "DHCP relay: server javobini mijoz tarmog'iga uzatadi."); return this.chiq(d, o, { s: o.mac, d: BC, ip: this.pkt({ src: o.ip, dst: '255.255.255.255', ttl: 255, udp: { sp: 67, dp: 68, dhcp: b } }) }); }
    if (this.ega(d, p.dst) || p.dst === '255.255.255.255') return this.ish(d, f, 'tashla', 'Bu DHCP xabari boshqa qurilma uchun.'); return this.otkaz(d, s, f, p);
  }
  otkaz(d, s, f, p) { const r = this.top(this.marshrut(d), p.dst); if (!r?.out || p.ttl <= 1) return this.ish(d, f, 'tashla', `Marshrut jadvalida ${p.dst} uchun yo'l yo'q.`); p.ttl--; this.ish(d, f, 'ok', `Yo'l tanlandi: ${toS(r.net)}/${r.len}, ${qisqa(r.out.n)}.`); this.yubor(d, r.out, r.via || p.dst, p, true); }
  dhcpH(d, f, p) { const b = p.udp.dhcp, me = macOf(d, 'Ethernet0'); if (b.mac !== me || !this.N?.dhcp || this.N.d !== d) return this.ish(d, f, 'tashla', 'Bu DHCP xabari boshqa kompyuter uchun.'); if (b.op === 'OFFER') { if (this.N.of) return this.ish(d, f, 'tashla', 'Birinchi taklif allaqachon tanlangan.'); this.N.of = 1; this.ish(d, f, 'qabul', `${b.ip} taklifini oldi, shu manzilni so'raydi (REQUEST).`); return this.tx(d, 'Ethernet0', { s: me, d: BC, ip: this.pkt({ src: '0.0.0.0', dst: '255.255.255.255', ttl: 128, udp: { sp: 68, dp: 67, dhcp: { op: 'REQUEST', mac: me, req: b.ip, sid: b.sid, x: b.x } } }) }); }
    Object.assign(this.hosts[d], { ip: b.ip, mask: b.mask, gw: b.gw, dns: b.dns, dhcp: true }); this.ish(d, f, 'qabul', `Manzil olindi: ${b.ip}, mask ${b.mask}, gateway ${b.gw || "yo'q"}.`); this.N.r = { ok: 1, src: b.sid }; }
  // ---------- amallar ----------
  bosh(n) { this.ko(); this.E = []; this.Q = []; this.W = []; this.t = 0; this.ortiq = false; this.N = n; }
  tugat() { this.yur(); return { E: this.E, r: this.N.r || { x: 'vaqt' }, ortiq: this.ortiq }; }
  tayyor(d) { const h = this.hosts[d]; if (!h) return this.devs[d] ? null : 'Bunday qurilma yo\'q.'; return !isIp(h.ip || '') || !isMask(h.mask || '') ? `${d} ga IP manzil va mask berilmagan.` : null; }
  ping(d, dst, ttl, src) { const x = this.tayyor(d); if (x) return { E: [], r: { x: 'ip' }, m: x }; this.ids = (this.ids || 0) + 1; const id = 256 + this.ids % 60000, q = this.ids % 65536; this.bosh({ id, q }); if (this.hosts[d] ? this.hosts[d].ip === dst : this.ega(d, dst)) return { E: [], r: { ok: 1, src: dst, ttl: 255, t: 0 } }; const h = this.hosts[d]; this.jonat(d, this.pkt({ src, dst, ttl: ttl || (h ? (h.type === 'server' ? 64 : 128) : 255), icmp: { t: 8, c: 0, id, q } })); return this.tugat(); }
  tcp(d, dst, dp) { const x = this.tayyor(d); if (x) return { E: [], r: { x: 'ip' }, m: x }; const sp = 49152 + (this.ids = (this.ids || 0) + 1) % 16000; this.bosh({ sp }); this.jonat(d, this.pkt({ dst, ttl: this.hosts[d] ? 128 : 255, tcp: { sp, dp, fl: 'SYN', sq: 1000, ak: 0 } })); return this.tugat(); }
  iz(d, dst, max = 15) { const R = []; let E = [], t0 = 0; for (let t = 1; t <= max; t++) { const r = this.ping(d, dst, t); if (r.m) return r; for (const e of r.E) E.push({ ...e, t: e.t + t0 }); t0 += (r.E.at(-1)?.t || 0) + 2; R.push(r.r); if (r.r.ok || (r.r.x !== 'ttl' && r.r.x !== 'vaqt')) return { E, R, r: r.r }; if (R.length > 2 && R.slice(-3).every(x => x.x === 'vaqt')) break; } return { E, R, r: R.at(-1) }; }
  dhcp(d) { const h = this.hosts[d], me = macOf(d, 'Ethernet0'); Object.assign(h, { ip: '', mask: '', gw: '', dns: '', dhcp: true }); this.tozala(); this.ids = (this.ids || 0) + 1; this.bosh({ dhcp: 1, d }); const f = { s: me, d: BC, ip: this.pkt({ src: '0.0.0.0', dst: '255.255.255.255', ttl: 128, udp: { sp: 68, dp: 67, dhcp: { op: 'DISCOVER', mac: me, x: 0x7a000000 + this.ids } } }) }; this.ish(d, f, 'ok', "Manzilim yo'q. DHCP serverni broadcast bilan qidiraman (DISCOVER)."); this.tx(d, 'Ethernet0', f); return this.tugat(); }
  // ---------- buyruq qatori ----------
  static NAQSH = ['ping <ip>', 'traceroute <ip>', 'show ip arp', 'show mac address-table', 'show ip nat translations', 'show ip ospf neighbor', 'show ip eigrp neighbors', 'show ip dhcp binding', 'show spanning-tree', 'show standby brief'].map(x => ({ t: x.split(' ') }));
  ios(d, c) { // q.exec dan chaqiriladi; undefined — bu buyruq menga tegishli emas
    const V = this.ko(), w = c.split(' '), pad = (...a) => a.map(([s, n]) => String(s).padEnd(n)).join('').trimEnd();
    if (w[0] === 'ping') { const L = []; for (let i = 0; i < 5; i++) { const r = this.ping(d, w[1]); if (!i) this.oxir?.(r); L.push(r.r.ok ? '!' : r.r.x === 'uzoq' ? 'U' : '.'); } const n = L.filter(x => x === '!').length; return `Type escape sequence to abort.\nSending 5, 100-byte ICMP Echos to ${w[1]}, timeout is 2 seconds:\n${L.join('')}\nSuccess rate is ${n * 20} percent (${n}/5)`; }
    if (w[0] === 'traceroute') { const r = this.iz(d, w[1]); this.oxir?.(r); return `Type escape sequence to abort.\nTracing the route to ${w[1]}\n` + (r.R || []).map((x, i) => `  ${i + 1} ${x.src || '*  *  *'}${x.x === 'uzoq' ? ' !H' : ''}`).join('\n'); }
    if (c === 'show ip arp') { const O = V.l3[d].filter(i => i.up && i.ip).map(i => pad(['Internet', 10], [i.ip, 17], ['-', 12], [ciscoMac(i.mac), 17], ['ARPA', 7], [i.n, 0])); for (const [a, x] of this.arp[d] || []) O.push(pad(['Internet', 10], [a, 17], ['0', 12], [ciscoMac(x.m), 17], ['ARPA', 7], [x.i, 0])); return 'Protocol  Address          Age (min)   Hardware Addr    Type   Interface\n' + O.join('\n'); }
    if (c === 'show mac address-table') { if (!this.sw(d)) return "% Invalid input detected at '^' marker."; return 'Vlan    Mac Address       Type        Ports\n----    -----------       --------    -----\n' + [...(this.mac[d] || [])].map(([k, i]) => { const [v, m] = k.split('|'); return pad([v.padStart(4), 8], [ciscoMac(m), 18], ['DYNAMIC', 12], [i.replace('GigabitEthernet', 'Gi').replace('FastEthernet', 'Fa'), 0]); }).join('\n'); }
    if (c === 'show ip nat translations') return pad(['Pro', 5], ['Inside global', 23], ['Inside local', 23], ['Outside global', 0]) + '\n' + this.statNat(d).map(x => pad([x.pr || '---', 5], [x.ig + (x.igp ? ':' + x.igp : ''), 23], [x.il + (x.ilp ? ':' + x.ilp : ''), 23], ['---', 0])).concat((this.nat[d] || []).map(x => pad([x.pr, 5], [x.ig + ':' + x.igp, 23], [x.il + ':' + x.ilp, 23], [x.og, 0]))).join('\n');
    if (c === 'show ip ospf neighbor') return pad(['Neighbor ID', 16], ['State', 12], ['Address', 16], ['Interface', 0]) + '\n' + V.nb.filter(n => n.d === d && n.t === 'ospf').map(n => pad([n.rid, 16], ['FULL', 12], [n.via, 16], [n.out.n, 0])).join('\n');
    if (c === 'show ip eigrp neighbors') return pad(['H', 4], ['Address', 24], ['Interface', 0]) + '\n' + V.nb.filter(n => n.d === d && n.t === 'eigrp').map((n, i) => pad([i, 4], [n.via, 24], [n.out.n, 0])).join('\n');
    if (c === 'show ip dhcp binding') return pad(['IP address', 18], ['Hardware address', 20], ['Type', 0]) + '\n' + (this.lease[d] || []).map(x => pad([x.ip, 18], [ciscoMac(x.mac), 20], ['Automatic', 0])).join('\n');
    if (c === 'show standby brief') return pad(['Interface', 22], ['Grp', 5], ['Pri', 5], ['State', 10], ['Virtual IP', 0]) + '\n' + V.l3[d].filter(i => i.hs).map(i => pad([i.n, 22], [i.hs.g, 5], [i.hs.pr, 5], [!i.up ? 'Init' : i.hs.act ? 'Active' : 'Standby', 10], [i.hs.ip, 0])).join('\n');
    if (c === 'show spanning-tree') { if (!this.sw(d)) return "% Invalid input detected at '^' marker."; return [...V.vl[d]].sort((a, b) => a - b).map(v => { const s = this.yopiq(v), P = Object.entries(V.p[d]).filter(([, p]) => p.up && this.olib(p, v)); return P.length ? `VLAN${String(v).padStart(4, '0')}\n  Root: ${s.root}${s.root === d ? ' (This bridge is the root)' : ''}\n` + P.map(([i]) => { const b = s.b.has(d + '|' + i); return '  ' + pad([i, 24], [b ? 'Altn' : s.rp[d] === i ? 'Root' : 'Desg', 6], [b ? 'BLK' : 'FWD', 0]); }).join('\n') : ''; }).filter(Boolean).join('\n\n'); }
    if (c === 'show ip interface brief') return 'Interface'.padEnd(24) + 'IP-Address'.padEnd(17) + 'OK? Method Status'.padEnd(34) + 'Protocol\n' + Object.entries(V.raw[d]).map(([n, v]) => { const a = v.find(x => x.startsWith('ip address '))?.split(' ')[2], dn = v.includes('shutdown'), l = V.l3[d].find(i => i.n === n), u = l ? l.up : V.p[d]?.[n]?.up || V.up(d, n); return n.padEnd(24) + (a || 'unassigned').padEnd(17) + ('YES ' + (a ? 'manual ' : 'unset  ') + (dn ? 'administratively down' : u ? 'up' : 'down')).padEnd(34) + (u && !dn ? 'up' : 'down'); }).join('\n');
    if (c === 'show ip route') { const R = this.marshrut(d), g = R.find(r => !r.len && r.k !== 'GW'); return "Codes: L - local, C - connected, S - static, D - EIGRP, O - OSPF, IA - OSPF inter area\n       * - candidate default\n\n" + (g ? `Gateway of last resort is ${g.hv || g.via || g.out?.n} to network 0.0.0.0\n\n` : 'Gateway of last resort is not set\n\n') + R.filter(r => r.k !== 'GW').map(r => `${r.k.padEnd(6)}${toS(r.net)}/${r.len}` + (r.nul ? ' is directly connected, Null0' : 'CL'.includes(r.k) || !r.via ? ` is directly connected, ${r.out.n}` : ` [${r.ad}/${r.m}] via ${r.hv || r.via}, ${r.out.n}`)).join('\n'); }
  }
  pc(d, line) { // kompyuterning buyruq qatori
    const h = this.hosts[d], w = line.trim().split(/\s+/), c = (w[0] || '').toLowerCase(); if (!c) return ''; const N = { arp: 'Destination host unreachable.', gw: 'General failure.', yol: 'Destination net unreachable.', vaqt: 'Request timed out.', ttl: 'TTL expired in transit.', ip: 'General failure.' }, er = r => r.x === 'uzoq' ? `Reply from ${r.src}: ${r.c === 0 ? 'Destination net unreachable.' : r.c === 13 ? 'Communication administratively prohibited.' : 'Destination host unreachable.'}` : r.x === 'ttl' ? `Reply from ${r.src}: ${N.ttl}` : N[r.x] || N.vaqt;
    if (c === 'ipconfig') { if (w[1] === '/renew') { const r = this.dhcp(d); this.oxir?.(r); return r.r.ok ? this.pc(d, 'ipconfig') : 'DHCP serverdan javob kelmadi.'; } return `\n   IPv4 Address. . . . . . : ${h.ip || "yo'q"}\n   Subnet Mask . . . . . . : ${h.mask || "yo'q"}\n   Default Gateway . . . . : ${h.gw || ''}` + (w[1] === '/all' ? `\n   Physical Address. . . . : ${macOf(d, 'Ethernet0').toUpperCase().replace(/:/g, '-')}\n   DHCP Enabled. . . . . . : ${h.dhcp ? 'Yes' : 'No'}\n   DNS Servers . . . . . . : ${h.dns || ''}` : ''); }
    if (c === 'ping' || c === 'tracert') { const a = w.find((x, i) => i && isIp(x)); if (!a) return `Yozilishi: ${c} 192.168.1.1`; if (c === 'ping') { const L = []; for (let i = 0; i < 4; i++) { const r = this.ping(d, a); if (r.m) return r.m; if (!i) this.oxir?.(r); L.push(r.r); } const n = L.filter(x => x.ok).length; return `\nPinging ${a} with 32 bytes of data:\n` + L.map(r => r.ok ? `Reply from ${r.src}: bytes=32 time<1ms TTL=${r.ttl}` : er(r)).join('\n') + `\n\nPing statistics for ${a}:\n    Packets: Sent = 4, Received = ${n}, Lost = ${4 - n} (${(4 - n) * 25}% loss)`; } const r = this.iz(d, a); if (r.m) return r.m; this.oxir?.(r); return `\nTracing route to ${a} over a maximum of 15 hops\n\n` + r.R.map((x, i) => `${String(i + 1).padStart(3)}    ${x.src ? `<1 ms    ${x.src}${x.x === 'uzoq' ? '  unreachable' : ''}` : er(x)}`).join('\n') + (r.r.ok ? '\n\nTrace complete.' : ''); }
    if (c === 'arp') return `\nInterface: ${h.ip || ''}\n  Internet Address      Physical Address\n` + [...(this.arp[d] || [])].map(([a, x]) => `  ${a.padEnd(22)}${x.m.replace(/:/g, '-')}`).join('\n');
    if (c === 'curl' || c === 'telnet' || c === 'ssh') { const m = /(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?/.exec(line); if (!m || !isIp(m[1])) return `Yozilishi: ${c} 192.168.1.1`; const p = +(m[2] || (c === 'telnet' ? w[2] || 23 : c === 'ssh' ? 22 : /https/.test(line) ? 443 : 80)), r = this.tcp(d, m[1], p); if (r.m) return r.m; this.oxir?.(r); return r.r.ok ? (p === 80 ? 'HTTP/1.1 200 OK\n\n<h1>Salom</h1>' : `${m[1]}:${p} ga ulandi.`) : r.r.x === 'rst' ? `${m[1]}:${p} ulanishni rad etdi (port yopiq).` : er(r.r); }
    if (c === 'help' || c === '?') return 'ipconfig, ipconfig /all, ipconfig /renew, ping, tracert, arp -a, curl http://IP, ssh IP, telnet IP port, cls'; return `'${w[0]}' buyrug'i topilmadi. Ro'yxat uchun help yozing.`;
  }
}
const T3 = { 0: 'tarmoqqa yo\'l yo\'q', 1: 'host topilmadi', 3: 'port yopiq', 13: 'ACL taqiqlagan' };
export const icmpNom = i => i.t === 8 ? "ICMP echo so'rovi" : i.t === 0 ? 'ICMP echo javobi' : i.t === 11 ? 'ICMP time exceeded (TTL tugadi)' : `ICMP unreachable (${T3[i.c] || i.c})`;
export const NATIJA = { vaqt: 'Javob kelmadi. Paket yoki javob yo\'lda yo\'qolgan, oxirgi qizil qadamni oching.', arp: "Qabul qiluvchi yoki gateway topilmadi: ARP so'roviga javob yo'q.", gw: 'Gateway kiritilmagan.', yol: "Qurilmada bu tarmoqqa yo'l yo'q.", ttl: "TTL tugadi, paket manzilga yetmadi.", rst: 'Manzilga yetdi, lekin port yopiq.', ip: 'IP manzil berilmagan.' };
export const natija = r => r.m || (r.r.ok ? `Yetib bordi. Javob ${r.r.src} dan keldi.` : r.r.x === 'uzoq' ? `${r.r.src} xabar berdi: ${T3[r.r.c] || 'yetib bo\'lmadi'}.` : NATIJA[r.r.x] || NATIJA.vaqt);
export const qisqacha = f => f.arp ? ['ARP', f.arp.op === 1 ? `${f.arp.tip} kimda? ${f.arp.sip} ga ayting` : `${f.arp.sip} = ${f.arp.smac}`] : f.ip.icmp ? ['ICMP', `${f.ip.src} → ${f.ip.dst}, ${icmpNom(f.ip.icmp).replace('ICMP ', '')}, TTL ${f.ip.ttl}`] : f.ip.tcp ? [f.ip.tcp.data ? 'HTTP' : 'TCP', `${f.ip.src}:${f.ip.tcp.sp} → ${f.ip.dst}:${f.ip.tcp.dp} ${f.ip.tcp.data ? f.ip.tcp.data.split('\r')[0] : f.ip.tcp.fl}`] : ['DHCP', `${f.ip.udp.dhcp.op}, ${f.ip.src} → ${f.ip.dst}`];

// ---------- Paketning haqiqiy baytlari ----------
const YUK = 'Tarmoq darslari: sinov paketi 01'; // 32 bayt
const sum16 = (b, s = 0) => { for (let i = 0; i < b.length; i += 2) s += (b[i] << 8) + (b[i + 1] || 0); while (s > 65535) s = (s & 65535) + (s >>> 16); return ~s & 65535; };
export function baytlar(f) {
  const B = [], M = []; let q; const put = (n, v, b, i = '') => { M.push({ q, n, v: String(v), i, o: B.length, l: b.length }); B.push(...b); return B.length; }, u16 = n => [n >> 8 & 255, n & 255], u32 = n => [n >>> 24, n >>> 16 & 255, n >>> 8 & 255, n & 255], mc = s => s.split(':').map(x => parseInt(x, 16)), ipb = s => s.split('.').map(Number), asc = s => [...s].map(c => c.charCodeAt(0)), hx = (n, l = 4) => '0x' + n.toString(16).padStart(l, '0');
  q = 'Ethernet II'; put('Manzil MAC', f.d || "noma'lum", mc(f.d || '00:00:00:00:00:00'), f.d === BC ? 'Broadcast: segmentdagi hamma qurilma oladi' : 'Shu kabelning narigi tomonidagi qurilma. Har routerda almashadi'); put('Manba MAC', f.s, mc(f.s), 'Kadrni shu segmentga chiqargan qurilma'); if (f.vlan != null) { put('802.1Q TPID', '0x8100', [0x81, 0], 'Kadrda VLAN yorlig\'i bor'); put('VLAN ID', f.vlan, u16(f.vlan), 'Trunk kadri qaysi VLAN\'ga tegishli'); } put('EtherType', f.arp ? '0x0806 (ARP)' : '0x0800 (IPv4)', f.arp ? [8, 6] : [8, 0], 'Ichida qaysi protokol borligi');
  if (f.arp) { const a = f.arp; q = 'ARP'; put('Tarmoq turi', 'Ethernet (1)', [0, 1]); put('Protokol', 'IPv4', [8, 0]); put('Uzunliklar', 'MAC 6, IP 4', [6, 4]); put('Amal', a.op === 1 ? "So'rov (1)" : 'Javob (2)', [0, a.op], a.op === 1 ? '"Bu IP kimda?"' : '"Menda, MAC manzilim shu"'); put('Yuboruvchi MAC', a.smac, mc(a.smac)); put('Yuboruvchi IP', a.sip, ipb(a.sip)); put('Qidirilayotgan MAC', a.op === 1 ? "noma'lum" : a.tmac, mc(a.tmac)); put('Qidirilayotgan IP', a.tip, ipb(a.tip)); }
  else ipB(f.ip);
  function ipB(p, inner) {
    const at = B.length, y = p.icmp || p.tcp || p.udp, pr = p.icmp ? 1 : p.tcp ? 6 : 17; q = inner ? 'Ichidagi asl paket' : 'IPv4'; const mark = M.length;
    put('Versiya va sarlavha', 'IPv4, 20 bayt', [0x45]); put('DSCP', '0', [0], 'Xizmat sifati (QoS) belgisi'); const L = put('Umumiy uzunlik', '', [0, 0]) - 2; put('Identifikator', p.id, u16(p.id)); put('Flaglar', "Bo'linmagan", [0, 0]); put('TTL', p.ttl, [p.ttl], 'Har router bittaga kamaytiradi, 0 bo\'lsa paket tashlanadi'); put('Protokol', { 1: 'ICMP (1)', 6: 'TCP (6)', 17: 'UDP (17)' }[pr], [pr], 'Ichidagi transport protokoli'); const C = put('Sarlavha checksum', '', [0, 0], 'Sarlavha buzilmaganini tekshiradi, TTL o\'zgargani uchun har routerda qayta hisoblanadi') - 2; put('Manba IP', p.src, ipb(p.src), 'Yo\'l davomida o\'zgarmaydi (NAT bundan mustasno)'); put('Manzil IP', p.dst, ipb(p.dst), 'Router aynan shu manzilga qarab yo\'l tanlaydi');
    const body = B.length; if (p.icmp) { const i = p.icmp; if (!inner) q = 'ICMP'; put('Turi', `${i.t} (${icmpNom(i).replace('ICMP ', '')})`, [i.t]); put('Kodi', i.c || 0, [i.c || 0]); const K = put('Checksum', '', [0, 0]) - 2; if (i.asl) { put('Zaxira', 0, [0, 0, 0, 0]); ipB(i.asl, true); } else { put('Identifikator', i.id, u16(i.id), 'Javob qaysi ping\'ga tegishli ekanini bildiradi'); put('Tartib raqami', i.q, u16(i.q)); if (!inner) put("Ma'lumot", YUK, asc(YUK), '32 bayt sinov matni'); } if (!inner) set(K, sum16(B.slice(body)), 'Checksum', 'ICMP'); }
    else { const s = p.tcp || p.udp; if (!inner) q = p.tcp ? 'TCP' : 'UDP'; put('Manba port', s.sp, u16(s.sp), 'Javob shu portga qaytadi'); put('Manzil port', s.dp, u16(s.dp), { 80: 'HTTP', 443: 'HTTPS', 22: 'SSH', 23: 'Telnet', 67: 'DHCP server', 68: 'DHCP mijoz' }[s.dp] || ''); if (inner) { put('Davomi', '4 bayt', p.tcp ? u32(s.sq) : [0, 8, 0, 0]); }
      else if (p.tcp) { const fl = { FIN: 1, SYN: 2, RST: 4, PSH: 8, ACK: 16 }, v = s.fl.split(',').reduce((a, x) => a + fl[x], 0); put('Tartib raqami', s.sq, u32(s.sq)); put('Tasdiq raqami', s.ak, u32(s.ak || 0)); put('Sarlavha uzunligi', '20 bayt', [0x50]); put('Flaglar', s.fl.replace(/,/g, ', '), [v], { SYN: 'Ulanishni boshlash', 'SYN,ACK': 'Ulanishga rozilik', ACK: 'Tasdiq', 'RST,ACK': 'Rad etish', 'PSH,ACK': "Ma'lumot bor" }[s.fl] || ''); put('Oyna', 64240, u16(64240)); const K = put('Checksum', '', [0, 0]) - 2; put('Urgent', 0, [0, 0]); if (s.data) { q = 'HTTP'; put("Ma'lumot", s.data.replace(/\r\n/g, ' ⏎ '), asc(s.data)); } set(K, sum16([...ipb(p.src), ...ipb(p.dst), 0, 6, ...u16(B.length - body), ...B.slice(body)]), 'Checksum', 'TCP'); }
      else { const U = put('Uzunlik', '', [0, 0]) - 2, K = put('Checksum', '', [0, 0]) - 2, b = s.dhcp; q = 'DHCP'; const rep = b.op === 'OFFER' || b.op === 'ACK'; put('Xabar', rep ? 'Server javobi' : "Mijoz so'rovi", [rep ? 2 : 1, 1, 6, b.gi ? 1 : 0]); put('Tranzaksiya', hx(b.x >>> 0, 8), u32(b.x), 'Savol va javobni bir-biriga bog\'laydi'); put('Vaqt va flaglar', 'Broadcast', [0, 0, 0x80, 0]); put('Mijoz IP', '0.0.0.0', [0, 0, 0, 0]); put('Taklif qilingan IP', b.ip || '0.0.0.0', ipb(b.ip || '0.0.0.0')); put('Server IP', '0.0.0.0', [0, 0, 0, 0]); put('Relay IP', b.gi || '0.0.0.0', ipb(b.gi || '0.0.0.0'), 'ip helper-address ishlagan router'); put('Mijoz MAC', b.mac, [...mc(b.mac), ...Array(10).fill(0)]); put("Bo'sh maydon", '192 bayt', Array(192).fill(0)); put('Magic cookie', '0x63825363', [0x63, 0x82, 0x53, 0x63]); put('53: xabar turi', b.op, [53, 1, { DISCOVER: 1, OFFER: 2, REQUEST: 3, ACK: 5 }[b.op]]); if (b.req) put("50: so'ralgan IP", b.req, [50, 4, ...ipb(b.req)]); if (b.sid) put('54: server', b.sid, [54, 4, ...ipb(b.sid)]); if (b.mask) put('1: mask', b.mask, [1, 4, ...ipb(b.mask)]); if (b.gw) put('3: gateway', b.gw, [3, 4, ...ipb(b.gw)]); if (b.dns) put('6: DNS', b.dns, [6, 4, ...ipb(b.dns)]); if (rep) put('51: muddat', '86400 soniya', [51, 4, ...u32(86400)]); put('Tugash', '255', [255]); set(U, B.length - body, 'Uzunlik', 'UDP', true); set(K, sum16([...ipb(p.src), ...ipb(p.dst), 0, 17, ...u16(B.length - body), ...B.slice(body)]), 'Checksum', 'UDP'); } }
    const len = inner && y ? 20 + (p.icmp ? 40 : 20) : B.length - at; B[L] = len >> 8; B[L + 1] = len & 255; M[mark + 2].v = len + ' bayt'; const cs = sum16(B.slice(at, at + 20)); B[C] = cs >> 8; B[C + 1] = cs & 255; M[mark + 7].v = hx(cs);
  }
  function set(o, v, n, qq, dec) { B[o] = v >> 8; B[o + 1] = v & 255; const m = M.find(x => x.o === o && x.l === 2); if (m) m.v = dec ? v + ' bayt' : hx(v); }
  return { b: Uint8Array.from(B), m: M };
}
// Wireshark ochadigan .pcap fayl
export function pcap(E) {
  const F = E.filter(e => e.k === 'u'), P = F.map(e => { const b = baytlar(e.f).b, n = Math.max(60, b.length), o = new Uint8Array(n); o.set(b); return o; }), L = 24 + P.reduce((a, p) => a + 16 + p.length, 0), o = new Uint8Array(L), v = new DataView(o.buffer); v.setUint32(0, 0xa1b2c3d4, true); v.setUint16(4, 2, true); v.setUint16(6, 4, true); v.setUint32(16, 65535, true); v.setUint32(20, 1, true);
  let at = 24; P.forEach((p, k) => { const t = F[k].t * 1000 + k; v.setUint32(at, 1767225600 + Math.floor(t / 1e6), true); v.setUint32(at + 4, t % 1e6, true); v.setUint32(at + 8, p.length, true); v.setUint32(at + 12, p.length, true); o.set(p, at + 16); at += 16 + p.length; }); return o;
}
// Laboratoriya sinovlari: ['PC1', '192.168.20.5', true] yoki [.., .., false, 80]
export const sinov = (net, [d, dst, want, port]) => { net.tozala(); if (dst === 'dhcp') { const r = net.dhcp(d); return r.r.ok ? want && (!port || net.hosts[d].gw === port) : !want; } const a = net.hosts[dst]?.ip || dst; if (!isIp(a)) return false; const r = port ? net.tcp(d, a, port) : net.ping(d, a); return !r.m && !!r.r.ok === want; };
export const ifn = ifName;
// Laboratoriya tekshiruvi uchun alohida nusxa: o'quvchining jadvallari va manzillariga tegmaydi
export function labTarmoq(lab, devs, H = {}, javob = {}) {
  if (!lab.sim) return null; const hosts = {}; for (const [k, v] of Object.entries(lab.sim.h)) { const h = H?.[k] || v, s = x => String(x ?? '').slice(0, 15); hosts[k] = { ...structuredClone(v), ip: s(h.ip), mask: s(h.mask), gw: s(h.gw), dhcp: !!h.dhcp }; }
  const n = new Tarmoq({ devs, hosts, links: lab.sim.l }); n.sinov = t => sinov(n, t); n.jv = javob && typeof javob === 'object' ? javob : {}; return n;
}
// Qurilmalarni simulyatorga bog'lash: ping, traceroute va show buyruqlari haqiqiy holatni ko'rsatadi
export function ulash(net) { net.sinov = t => sinov(net, t); for (const [d, q] of Object.entries(net.devs)) q.net = { naqsh: Tarmoq.NAQSH, ios: c => net.ios(d, c) }; return net; }
