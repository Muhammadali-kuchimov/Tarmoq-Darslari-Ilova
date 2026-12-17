// Cisco IOS sozlash trenajyori. Haqiqiy emulyator emas: buyruqlarni tahlil qiladi va
// running-config'ni yig'adi. Brauzerda ham, serverdagi tekshiruvda ham shu fayl ishlaydi.
const IFT = { gigabitethernet:'GigabitEthernet', fastethernet:'FastEthernet', loopback:'Loopback', tunnel:'Tunnel', vlan:'Vlan', 'port-channel':'Port-channel', serial:'Serial' };
export const ip = s => /^(\d{1,3})(\.\d{1,3}){3}$/.test(s) && s.split('.').every(x => +x < 256);
export const toN = s => s.split('.').reduce((a, b) => a * 256 + +b, 0);
export const toS = n => [24, 16, 8, 0].map(b => Math.floor(n / 2 ** b) % 256).join('.');
export const isMask = s => ip(s) && /^1*0*$/.test(s.split('.').map(x => (+x).toString(2).padStart(8, '0')).join(''));
export const plen = m => m.split('.').map(x => (+x).toString(2).replace(/0/g, '').length).reduce((a, b) => a + b, 0);
export function ifName(a) {
  const m = /^([a-z-]+)\s*(\d[\d/.]*)$/i.exec(a.trim()); if (!m) return null;
  const k = Object.keys(IFT).filter(x => x.startsWith(m[1].toLowerCase())); return k.length === 1 ? IFT[k[0]] + m[2] : null;
}
const V = {
  ip, mask: isMask, wc: ip, num: s => /^\d+$/.test(s), word: s => s.length > 0,
  ip6: s => s.includes(':') && /^[0-9a-f:]+$/i.test(s), pfx6: s => /^[0-9a-f:]+\/\d{1,3}$/i.test(s) && s.includes(':'),
};
const HELP = { ip:'A.B.C.D', mask:'A.B.C.D  mask', wc:'A.B.C.D  wildcard', num:'<son>', word:'WORD', line:'LINE', iface:'interfeys', ip6:'X:X:X:X::X', pfx6:'X:X:X:X::X/<0-128>', range:'interfeyslar oralig‘i'.replace('‘','ʻ') };

// Naqsh: "kalit <tur> ..."; "| n" — shu n ta so'z bir xil bo'lsa, eski qator almashtiriladi; "> rejim" — ichki bo'lim
const G = `
hostname <word> | 1
no ip domain-lookup
ip domain-name <word> | 2
enable secret <line> | 2
enable password <line> | 2
username <word> secret <line> | 2
username <word> privilege <num> secret <line> | 2
service password-encryption
banner motd <line> | 2
crypto key generate rsa modulus <num>
ip ssh version <num> | 3
ip default-gateway <ip> | 2
ip routing
ipv6 unicast-routing
interface range <range> > if
interface <iface> > if
vlan <word> > vlan
router ospf <num> > ospf
router eigrp <num> > eigrp
router bgp <num> > bgp
ipv6 router ospf <num> > ospf6
ip dhcp excluded-address <ip>
ip dhcp excluded-address <ip> <ip>
ip dhcp pool <word> > dhcp
line vty <num> <num> > line
line console <num> > line
ip route <ip> <mask> <ip>
ip route <ip> <mask> <ip> <num>
ip route <ip> <mask> null0
ip route <ip> <mask> <iface>
ipv6 route <pfx6> <ip6>
ipv6 route <pfx6> <iface> <ip6>
access-list <num> permit <line>
access-list <num> deny <line>
ip access-list extended <word> > acl
ip access-list standard <word> > acl
ip nat inside source list <word> interface <iface> overload
ip nat inside source static tcp <ip> <num> <ip> <num>
ip nat inside source static <ip> <ip>
ip prefix-list <word> seq <num> permit <word>
spanning-tree mode <word> | 2
spanning-tree vlan <word> priority <num> | 3
ntp server <ip>
logging host <ip>
cdp run
lldp run
service timestamps log datetime msec
clock timezone <word> <num> | 2
logging trap <word> | 2
vrf definition <word> > vrf
router ospf <num> vrf <word> > ospf
ip route vrf <word> <ip> <mask> <ip>
ip route <ip> <mask> <ip> track <num>
ip sla <num> > sla
ip sla schedule <num> life forever start-time now
track <num> ip sla <num> reachability > track
track <num> interface <iface> line-protocol > track
ip dhcp snooping
ip dhcp snooping vlan <word> | 4
no ip dhcp snooping information option
ip arp inspection vlan <word> | 4
ip bgp-community new-format
ip community-list standard <word> permit <word>
route-map <word> permit <num> > rmap
route-map <word> deny <num> > rmap
ipv6 dhcp pool <word> > dhcp6
class-map match-any <word> > cmap
class-map match-all <word> > cmap
policy-map <word> > pmap
crypto ikev2 proposal <word> > prop
crypto ikev2 policy <word> > pol
crypto ikev2 keyring <word> > ring
crypto ikev2 profile <word> > iprof
crypto ipsec transform-set <word> esp-aes 256 esp-sha256-hmac > ts
crypto ipsec profile <word> > sprof
#if
description <line> | 1
ip address <ip> <mask> | 2
ipv6 address <pfx6>
ipv6 address <ip6> link-local
ipv6 enable
ipv6 ospf <num> area <num> | 2
shutdown
switchport mode access | 2
switchport mode trunk | 2
switchport access vlan <num> | 3
switchport trunk allowed vlan add <word> | 99
switchport trunk allowed vlan remove <word> | 99
switchport trunk allowed vlan <word> | 4
switchport trunk native vlan <num> | 4
switchport trunk encapsulation dot1q | 3
switchport nonegotiate
switchport port-security
switchport port-security maximum <num> | 3
switchport port-security violation <word> | 3
switchport port-security mac-address sticky
spanning-tree portfast
spanning-tree bpduguard enable
channel-group <num> mode <word> | 1
encapsulation dot1q <num> | 2
encapsulation dot1q <num> native | 2
ip access-group <word> in | 2
ip access-group <word> out | 2
ip nat inside | 2
ip nat outside | 2
ip helper-address <ip>
ip ospf cost <num> | 3
ip mtu <num> | 2
ip tcp adjust-mss <num> | 3
duplex <word> | 1
speed <word> | 1
tunnel source <iface> | 2
tunnel source <ip> | 2
tunnel destination <ip> | 2
tunnel mode ipsec ipv4 | 2
tunnel mode gre ip | 2
tunnel protection ipsec profile <word> | 4
standby <num> ip <ip> | 3
standby <num> priority <num> | 3
standby <num> preempt
standby version <num> | 2
standby <num> track <num> decrement <num> | 4
vrf forwarding <word> | 2
service-policy output <word> | 2
service-policy input <word> | 2
spanning-tree guard root
ip dhcp snooping trust
ip dhcp snooping limit rate <num> | 5
ip arp inspection trust
ip ospf network point-to-point | 3
ipv6 nd managed-config-flag
ipv6 nd prefix default no-autoconfig
ipv6 dhcp server <word> | 3
tunnel mode gre multipoint | 2
ip nhrp network-id <num> | 3
ip nhrp map multicast dynamic
ip nhrp redirect
ip nhrp shortcut
ip nhrp nhs <ip> nbma <ip> multicast
#vlan
name <word> | 1
#ospf
router-id <ip> | 1
network <ip> <wc> area <num>
passive-interface default
passive-interface <iface>
default-information originate
auto-cost reference-bandwidth <num> | 2
area <num> stub no-summary | 3
area <num> stub | 3
area <num> range <ip> <mask>
bfd all-interfaces
redistribute eigrp <num> subnets route-map <word> | 3
redistribute eigrp <num> subnets | 3
#eigrp
eigrp router-id <ip> | 2
network <ip>
network <ip> <wc>
no auto-summary
passive-interface <iface>
redistribute ospf <num> metric <num> <num> <num> <num> <num> route-map <word> | 3
redistribute ospf <num> metric <num> <num> <num> <num> <num> | 3
#bgp
bgp router-id <ip> | 2
neighbor <ip> remote-as <num> | 3
neighbor <ip> description <line> | 3
neighbor <ip> prefix-list <word> out
neighbor <ip> prefix-list <word> in
neighbor <ip> update-source <iface> | 3
neighbor <ip> next-hop-self
neighbor <ip> route-reflector-client
neighbor <ip> send-community
neighbor <ip> route-map <word> in
neighbor <ip> route-map <word> out
network <ip> mask <mask>
#ospf6
router-id <ip> | 1
passive-interface <iface>
#dhcp
network <ip> <mask> | 1
default-router <ip> | 1
dns-server <ip> | 1
dns-server <ip> <ip> | 1
domain-name <word> | 1
lease <num> | 1
#line
password <line> | 1
login
login local | 1
transport input <word> | 2
exec-timeout <num> <num> | 1
access-class <word> in | 1
logging synchronous
#acl
permit <line>
deny <line>
remark <line>
#prop
encryption aes-cbc-256 | 1
integrity sha256 | 1
group <num> | 1
#pol
proposal <word> | 1
#ring
peer <word> > peer
#peer
address <ip> | 1
pre-shared-key <line> | 1
#iprof
match identity remote address <ip> <mask>
authentication remote pre-share | 2
authentication local pre-share | 2
keyring local <word> | 2
#ts
mode tunnel | 1
mode transport | 1
#vrf
rd <word> | 1
address-family ipv4
exit-address-family
#sla
icmp-echo <ip> source-interface <iface> | 1
icmp-echo <ip> | 1
frequency <num> | 1
#track
delay down <num> up <num> | 1
#rmap
match ip address prefix-list <word> | 4
match ip address <word> | 3
match community <word> | 2
match tag <num> | 2
set tag <num> | 2
set local-preference <num> | 2
set community <word> additive | 2
set community <word> | 2
set as-path prepend <line> | 3
#dhcp6
address prefix <pfx6> | 2
dns-server <ip6> | 1
domain-name <word> | 1
#cmap
match dscp <word> | 2
match access-group name <word> | 3
#pmap
class <word> > pclass
#pclass
priority percent <num> | 1
bandwidth percent <num> | 1
fair-queue
#sprof
set transform-set <word> | 2
set ikev2-profile <word> | 2
`;
const modes = { config: [] };
{ let m = 'config'; for (let l of G.trim().split('\n')) { if (l[0] === '#') { modes[m = l.slice(1)] = []; continue; }
    const [a, sub] = l.split(' > '), [p, k] = a.split(' | '); modes[m].push({ t: p.trim().split(' '), key: k ? +k : 0, sub: sub?.trim() }); } }
const EXEC = ['enable', 'disable', 'configure terminal', 'show running-config', 'show ip interface brief', 'show vlan brief', 'show interfaces trunk', 'show ip route', 'show access-lists',
  'copy running-config startup-config', 'write memory', 'exit'].map(x => ({ t: x.split(' ') }));
const PROMPT = { if:'config-if', sub:'config-subif', vlan:'config-vlan', ospf:'config-router', eigrp:'config-router', bgp:'config-router', ospf6:'config-rtr', dhcp:'dhcp-config', line:'config-line',
  acl:'config-ext-nacl', prop:'config-ikev2-proposal', pol:'config-ikev2-policy', ring:'config-ikev2-keyring', peer:'config-ikev2-keyring-peer', iprof:'config-ikev2-profile', ts:'cfg-crypto-trans', sprof:'ipsec-profile', vrf:'config-vrf', sla:'config-ip-sla', track:'config-track', rmap:'config-route-map', dhcp6:'config-dhcpv6', cmap:'config-cmap', pmap:'config-pmap', pclass:'config-pmap-c' };
const NEST = { peer: 'ring', pclass: 'pmap' }; // ichma-ich bo'limlar

function match(pats, w) { // qaytaradi: {full:[{p,args,canon,score}], partial:[keyingi], bad: indeks}
  const full = [], next = new Set(); let deep = 0;
  for (const p of pats) {
    let i = 0, canon = [], exact = 0, ok = true, j = 0;
    for (; j < p.t.length; j++) {
      const t = p.t[j];
      if (t === '<line>') { if (i >= w.length) { ok = false; break; } canon.push(w.slice(i).join(' ')); i = w.length; continue; }
      if (i >= w.length) { ok = false; next.add(t); break; }
      if (t === '<iface>') { let n = ifName(w[i]), u = 1; if (!n && w[i + 1]) { n = ifName(w[i] + w[i + 1]); u = 2; } if (!n) { ok = false; break; } canon.push(n); i += u; continue; }
      if (t === '<range>') { const r = expand(w.slice(i).join(' ')); if (!r) { ok = false; break; } canon.push(r); i = w.length; continue; }
      const m = /^<(.+)>$/.exec(t);
      if (m) { if (!V[m[1]](w[i])) { ok = false; break; } canon.push(w[i++]); continue; }
      if (t.startsWith(w[i].toLowerCase()) ) { if (t === w[i].toLowerCase()) exact++; canon.push(t); i++; } else { ok = false; break; }
    }
    deep = Math.max(deep, i);
    if (ok && i === w.length) full.push({ p, canon, exact, kw: p.t.filter(x => x[0] !== '<').length });
  }
  return { full, next: [...next], deep };
}
function expand(s) {
  const out = []; for (const part of s.split(',')) { const m = /^\s*([a-z-]+)\s*([\d/]*\/)?(\d+)\s*(?:-\s*(\d+))?\s*$/i.exec(part); if (!m) return null;
    const a = +m[3], b = m[4] ? +m[4] : a; if (b < a || b - a > 60) return null; for (let i = a; i <= b; i++) { const n = ifName(m[1] + (m[2] || '') + i); if (!n) return null; out.push(n); } } return out;
}
function pick(full) { // eng aniq naqsh; teng bo'lsa — noaniq
  const s = x => x.exact * 10 + x.kw; full.sort((a, b) => s(b) - s(a) || a.p.t.length - b.p.t.length);
  if (full.length > 1 && s(full[0]) === s(full[1])) { const k = x => x.canon.filter((_, i) => x.p.t[i]?.[0] !== '<').join(' '); if (k(full[0]) !== k(full[1])) return null; } return full[0];
}
export const vset = s => { const o = new Set(); for (const p of s.split(',')) { const [a, b] = p.split('-').map(Number); for (let i = a; i <= Math.min(b || a, 4095); i++) o.add(i); } return o; };
const vstr = s => [...s].sort((a, b) => a - b).join(',');

export class Qurilma {
  constructor({ name, type = 'router', ifaces = [], init = '' }) {
    this.type = type; this.name = name; this.g = []; this.s = new Map(); this.mode = 'user'; this.cur = []; this.kind = null; this.saved = false;
    this.g.push('hostname ' + (type === 'router' ? 'Router' : 'Switch'));
    for (const i of ifaces) this.s.set('interface ' + i, type === 'router' ? ['shutdown'] : []);
    if (init) { this.load(init); this.mode = 'user'; }
  }
  load(t) { this.mode = 'config'; const bad = []; for (const l of t.split('\n')) { if (!l.trim() || l.trim() === '!') continue; const o = this.run(l.trim()); if (/^%/.test(o)) bad.push(l.trim() + ' → ' + o); } return bad; }
  sozla(L) { const o = [this.mode, this.cur, this.kind, this.parent]; this.mode = 'config'; this.cur = []; const x = L.map(l => this.run(l)).filter(a => /^\s*\^|^%/.test(a)); [this.mode, this.cur, this.kind, this.parent] = o; return x; }
  get host() { return this.g.find(x => x.startsWith('hostname ')).slice(9); }
  get prompt() { if (this.mode === 'user') return this.host + '>'; if (this.mode === 'priv') return this.host + '#'; if (this.mode === 'config') return this.host + '(config)#';
    const k = this.kind === 'if' && this.cur[0]?.includes('.') ? 'sub' : this.kind === 'acl' && this.cur[0]?.includes('standard') ? null : this.kind; return `${this.host}(${k ? PROMPT[k] : 'config-std-nacl'}${this.cur.length > 1 ? '-range' : ''})#`; }
  pats() { return this.mode === 'sub' ? modes[this.kind] : modes.config; }
  help(line) {
    const sp = /\s$/.test(line) || !line, w = line.trim().split(/\s+/).filter(Boolean), last = sp ? '' : w.pop(), P = this.mode === 'user' || this.mode === 'priv' ? (this.net && this.mode === 'priv' ? [...EXEC, ...this.net.naqsh] : EXEC) : [...this.pats(), ...(this.mode === 'sub' ? [{ t: ['exit'] }, { t: ['end'] }, { t: ['no'] }] : [{ t: ['exit'] }, { t: ['end'] }, { t: ['no'] }])];
    if (w[0] === 'no') w.shift();
    const o = new Set(); for (const p of P) { const m = match([{ ...p }], w); for (const t of m.next) { const h = /^<(.+)>$/.exec(t); if (h) { if (!last) o.add(HELP[h[1]]); } else if (t.startsWith(last)) o.add(t); } if (!last && m.full.length) o.add('<cr>'); }
    return o.size ? [...o].sort().map(x => '  ' + x).join('\n') : '% Unrecognized command';
  }
  complete(line) { if (/\s$/.test(line) || !line) return line; const o = this.help(line).split('\n').map(x => x.trim()).filter(x => /^[a-z]/.test(x)); const i = line.search(/\S+$/); return o.length === 1 ? line.slice(0, i) + o[0] + ' ' : line; }
  run(raw) {
    const line = raw.trim(); if (!line || line[0] === '!') return '';
    if (line.endsWith('?')) return this.help(line.slice(0, -1) + (line.slice(0, -1).endsWith(' ') ? ' ' : ''));
    let w = line.split(/\s+/);
    if (this.mode === 'user' || this.mode === 'priv') return this.exec(w);
    if (/^do$/i.test(w[0])) return this.exec(w.slice(1), true);
    if (/^ex(it?)?$/i.test(w[0]) && w.length === 1) { if (this.mode === 'config') this.mode = 'priv'; else if (NEST[this.kind]) { this.kind = NEST[this.kind]; this.cur = [this.parent]; } else { this.mode = 'config'; this.cur = []; } return ''; }
    if (/^end$/i.test(w[0]) && w.length === 1) { this.mode = 'priv'; this.cur = []; return '%SYS-5-CONFIG_I: Configured from console by console'.replace('%', ''); }
    const direct = match(this.pats(), w), no = /^no$/i.test(w[0]) && !direct.full.length; if (no) w = w.slice(1);
    let r = no ? match(this.pats(), w) : direct, local = true;
    if (!r.full.length && this.mode === 'sub' && NEST[this.kind]) { const t = match(modes[NEST[this.kind]], w); if (t.full.length) { r = t; this.kind = NEST[this.kind]; this.cur = [this.parent]; } }
    if (!r.full.length && this.mode === 'sub') { const t = match(modes.config, w); if (t.full.length) { r = t; local = false; } }
    if (!r.full.length) { if (no) { const n = this.remove(w); if (n) return ''; } return r.next.length && r.deep >= w.length ? '% Incomplete command.' : ' '.repeat(this.prompt.length + w.slice(0, r.deep).join(' ').length + (r.deep ? 1 : 0)) + "^\n% Invalid input detected at '^' marker."; }
    const m = pick(r.full); if (!m) return '% Ambiguous command: "' + line + '"';
    if (local) return this.apply(m, no);
    const old = [this.mode, this.cur, this.kind]; this.mode = 'config'; this.cur = [];
    const o = this.apply(m, no); if (/^%/.test(o)) [this.mode, this.cur, this.kind] = old; return o;
  }
  remove(w) { // "no ip address" kabi qisqa shakl
    const L = this.mode === 'sub' ? this.cur.map(c => this.s.get(c)) : [this.g]; let n = 0;
    for (const a of L) for (let i = a.length - 1; i >= 0; i--) { const t = a[i].split(' '); if (w.every((x, j) => t[j]?.toLowerCase().startsWith(x.toLowerCase()))) { a.splice(i, 1); n++; } } return n;
  }
  apply({ p, canon }, no) {
    const T = p.t.join(' ');
    if (p.sub) {
      if (T.startsWith('interface range')) { const L = canon[2]; for (const n of L) if (!this.s.has('interface ' + n)) return '% Invalid interface: ' + n; this.mode = 'sub'; this.kind = 'if'; this.cur = L.map(n => 'interface ' + n); return ''; }
      if (T.startsWith('vlan')) { if (!/^[\d,-]+$/.test(canon[1])) return '% Invalid input'; if (this.type === 'router') return "% Invalid input detected at '^' marker."; const ids = [...vset(canon[1])]; for (const v of ids) { if (v < 1 || v > 4094) return '% Bad VLAN list'; if (no) this.s.delete('vlan ' + v); else if (!this.s.has('vlan ' + v)) this.s.set('vlan ' + v, []); } if (!no) { this.mode = 'sub'; this.kind = 'vlan'; this.cur = ids.map(v => 'vlan ' + v); } return ''; }
      let h = canon.join(' ');
      if (T.startsWith('interface')) { const n = canon[1], base = n.split('.')[0], virt = /^(Loopback|Tunnel|Vlan|Port-channel)/.test(n); if (!virt && !this.s.has('interface ' + base)) return '% Invalid interface type and number'; if (/^Vlan/.test(n) && this.type === 'router') return '% Invalid interface type and number'; }
      if (T === 'class <word>' || NEST[p.sub]) h = this.cur[0] + ' / ' + h;
      const key = h;
      if (no) { this.s.delete(key); return ''; } if (!this.s.has(key)) this.s.set(key, []);
      if (NEST[p.sub]) this.parent = this.cur[0]; this.mode = 'sub'; this.kind = p.sub; this.cur = [key]; return '';
    }
    if (T === 'exit-address-family') return '';
    const L = this.mode === 'sub' ? this.cur : [null];
    for (const c of L) {
      const a = c === null ? this.g : this.s.get(c); let ln = canon.join(' ');
      if (T === 'shutdown') { const i = a.indexOf('shutdown'); if (no) { if (i >= 0) a.splice(i, 1); } else if (i < 0) a.push('shutdown'); continue; }
      const av = /^switchport trunk allowed vlan (add|remove) (.+)$/.exec(ln);
      if (av) { const i = a.findIndex(x => x.startsWith('switchport trunk allowed vlan')); if (i < 0) { if (av[1] === 'add') continue; const s = vset('1-4094'); for (const v of vset(av[2])) s.delete(v); a.push('switchport trunk allowed vlan ' + (s.size > 100 ? '1-4094 (' + av[2] + ' dan tashqari)' : vstr(s))); continue; }
        const s = vset(a[i].split(' ')[4]); for (const v of vset(av[2])) av[1] === 'add' ? s.add(v) : s.delete(v); a[i] = 'switchport trunk allowed vlan ' + (s.size ? vstr(s) : 'none'); continue; }
      if (/^switchport trunk allowed vlan [\d,-]+$/.test(ln)) ln = 'switchport trunk allowed vlan ' + vstr(vset(ln.split(' ')[4]));
      if (/^(permit|deny) |^access-list/.test(ln)) ln = ln.replace(/\s+/g, ' ').toLowerCase().replace(/ (www|https?)$/, (_, x) => x === 'https' ? ' 443' : ' 80');
      if (T.startsWith('crypto key generate')) { if (!this.g.some(x => x.startsWith('ip domain-name'))) return '% Please define a domain-name first.'; if (/^(Router|Switch)$/.test(this.host)) return '% Please define a hostname other than ' + this.host + '.'; }
      if (/^passive-interface (?!default)/.test(ln) && a.includes('passive-interface default')) { const x = 'no ' + ln, i = a.indexOf(x); if (no) { if (i < 0) a.push(x); } else if (i >= 0) a.splice(i, 1); continue; }
      if (no) { const n = p.key && p.key < 90 ? canon.slice(0, p.key).join(' ') : ln; for (let i = a.length - 1; i >= 0; i--) if (a[i] === ln || (p.key && a[i].startsWith(n))) a.splice(i, 1); continue; }
      if (p.key && p.key < 90) { const n = canon.slice(0, p.key).join(' ') + ' ', i = a.findIndex(x => (x + ' ').startsWith(n) && !(T === 'login')); if (i >= 0) { a[i] = ln; continue; } }
      if (!a.includes(ln)) a.push(ln);
      if (/^channel-group/.test(ln)) { const n = 'interface Port-channel' + canon[1]; if (!this.s.has(n)) this.s.set(n, []); }
      if (/^switchport access vlan/.test(ln) && !this.s.has('vlan ' + canon[3]) && canon[3] !== '1') { this.s.set('vlan ' + canon[3], []); }
    }
    this.saved = false; return '';
  }
  exec(w, inCfg) {
    const X = this.net && this.mode !== 'user' ? [...EXEC, ...this.net.naqsh] : EXEC, r = match(X, w); if (!r.full.length) { if (/^(ping|trac)/i.test(w[0] || '')) return 'Bu sozlash trenajyori: paketlar uzatilmaydi. Natijani “Tekshirish” tugmasi baholaydi.'; return r.next.length && r.deep >= w.length ? '% Incomplete command.' : "% Invalid input detected at '^' marker."; }
    const c = pick(r.full)?.canon.join(' '); if (!c) return '% Ambiguous command';
    if (c === 'enable') { this.mode = 'priv'; return ''; } if (c === 'disable' || c === 'exit') { if (!inCfg) this.mode = 'user'; return ''; } if (c === 'end') return '';
    if (this.mode === 'user') return "% Invalid input detected at '^' marker.";
    if (c === 'configure terminal') { this.mode = 'config'; return 'Enter configuration commands, one per line.  End with CNTL/Z.'; }
    if (c === 'copy running-config startup-config' || c === 'write memory') { this.saved = true; return 'Building configuration...\n[OK]'; }
    if (this.net) { const o = this.net.ios(c); if (o !== undefined) return o; }
    if (c === 'show running-config') return 'Building configuration...\n\n' + this.text();
    const I = [...this.s].filter(([k]) => k.startsWith('interface ')).map(([k, v]) => [k.slice(10), v]);
    const up = v => !v.includes('shutdown'), addr = v => v.find(x => x.startsWith('ip address '))?.split(' ').slice(2);
    if (c === 'show ip interface brief') return 'Interface'.padEnd(24) + 'IP-Address'.padEnd(17) + 'OK? Method Status'.padEnd(34) + 'Protocol\n' + I.map(([n, v]) => n.padEnd(24) + (addr(v)?.[0] || 'unassigned').padEnd(17) + ('YES ' + (addr(v) ? 'manual ' : 'unset  ') + (up(v) ? 'up' : 'administratively down')).padEnd(34) + (up(v) ? 'up' : 'down')).join('\n');
    if (c === 'show vlan brief') { if (this.type === 'router') return "% Invalid input detected at '^' marker."; const P = {}; for (const [n, v] of I) if (/Ethernet/.test(n) && !v.includes('switchport mode trunk') && !v.some(x => x.startsWith('ip address'))) { const a = v.find(x => x.startsWith('switchport access vlan'))?.split(' ')[3] || '1'; (P[a] ||= []).push(n.replace('GigabitEthernet', 'Gi').replace('FastEthernet', 'Fa')); }
      const R = [['1', 'default'], ...[...this.s].filter(([k]) => k.startsWith('vlan ') && k !== 'vlan 1').map(([k, v]) => [k.slice(5), v.find(x => x.startsWith('name '))?.slice(5) || 'VLAN' + k.slice(5).padStart(4, '0')])].sort((a, b) => a[0] - b[0]); return 'VLAN Name                 Status    Ports\n' + R.map(([i, n]) => i.padEnd(5) + n.padEnd(21) + 'active    ' + (P[i] || []).join(', ')).join('\n'); }
    if (c === 'show interfaces trunk') { const t = I.filter(([, v]) => v.includes('switchport mode trunk') && up(v)); if (!t.length) return ''; const own = new Set([1, ...[...this.s.keys()].filter(k => k.startsWith('vlan ')).map(k => +k.slice(5))]), al = v => v.find(x => x.startsWith('switchport trunk allowed'))?.split(' ')[4] || '1-4094';
      return 'Port'.padEnd(22) + 'Mode   Status     Native vlan\n' + t.map(([n, v]) => n.padEnd(22) + 'on     trunking   ' + (v.find(x => x.startsWith('switchport trunk native'))?.split(' ')[4] || '1')).join('\n') + '\n\n' + 'Port'.padEnd(22) + 'Vlans allowed on trunk\n' + t.map(([n, v]) => n.padEnd(22) + al(v)).join('\n') + '\n\n' + 'Port'.padEnd(22) + 'Vlans allowed and active in management domain\n' + t.map(([n, v]) => n.padEnd(22) + (al(v) === 'none' ? 'none' : [...vset(al(v))].filter(x => own.has(x)).join(',') || 'none')).join('\n'); }
    if (c === 'show ip route') { const R = []; for (const [n, v] of I) { const a = addr(v); if (a && up(v)) R.push(`C    ${toS(Math.floor(toN(a[0]) / 2 ** (32 - plen(a[1]))) * 2 ** (32 - plen(a[1])))}/${plen(a[1])} is directly connected, ${n}`, `L    ${a[0]}/32 is directly connected, ${n}`); }
      for (const x of this.g.filter(x => x.startsWith('ip route '))) { const [, , n, m, v, d] = x.split(' '); R.push(`S${n === '0.0.0.0' ? '*' : ' '}   ${n}/${plen(m)} [${/^\d+$/.test(d || '') ? d : 1}/0] via ${v}`); } return 'Codes: C - connected, L - local, S - static\n(Trenajyorda dinamik protokol yoʻllari hisoblanmaydi)\n\n' + R.join('\n'); }
    if (c === 'show access-lists') return [...this.s].filter(([k]) => k.startsWith('ip access-list')).map(([k, v]) => k.replace(/^ip access-list (\w)(\w+) /, (_, a, b) => a.toUpperCase() + b + ' IP access list ') + '\n' + v.map((x, i) => `    ${i * 10 + 10} ${x}`).join('\n')).concat(this.g.filter(x => x.startsWith('access-list'))).join('\n');
    return '';
  }
  text() { return '!\n' + this.g.join('\n') + '\n!\n' + [...this.s].map(([k, v]) => k.split(' / ').pop() + (v.length ? '\n' + v.map(x => ' ' + x).join('\n') : '') + '\n!').join('\n') + '\nend'; }
  state() { return { g: this.g, s: [...this.s], saved: this.saved }; }
  restore(o) { this.g = o.g.map(String); this.s = new Map(o.s.map(([k, v]) => [String(k), v.map(String)])); this.saved = !!o.saved; this.mode = 'user'; this.cur = []; return this; }
  // Tekshiruv: bo'lim (null — global) ichida qator bormi. "/.../" — regex, "!..." — bo'lmasligi kerak
  has(sec, rule) { const neg = rule[0] === '!', q = neg ? rule.slice(1) : rule; let L = this.g; if (sec) { const k = [...this.s.keys()].find(k => k === sec || k.split(' / ').pop() === sec); if (!k) return false; if (q === '*') return !neg; L = this.s.get(k); }
    const ok = q[0] === '/' ? L.some(x => new RegExp(q.slice(1, -1)).test(x)) : L.includes(q); return neg ? !ok : ok; }
}
export const tekshir = (lab, devs, net) => lab.steps.map((st, i) => (st.c || []).every(([d, sec, rule]) => devs[d]?.has(sec, rule)) && (!st.x || (!!net && st.x.every(([h, k, v]) => net.hosts[h]?.[k] === v))) && (!st.j || st.j.includes(String(net?.jv?.[i] ?? '').trim().toLowerCase())) && (!st.p || (!!net && st.p.every(t => net.sinov(t)))) && (!lab.order || i !== (lab.oq ?? lab.steps.length - 1) || tartib(lab, devs)));
function tartib({ order: [d, sec, want] }, devs) { const L = devs[d]?.s.get(sec) || [], at = want.map(w => L.findIndex(x => x.startsWith(w))); return at.every((x, i) => x >= 0 && (!i || x > at[i - 1])); }
