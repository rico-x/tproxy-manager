// The addresses that answers of the DNS allow: messages are made here byte by byte, the clock
// is given. Run with: ucode -L <package>/usr/share/ucode tests/resource-names.uc
'use strict';
import { now as time, load, parse, create, stays, records, HOLD, LIMIT } from 'tproxy_manager.names';

let passed = 0, failed = 0;
function t(what, got, want) {
	if (sprintf('%J', got) == sprintf('%J', want)) { passed++; return; }
	failed++;
	printf('  FAIL %s\n    got  %J\n    want %J\n', what, got, want);
}
const n16 = (n) => chr(n >> 8) + chr(n & 255);
const n32 = (n) => n16(n >> 16) + n16(n & 65535);
const wire = (name) => join('', map(split(name, '.'), (l) => chr(length(l)) + l)) + chr(0);
const A = (name, ip, ttl) => wire(name) + n16(1) + n16(1) + n32(ttl) + n16(4) + join('', map(split(ip, '.'), (b) => chr(+b)));
const AAAA = (name, hex, ttl) => wire(name) + n16(28) + n16(1) + n32(ttl) + n16(16) + hexdec(hex);
const CNAME = (name, to, ttl) => wire(name) + n16(5) + n16(1) + n32(ttl) + n16(length(wire(to))) + wire(to);
function message(name, type, records, flags) {
	return n16(7) + n16(flags ?? 0x8180) + n16(1) + n16(length(records)) + n16(0) + n16(0) + wire(name) + n16(type) + n16(1) + join('', records);
}
const V6 = '20010db8000500000000000000000001';

let a = parse(message('WWW.x.Example', 1, [ A('www.x.example', '203.0.113.1', 60), A('www.x.example', '203.0.113.2', 30) ]));
t('two addresses, the shorter time', [ a.name, a.addrs['4'], a.ttl, a.whole, a.about ], [ 'www.x.example', [ 'cb007101', 'cb007102' ], 30, true, [ '4' ] ]);
a = parse(message('x.example', 28, [ AAAA('x.example', V6, 5) ]));
t('IPv6', [ a.addrs['6'], a.ttl, a.about ], [ [ V6 ], 5, [ '6' ] ]);
a = parse(message('x.example', 1, [ CNAME('x.example', 'cdn.example', 9), CNAME('cdn.example', 'e.example', 300), A('e.example', '203.0.113.1', 60), A('other.example', '203.0.113.9', 1) ]));
t('names behind the name, a stranger is left out', [ a.name, a.addrs['4'], a.ttl ], [ 'x.example', [ 'cb007101' ], 9 ]);
t('a loop of names ends', parse(message('x.example', 1, [ CNAME('x.example', 'y.example', 9), CNAME('y.example', 'x.example', 9) ])).addrs['4'], []);
t('compressed names', parse(n16(7) + n16(0x8180) + n16(1) + n16(1) + n32(0) + wire('x.example') + n16(1) + n16(1) + chr(192, 12) + n16(1) + n16(1) + n32(60) + n16(4) + chr(203, 0, 113, 1)).addrs['4'], [ 'cb007101' ]);
t('a pointer to itself', parse(n16(7) + n16(0x8180) + n16(1) + n16(0) + n32(0) + chr(192, 12) + n16(1) + n16(1)), null);
t('a question is no answer', parse(message('x.example', 1, [], 0x0100)), null);
t('a failure of the server says nothing', parse(message('x.example', 1, [], 0x8182)), null);
t('no such name: both families', parse(message('x.example', 1, [], 0x8183)).about, [ '4', '6' ]);
t('another type says nothing', parse(message('x.example', 65, [])), null);
t('marked as cut short', parse(message('x.example', 1, [ A('x.example', '203.0.113.1', 60) ], 0x8380)).whole, false);
let whole = message('x.example', 1, [ A('x.example', '203.0.113.1', 60), A('x.example', '203.0.113.2', 60) ]);
let broken = 0;
for (let i = 0; i < length(whole); i++) if (parse(substr(whole, 0, i))?.whole) broken++;
t('no part of a message counts as whole', broken, 0);
t('a negative TTL', parse(message('x.example', 1, [ A('x.example', '203.0.113.1', 0xffffffff) ])).ttl, 0);
t('a name with a space', parse(message('a b.example', 1, [ A('a b.example', '203.0.113.1', 60) ])).name, '?');

const CONF = 'table tp_mgr\nifaces br-lan lan2\nlist l1\npool 4 cb007100 cb00710f\npool 6 20010db8000500000000000000000000 20010db800050000ffffffffffffffff\nfull x.example\ndomain zone.example\nlist l2\npool 4 cb007100 cb007107\nfull z.example\n';
let conf = load(CONF);
t('the settings', [ conf.table, conf.ifaces, length(conf.lists), conf.lists[0].full, conf.lists[0].domain, conf.lists[1].pool['6'] ], [ 'tp_mgr', [ 'br-lan', 'lan2' ], 2, { 'x.example': true }, { 'zone.example': true }, [] ]);

const ONE = 'cb007101', TWO = 'cb007102', HIGH = 'cb007109';
let s, now = 1000;
const ip = { 'cb007101': '203.0.113.1', 'cb007102': '203.0.113.2', 'cb007109': '203.0.113.9' };
function say(name, addrs, ttl, at, flags) { return s.take(parse(message(name, 1, map(addrs, (x) => A(name, ip[x], ttl)), flags)), at ?? now); }
const until = (addr, at) => map(s.decide('4', addr, at ?? now), (d) => d[1] ? d[1] - now : 0);

s = create(conf);
t('nothing known, nothing allowed', until(ONE), [ 0, 0 ]);
t('an exact name', [ say('x.example', [ ONE ], 60), until(ONE) ], [ [ [ '4', ONE ] ], [ 60, 0 ] ]);
t('up to the last moment', [ until(ONE, now + 59.9)[0], until(ONE, now + 60)[0] ], [ 60, 0 ]);
s = create(conf); say('www.x.example', [ ONE ], 60);
t('a name under an exact one', until(ONE), [ 0, 0 ]);
s = create(conf); say('notzone.example', [ ONE ], 60);
t('a name that only ends like a zone', until(ONE), [ 0, 0 ]);
s = create(conf); say('a.b.zone.example', [ ONE ], 60); say('zone.example', [ TWO ], 60);
t('a zone: what is under it and itself', [ until(ONE), until(TWO) ], [ [ 60, 0 ], [ 60, 0 ] ]);
s = create(conf); say('x.example', [ ONE ], 0);
t('TTL 0', until(ONE), [ 0, 0 ]);
s = create(conf); say('x.example', [ ONE ], 90000);
t('no longer than an hour', until(ONE), [ HOLD, 0 ]);
s = create(conf); say('x.example', [ ONE ], 60, now, 0x8380);
t('an answer that was cut short', until(ONE), [ 0, 0 ]);
s = create(conf); say('x.example', [ ONE, TWO ], 60);
t('the address changed', [ say('x.example', [ TWO ], 90), until(ONE), until(TWO) ], [ [ [ '4', ONE ], [ '4', TWO ] ], [ 0, 0 ], [ 90, 0 ] ]);
say('x.example', [], 0, now, 0x8183);
t('the name is gone', until(TWO), [ 0, 0 ]);
s = create(conf); say('x.example', [ ONE ], 60); s.take(parse(message('x.example', 28, [])), now);
t('no address of the other family takes nothing', until(ONE), [ 60, 0 ]);
s = create(conf); say('x.example', [ ONE ], 60); say('a.zone.example', [ ONE ], 10); say('a.zone.example', [ TWO ], 10);
t('one ground goes, another stays', [ until(ONE), until(TWO) ], [ [ 60, 0 ], [ 10, 0 ] ]);
s = create(conf); say('x.example', [ ONE ], 60); say('foreign.example', [ ONE ], 5);
t('a foreign name at the address', until(ONE), [ 0, 0 ]);
say('x.example', [ ONE ], 600);
t('also after a new answer for the own one', until(ONE), [ 0, 0 ]);
say('x.example', [ ONE ], 600, now + HOLD + 1);
t('until it was not heard of for an hour', until(ONE, now + HOLD + 1)[0], HOLD + 601);
s = create(conf); say('foreign.example', [ ONE ], 7200); say('x.example', [ ONE ], 600, now + HOLD + 1);
t('or as long as its answer is valid', until(ONE, now + HOLD + 1)[0], 0);
s = create(conf); say('foreign.example', [ ONE ], 5); say('foreign.example', [ TWO ], 5); say('x.example', [ ONE ], 60);
t('a foreign name that moved on may still be used', until(ONE), [ 0, 0 ]);
s = create(conf); say('x.example', [ ONE ], 60); say('z.example', [ TWO ], 60);
t('two lists, each its own', [ until(ONE), until(TWO) ], [ [ 60, 0 ], [ 0, 60 ] ]);
say('z.example', [ ONE ], 60);
t('two lists at one address: neither', until(ONE), [ 0, 0 ]);
s = create(conf); say('x.example', [ HIGH ], 60);
t('the networks of one list', until(HIGH), [ 60 ]);
s = create(conf);
t('outside of all', s.take(parse(message('x.example', 1, [ A('x.example', '198.51.100.1', 60) ])), now), []);

s = create(conf); say('x.example', [ ONE ], 60); say('foreign.example', [ TWO ], 60);
let kept = s.dump(), again = create(conf);
again.restore('pid 5\n' + kept, now + 1);
t('after a restart nothing is let out: the answers in between were not heard', [ again.decide('4', ONE, now + 1)[0], again.decide('4', TWO, now + 1)[0] ], [ [ 'l1', 0 ], [ 'l1', 0 ] ]);
again.take(parse(message('x.example', 1, [ A('x.example', ip[ONE], 60) ])), now + 1);
t('the next answer lets out again', again.decide('4', ONE, now + 1)[0], [ 'l1', now + 61 ]);
again.take(parse(message('x.example', 1, [ A('x.example', ip[TWO], 60) ])), now + 2);
t('what was given before is replaced, a foreign name is remembered', [ again.decide('4', ONE, now + 2)[0][1], again.decide('4', TWO, now + 2)[0][1] ], [ 0, 0 ]);
let narrow = create(load(replace(CONF, 'domain zone.example', 'domain zone2.example')));
s = create(conf); say('a.zone.example', [ ONE ], 60); narrow.restore(s.dump(), now);
t('after a restart with other names', narrow.decide('4', ONE, now)[0][1], 0);
let odd = create(conf); odd.restore('seen 4 zz\nseen 9 cb007101 1 1 x\n\nseen 4 cb007101 9e99 1 x.example\nclosed 9e99\n', now);
t('a damaged record allows nothing', odd.decide('4', ONE, now)[0][1], 0);
s.prune(now + 2 * HOLD);
t('forgotten in time', [ s.count, length(s.seen['4']), length(s.given) ], [ 0, 0, 0 ]);

// A name with an old address and a new one: forgetting the old one must not lose the other.
s = create(conf); say('x.example', [ ONE ], 60); say('x.example', [ TWO ], 60, now + 10); say('x.example', [ TWO ], HOLD, now + HOLD);
s.prune(now + HOLD + 5);
t('an old address is forgotten, the new one works', [ until(ONE, now + HOLD + 5)[0], until(TWO, now + HOLD + 5)[0] ], [ 0, 2 * HOLD ]);
t('and is taken out when the name moves on', [ say('x.example', [], 0, now + HOLD + 6, 0x8183), until(TWO, now + HOLD + 6)[0] ], [ [ [ '4', TWO ] ], 0 ]);

// The same for both families, with several addresses at a name and over a restart.
for (let v in [ [ '4', 1, (x) => A('x.example', ip[x], 60), ONE, TWO, HIGH ], [ '6', 28, (x) => AAAA('x.example', x, 60), V6, replace(V6, /1$/, '2'), replace(V6, /1$/, '3') ] ]) {
	let hear = (addrs, at) => sort(map(s.take(parse(message('x.example', v[1], map(addrs, v[2]))), at), (x) => x[1]));
	let out = (at) => map(slice(v, 3), (x) => s.decide(v[0], x, at)[0][1]);
	s = create(conf); hear([ v[3], v[5] ], now); hear([ v[4], v[5] ], now + 3590); s.prune(now + 3601);
	t(`IPv${v[0]}: one address of a name forgotten, the others are known`, [ out(now + 3601), sort(keys(s.given[v[0] + ' x.example'])) ], [ [ 0, now + 3650, now + 3650 ], sort([ v[4], v[5] ]) ]);
	t(`IPv${v[0]}: the first one again: both others go`, [ hear([ v[3] ], now + 3602), out(now + 3602) ], [ sort(slice(v, 3)), [ now + 3662, 0, 0 ] ]);
	s = create(conf); hear([ v[3], v[5] ], now); hear([ v[4], v[5] ], now + 3590); let old = s; s = create(conf); s.restore(old.dump(), now + 3601);
	t(`IPv${v[0]}: restored: known, none let out`, [ out(now + 3601), sort(keys(s.given[v[0] + ' x.example'])) ], [ [ 0, 0, 0 ], sort([ v[4], v[5] ]) ]);
}

// Two answers on both sides of a full second.
let parts = 0;
for (let i = 0; i < 5; i++) { let x = time(); if (x > int(x)) parts++; }
t('the clock knows parts of a second', parts > 0, true);
s = create(conf); say('foreign.example', [ ONE ], 7200, now + 12345678.75); again = create(conf); again.restore(s.dump(), now + 12345679);
t('and the record keeps them', again.seen['4'][ONE]['foreign.example'][1], now + 12345678.75 + 7200);

// What is in the set may stay when it does not last longer than it should.
t('a shorter time counts at once', [ stays([ 102, 100 ], 101.2, 100.2), stays([ 102, 100 ], 101.99, 100.2) ], [ false, false ]);
t('the same one is not written for every packet', [ stays([ 160, 100 ], 160, 101), stays([ 160, 100 ], 160.9, 101) ], [ true, true ]);
t('a longer one and an old record are written', [ stays([ 160, 100 ], 170, 101), stays([ 160, 100 ], 160, 104) ], [ false, false ]);

// What was written: kept as long as it is in the set, not longer.
let w = records();
for (let i = 0; i < 200; i++) w.set(`a${i}`, 100 + i % 5, 40);
w.set('long', 500, 40);
t('200 addresses that nobody asks for again', [ w.prune(99), w.prune(102), w.prune(104), keys(w.by) ], [ 201, 81, 1, [ 'long' ] ]);
w.set('long', 900, 450); t('a longer time counts', [ w.prune(600), w.get('long') ], [ 1, [ 900, 450 ] ]);
w.set('long', null, 700); t('taken back', [ w.get('long'), w.prune(700) ], [ null, 0 ]);
w.set('long', 800, 750); t('and given anew', [ w.prune(760), w.get('long') ], [ 1, [ 800, 750 ] ]);
let most = 0;
for (let at = 0; at < 20000; at++) { w.set(`b${at}`, at + 30, at); if (at % 5 == 0) most = max(most, w.prune(at)); }
t('20000 addresses, half a minute each', most <= 40, true);

s = create(conf);
let full = null;
for (let i = 0; i <= LIMIT; i++) full = say(`n${i}.zone.example`, [ ONE ], 60);
t('too many names: closed', [ full, until(ONE), say('x.example', [ ONE ], 60), until(ONE) ], [ null, [ 0, 0 ], [], [ 0, 0 ] ]);
say('x.example', [ ONE ], 60, now + HOLD + 1);
t('and open again in an hour', until(ONE, now + HOLD + 1)[0], HOLD + 61);

// Against a plain reading of the rules: random answers, every decision compared.
let seed = 77;
const rnd = (n) => { seed = (seed * 1103515245 + 12345) % 2147483648; return (seed >> 8) % n; };
const NAMES = [ 'x.example', 'www.x.example', 'zone.example', 'a.zone.example', 'z.example', 'foreign.example' ];
const OWN = { l1: { 'x.example': 1, 'zone.example': 1, 'a.zone.example': 1 }, l2: { 'z.example': 1 } };
let differ = null, compared = 0;
for (let round = 0; round < 80; round++) {
	let last = {}, log = [], at = now;
	s = create(conf);
	for (let step = 0; step < 60; step++) {
		at += rnd(20) == 0 ? 1800 : rnd(30);
		let name = NAMES[rnd(length(NAMES))], ttl = [ 0, 5, 60, 900, 5000 ][rnd(5)], addrs = filter([ ONE, TWO ], () => rnd(2) == 0);
		say(name, addrs, ttl, at); if (rnd(4) == 0) s.prune(at);
		last[name] = { at, addrs, ttl }; push(log, { name, at, addrs, ttl });
		for (let addr in [ ONE, TWO ]) for (let d in s.decide('4', addr, at)) {
			let want = 0;
			for (let n, e in last) if (OWN[d[0]][n] && addr in e.addrs) want = max(want, e.at + min(e.ttl, HOLD));
			for (let e in log) if (!OWN[d[0]][e.name] && addr in e.addrs && e.at + max(e.ttl, HOLD) > at) want = 0;
			compared++;
			if ((want > at ? want : 0) != d[1]) differ ??= [ round, step, addr, d, want ];
		}
	}
}
t(`${compared} decisions agree with the rules`, differ, null);
printf('resource-names: %d passed, %d failed\n', passed, failed);
exit(failed ? 1 : 0);
