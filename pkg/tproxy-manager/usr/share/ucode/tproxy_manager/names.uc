// Which addresses the answers of the router's DNS allow, and for how long. Text in, decisions
// out: resource-names does the reading and the writing. Times are seconds of a clock that
// only goes forward, addresses are hex.
//
// An address is let out for a list while an answer that gave it for a name of the list is
// valid. "full" is that name alone, "domain" is the name and everything under it. An address
// that was given for any other name as well is common: it is left to the engine, which sees
// the name of each connection, for HOLD after the last such answer or as long as it is valid.

'use strict';

export const HOLD = 3600;
export const LIMIT = 8192;
const LONGEST = 7 * 86400;

// The file made by resource_compile.lua.
export function load(text) {
	let conf = { table: null, ifaces: [], lists: [] }, list;
	for (let line in split(text, '\n')) {
		let w = split(line, ' ');
		if (w[0] == 'table') conf.table = w[1];
		else if (w[0] == 'ifaces') conf.ifaces = filter(slice(w, 1), length);
		else if (w[0] == 'list') push(conf.lists, list = { id: w[1], pool: { '4': [], '6': [] }, full: {}, domain: {} });
		else if (w[0] == 'pool') push(list.pool[w[1]], [ w[2], w[3] ]);
		else if (w[0] == 'full' || w[0] == 'domain') list[w[0]][w[1]] = true;
	}
	return conf;
};

function number(s, at, size) {
	let n = 0;
	for (let i = 0; i < size; i++) {
		let b = ord(s, at + i);
		if (b == null) return null;
		n = n * 256 + b;
	}
	return n;
}

// The name at a place of a message and where it ends. A name nobody writes in a list is "?".
function name_at(s, at) {
	let labels = [], end = null, jumps = 0, size = 0, odd = false;
	while (true) {
		let n = ord(s, at);
		if (n == null) return null;
		if (n == 0) return [ odd ? '?' : lc(join('.', labels)), end ?? at + 1 ];
		if (n >= 192) {
			let low = ord(s, at + 1);
			if (low == null || ++jumps > 20) return null;
			end ??= at + 2;
			at = (n - 192) * 256 + low;
			continue;
		}
		size += n + 1;
		if (n > 63 || size > 255) return null;
		let label = substr(s, at + 1, n);
		if (length(label) != n) return null;
		if (match(label, /[^A-Za-z0-9_-]/)) odd = true;
		push(labels, label);
		at += n + 1;
	}
}

// A DNS message -> { name, about: families, addrs: { 4: [], 6: [] }, ttl, whole } or null
// when it is no answer about addresses. ttl is the shortest one on the way to them.
export function parse(s, cut) {
	let flags = number(s, 2, 2), asked = number(s, 4, 2), answers = number(s, 6, 2);
	if (answers == null || flags < 0x8000 || (flags >> 11) % 16 != 0 || asked != 1) return null;
	let code = flags % 16, q = name_at(s, 12);
	if (!q || code != 0 && code != 3) return null;
	let type = number(s, q[1], 2), at = q[1] + 4;
	let about = code == 3 || type == 255 ? [ '4', '6' ] : type == 1 ? [ '4' ] : type == 28 ? [ '6' ] : null;
	if (!about || number(s, q[1] + 2, 2) != 1) return null;
	let out = { name: q[0], about, addrs: { '4': [], '6': [] }, ttl: LONGEST, whole: !cut && !((flags >> 9) % 2) };
	let next = {}, found = [];
	for (let i = 0; i < answers; i++) {
		let owner = name_at(s, at), size = owner && number(s, owner[1] + 8, 2);
		if (size == null) { out.whole = false; break; }
		let kind = number(s, owner[1], 2), ttl = number(s, owner[1] + 4, 4), data = owner[1] + 10;
		at = data + size;
		if (at > length(s)) { out.whole = false; break; }
		if (ttl >= 0x80000000) ttl = 0;
		if (kind == 5) { let to = name_at(s, data); if (to) next[owner[0]] = [ to[0], ttl ]; }
		else if (kind == 1 && size == 4 || kind == 28 && size == 16) push(found, [ owner[0], kind == 1 ? '4' : '6', hexenc(substr(s, data, size)), ttl ]);
	}
	let name = out.name;
	for (let i = 0; i < 20 && next[name]; i++) { out.ttl = min(out.ttl, next[name][1]); name = next[name][0]; }
	for (let r in found) if (r[0] == name) { push(out.addrs[r[1]], r[2]); out.ttl = min(out.ttl, r[3]); }
	return out;
};

function within(ranges, addr) {
	for (let r in ranges) if (addr >= r[0] && addr <= r[1]) return true;
	return false;
}

// Seconds since the start of the system, with their parts: a whole number divided by a whole
// number would lose them.
export function now() {
	let t = clock(true);
	return t[0] + t[1] / 1e9;
};

// Whether what is in a set may stay: it was written lately and lasts no longer than it should.
// The time that is left comes in whole seconds, so the same answer from the cache gives a little
// more or less for every packet. More can wait, less cannot. was = [ valid until, written at ].
export function stays(was, until, now) {
	return until >= was[0] && until - was[0] < 1.5 && now - was[1] < 3;
};

// What was written to the sets: key -> [ valid until, written at ]. An entry that has run out
// is gone from the set as well and is forgotten, whether its address comes again or not. One
// that is valid is never dropped: without it an address could not be taken back in time.
export function records() {
	let me = { by: {} };
	me.get = (key) => me.by[key];
	me.set = (key, until, now) => { if (until) me.by[key] = [ until, now ]; else delete me.by[key]; };
	me.prune = function(now) {
		for (let key in keys(me.by)) if (me.by[key][0] <= now) delete me.by[key];
		return length(me.by);
	};
	me.clear = () => { me.by = {}; };
	return me;
};

function owns(list, name) {
	if (list.full[name]) return true;
	for (let at = 0; at != null; ) {
		let rest = substr(name, at);
		if (list.domain[rest]) return true;
		let dot = index(rest, '.');
		at = dot < 0 ? null : at + dot + 1;
	}
	return false;
}

export function create(conf) {
	// seen[family][address][name] = [ valid until, foreign until ], given["family name"][address] = true
	// for each address the name has there.
	let me = { seen: { '4': {}, '6': {} }, given: {}, count: 0, closed: 0, news: false };

	function known(fam, addr) {
		for (let l in conf.lists) if (within(l.pool[fam], addr)) return true;
		return false;
	}
	function keep(fam, addr, name, until, hold) {
		let names = me.seen[fam][addr] ??= {};
		if (!names[name]) { me.count++; me.news = true; }
		(me.given[fam + ' ' + name] ??= {})[addr] = true;
		names[name] = [ until, max(hold, names[name]?.[1] ?? 0) ];
	}

	// Returns the addresses whose decision may be another one now: [ [ family, address ] ],
	// or null when there are too many names to remember: then nothing is allowed for a time.
	me.take = function(a, now) {
		let touched = [];
		if (me.closed > now) return touched;
		for (let fam in a.about) {
			let key = fam + ' ' + a.name, have = {};
			for (let addr in a.addrs[fam]) if (known(fam, addr)) have[addr] = true;
			// The last answer counts: what it does not name has gone.
			for (let addr in me.given[key]) if (!have[addr] && me.seen[fam][addr][a.name][0]) {
				me.seen[fam][addr][a.name][0] = 0;
				push(touched, [ fam, addr ]);
			}
			for (let addr in have) {
				keep(fam, addr, a.name, a.whole ? now + min(a.ttl, HOLD) : 0, now + max(a.ttl, HOLD));
				push(touched, [ fam, addr ]);
			}
		}
		if (me.count > LIMIT) {
			me.seen = { '4': {}, '6': {} }; me.given = {}; me.count = 0; me.closed = now + HOLD;
			return null;
		}
		return touched;
	};

	// For each list the address may belong to: [ list id, until when it is let out, or 0 ].
	me.decide = function(fam, addr, now) {
		let out = [];
		for (let l in conf.lists) if (within(l.pool[fam], addr)) {
			let until = 0;
			for (let name, e in me.seen[fam][addr] ?? {}) {
				if (owns(l, name)) until = max(until, e[0]);
				else if (e[1] > now) { until = 0; break; }
			}
			push(out, [ l.id, until > now ? until : 0 ]);
		}
		return out;
	};

	me.prune = function(now) {
		for (let fam, addrs in me.seen) for (let addr in keys(addrs)) {
			for (let name in keys(addrs[addr])) if (addrs[addr][name][0] <= now && addrs[addr][name][1] <= now) {
				let key = fam + ' ' + name;
				delete addrs[addr][name]; delete me.given[key][addr]; me.count--;
				if (!length(me.given[key])) delete me.given[key];
			}
			if (!length(addrs[addr])) delete addrs[addr];
		}
	};

	// Kept in RAM over a restart: which names an address is common for. How long it was let out
	// is not kept: nobody heard the answers in between, so an address waits for the next one.
	me.dump = function() {
		let out = [ 'closed ' + me.closed ];
		for (let fam, addrs in me.seen) for (let addr, names in addrs) for (let name, e in names) push(out, join(' ', [ 'seen', fam, addr, 0, e[1], name ]));
		return join('\n', out) + '\n';
	};
	me.restore = function(text, now) {
		for (let line in split(text, '\n')) {
			let w = split(line, ' ');
			if (w[0] == 'closed' && +w[1] <= now + HOLD) me.closed = +w[1];
			if (w[0] != 'seen' || length(w) != 6 || !(w[1] in me.seen) || !known(w[1], w[2]) || +w[4] > now + LONGEST) continue;
			keep(w[1], w[2], w[5], 0, +w[4]);
		}
		me.prune(now);
	};
	return me;
};
