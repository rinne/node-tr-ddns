'use strict';

// Shared test plumbing: locations of the code under test, free port
// allocation, a minimal DNS client that exposes the raw response, and
// helpers for the HTTP API and the command line program.

const path = require('node:path');
const net = require('node:net');
const dgram = require('node:dgram');
const fs = require('node:fs');
const os = require('node:os');
const { spawn } = require('node:child_process');
const { once } = require('node:events');

const { Packet } = require('dns2');

const ROOT = path.resolve(__dirname, '..');
const LIB = path.join(ROOT, 'lib');
const CLI = path.join(ROOT, 'bin', 'tr-ddns');
const LAUNCHER = path.join(ROOT, 'tr-ddns');

const lib = require(path.join(LIB, 'index.js'));

const TYPE = Object.assign({}, Packet.TYPE, { HTTPS: 65, SVCB: 64, DS: 43 });
const RCODE = { NOERROR: 0, FORMERR: 1, SERVFAIL: 2, NXDOMAIN: 3, NOTIMP: 4, REFUSED: 5 };

// Ports for the servers that the tests start. A port is found free
// first and bound by the server later, and in between something else
// could take it: another test file, as the files run in parallel
// processes, or any socket bound to port 0 or connecting out, which
// get their ports from the ephemeral range (32768 and up on Linux,
// 49152 and up elsewhere). So the ports come from below that range,
// and each test file takes them from a block of its own, starting at
// a random place in it so that two runs of the tests at the same time
// seldom meet. A port that is in use is skipped.
const PORT_BASE = 20000;
const PORT_SPAN = 12000;
const PORT_BLOCK = (function() {
	let files = fs.readdirSync(__dirname).filter((f) => f.endsWith('.test.js')).sort();
	let size = Math.floor(PORT_SPAN / Math.max(files.length, 1));
	let index = Math.max(files.indexOf(path.basename(require.main?.filename ?? '')), 0);
	return { first: PORT_BASE + (index * size), size: size, next: Math.floor(Math.random() * size) };
})();

function portIsFree(port, udp) {
	return new Promise(function(resolve) {
		let s = udp ? dgram.createSocket('udp4') : net.createServer();
		s.once('error', function() { resolve(false); });
		let bound = function() { s.close(function() { resolve(true); }); };
		if (udp) {
			s.bind(port, '127.0.0.1', bound);
		} else {
			s.listen(port, '127.0.0.1', bound);
		}
	});
}

async function findPort(tcp, udp) {
	for (let i = 0; i < PORT_BLOCK.size; i++) {
		let port = PORT_BLOCK.first + PORT_BLOCK.next;
		PORT_BLOCK.next = (PORT_BLOCK.next + 1) % PORT_BLOCK.size;
		if (((! tcp) || await portIsFree(port, false)) && ((! udp) || await portIsFree(port, true))) {
			return port;
		}
	}
	throw new Error('Unable to find a free port');
}

function freeTcpPort() {
	return findPort(true, false);
}

function freeUdpPort() {
	return findPort(false, true);
}

// A port that is free for both TCP and UDP on the loopback interface.
function freePort() {
	return findPort(true, true);
}

function buildQuery(name, type, opts) {
	let p = new Packet();
	p.header.id = opts?.id ?? (1 + Math.floor(Math.random() * 65534));
	p.header.rd = opts?.rd ?? 1;
	p.header.qr = opts?.qr ?? 0;
	p.header.opcode = opts?.opcode ?? 0;
	p.questions.push({ name: name, type: type, 'class': opts?.['class'] ?? Packet.CLASS.IN });
	for (let q of (opts?.extraQuestions ?? [])) {
		p.questions.push({ name: q.name, type: q.type, 'class': Packet.CLASS.IN });
	}
	if (opts?.edns) {
		p.additionals.push(opts?.ednsSize ? Packet.Resource.EDNS([], { udpPayloadSize: opts.ednsSize }) : Packet.Resource.EDNS([]));
	}
	return p.toBuffer();
}

// The time a query waits for its answer unless told otherwise. A test
// that expects an answer leaves it at that, as a busy machine can be
// slow to answer; a test that expects silence gives a short timeout.
const ANSWER_TIMEOUT_MS = 5000;

// Sends a datagram and resolves to the raw response, or to null when
// nothing arrives within the timeout or before signal aborts.
function udpExchange(port, buffer, timeoutMs, address, signal) {
	return new Promise(function(resolve, reject) {
		let s = dgram.createSocket((address && address.includes(':')) ? 'udp6' : 'udp4');
		let done = false;
		let finish = function(settle, v) {
			if (done) {
				return;
			}
			done = true;
			clearTimeout(timer);
			signal?.removeEventListener('abort', silent);
			s.close();
			settle(v);
		};
		let silent = function() { finish(resolve, null); };
		let timer = setTimeout(silent, timeoutMs ?? ANSWER_TIMEOUT_MS);
		signal?.addEventListener('abort', silent);
		s.once('error', function(e) { finish(reject, e); });
		s.once('message', function(m) { finish(resolve, m); });
		s.send(buffer, port, address ?? '127.0.0.1');
	});
}

function tcpExchange(port, buffer, timeoutMs, address, signal) {
	return new Promise(function(resolve, reject) {
		let chunks = [];
		let done = false;
		let c = net.connect(port, address ?? '127.0.0.1');
		let finish = function(v) {
			if (done) {
				return;
			}
			done = true;
			clearTimeout(timer);
			signal?.removeEventListener('abort', silent);
			c.destroy();
			resolve(v);
		};
		let silent = function() { finish(null); };
		let timer = setTimeout(silent, timeoutMs ?? ANSWER_TIMEOUT_MS);
		signal?.addEventListener('abort', silent);
		c.once('error', function(e) { if (! done) { done = true; clearTimeout(timer); signal?.removeEventListener('abort', silent); reject(e); } });
		c.on('connect', function() {
			let len = Buffer.alloc(2);
			len.writeUInt16BE(buffer.length);
			c.write(Buffer.concat([ len, buffer ]));
		});
		c.on('data', function(d) {
			chunks.push(d);
			let all = Buffer.concat(chunks);
			if ((all.length >= 2) && (all.length >= (2 + all.readUInt16BE(0)))) {
				finish(all.subarray(2, 2 + all.readUInt16BE(0)));
			}
		});
		c.on('close', function() { finish(null); });
	});
}

// Asks one question. Resolves to the parsed response packet (with the
// raw bytes in .raw), or to null when the server stays silent.
async function dnsQuery(port, name, type, opts) {
	let q = buildQuery(name, type, opts);
	let raw = await (opts?.tcp ? tcpExchange : udpExchange)(port, q, opts?.timeoutMs, opts?.address, opts?.signal);
	if (raw === null) {
		return null;
	}
	let p = Packet.parse(raw);
	p.raw = raw;
	return p;
}

// HTTP API call. GET with query parameters by default; with opts.json
// the parameters are sent as a JSON body in a POST.
async function apiCall(base, urlPath, params, opts) {
	let url = base + urlPath;
	let init = { method: opts?.method ?? 'GET', headers: Object.assign({}, opts?.headers) };
	if (opts?.json) {
		init.method = opts?.method ?? 'POST';
		init.headers['Content-Type'] = 'application/json';
		init.body = JSON.stringify(params ?? {});
	} else if (opts?.rawBody !== undefined) {
		init.body = opts.rawBody;
	} else if (params) {
		let u = new URLSearchParams();
		for (let [ k, v ] of Object.entries(params)) {
			for (let x of (Array.isArray(v) ? v : [ v ])) {
				u.append(k, x);
			}
		}
		let qs = u.toString();
		if (qs !== '') {
			url += '?' + qs;
		}
	}
	if (opts?.auth) {
		init.headers.Authorization = 'Basic ' + Buffer.from(opts.auth).toString('base64');
	}
	let res = await fetch(url, init);
	let text = await res.text();
	let body;
	try {
		body = JSON.parse(text);
	} catch (e) {
		body = undefined;
	}
	return { status: res.status, body: body, text: text, headers: res.headers };
}

// An API call through a Unix domain socket. Takes the same arguments
// as apiCall() and returns the same kind of result.
function socketCall(socketPath, urlPath, params, opts) {
	let http = require('node:http');
	let headers = Object.assign({}, opts?.headers);
	let method = opts?.method ?? 'GET';
	let body;
	if (opts?.json) {
		method = opts?.method ?? 'POST';
		headers['Content-Type'] = 'application/json';
		body = JSON.stringify(params ?? {});
	} else if (opts?.rawBody !== undefined) {
		body = opts.rawBody;
	} else if (params) {
		let u = new URLSearchParams();
		for (let [ k, v ] of Object.entries(params)) {
			for (let x of (Array.isArray(v) ? v : [ v ])) {
				u.append(k, x);
			}
		}
		let qs = u.toString();
		if (qs !== '') {
			urlPath += '?' + qs;
		}
	}
	if (opts?.auth) {
		headers.Authorization = 'Basic ' + Buffer.from(opts.auth).toString('base64');
	}
	return new Promise(function(resolve, reject) {
		let req = http.request({ socketPath: socketPath, path: urlPath, method: method, headers: headers }, function(res) {
			let chunks = [];
			res.on('data', (d) => chunks.push(d));
			res.on('end', function() {
				let text = Buffer.concat(chunks).toString('utf8');
				let parsed;
				try {
					parsed = JSON.parse(text);
				} catch (e) {
					parsed = undefined;
				}
				resolve({ status: res.statusCode, body: parsed, text: text, headers: new Headers(res.headers), raw: Buffer.concat(chunks) });
			});
		});
		req.on('error', reject);
		if (body !== undefined) {
			req.write(body);
		}
		req.end();
	});
}

// A DNS query over HTTP. where is { port } or { socket }. Resolves to
// { status, headers, packet, text }; packet is the parsed response
// when the server sent a DNS message. opts.method is GET (the default)
// or POST; opts.message replaces the query built from name and type.
function dohQuery(where, name, type, opts) {
	let http = require('node:http');
	let message = opts?.message ?? ((name === undefined) ? Buffer.alloc(0) : buildQuery(name, type, opts));
	let method = opts?.method ?? 'GET';
	let headers = Object.assign({}, opts?.headers);
	let urlPath = opts?.path ?? '/dns-query';
	let body;
	if (method === 'GET') {
		if (opts?.path === undefined) {
			urlPath += '?dns=' + message.toString('base64url');
		}
	} else {
		if (headers['Content-Type'] === undefined) {
			headers['Content-Type'] = 'application/dns-message';
		}
		headers['Content-Length'] = message.length;
		body = message;
	}
	let target = (where.socket !== undefined) ? { socketPath: where.socket } : { host: where.address ?? '127.0.0.1', port: where.port };
	return new Promise(function(resolve, reject) {
		let req = http.request(Object.assign({ path: urlPath, method: method, headers: headers, agent: false }, target), function(res) {
			let chunks = [];
			res.on('data', (d) => chunks.push(d));
			res.on('end', function() {
				let raw = Buffer.concat(chunks);
				let packet;
				if (res.headers['content-type'] === 'application/dns-message') {
					packet = Packet.parse(raw);
				}
				resolve({ status: res.statusCode, headers: res.headers, packet: packet, text: packet ? undefined : raw.toString('utf8'), raw: raw });
			});
		});
		req.on('error', reject);
		if (body !== undefined) {
			req.write(body);
		}
		req.end();
	});
}

// Runs fn with console.log, console.warn and console.error captured.
// Returns the captured lines.
async function captureConsole(fn) {
	let lines = [];
	let saved = { log: console.log, warn: console.warn, error: console.error };
	for (let k of Object.keys(saved)) {
		console[k] = function(...av) { lines.push(av.map((x) => ((typeof(x) === 'string') ? x : require('node:util').inspect(x))).join(' ')); };
	}
	try {
		await fn();
	} finally {
		Object.assign(console, saved);
	}
	return lines;
}

// Starts the three components on loopback ports. opts.db, opts.dns
// and opts.api are merged into the respective constructor options.
async function startStack(opts) {
	let db = new lib.NameDB(Object.assign({}, opts?.db));
	let dnsPort = await freePort();
	let apiPort = await freeTcpPort();
	let ns = new lib.NameServer(Object.assign({ nameDB: db,
												udp: true,
												udpListenPort: dnsPort,
												udpListenAddress: '127.0.0.1',
												tcp: true,
												tcpListenPort: dnsPort,
												tcpListenAddress: '127.0.0.1' },
											  opts?.dns));
	await once(ns, 'ready');
	let api = new lib.ApiServer(Object.assign({ nameDB: db, nameServer: ns, port: apiPort, address: '127.0.0.1' }, opts?.api));
	let base = 'http://127.0.0.1:' + apiPort;
	for (let i = 0; i < 100; i++) {
		try {
			await fetch(base + '/');
			break;
		} catch (e) {
			await new Promise((r) => setTimeout(r, 20));
		}
	}
	return {
		db, ns, api, dnsPort, apiPort, base,
		call: function(urlPath, params, o) { return apiCall(base, urlPath, params, o); },
		query: function(name, type, o) { return dnsQuery(dnsPort, name, type, o); },
		close: async function() {
			await api.close();
			await ns.close();
			db.close();
		}
	};
}

// Sends a DNS query with send(opts), where opts are options for
// dnsQuery(), and tells whether it was answered. A query that the rate
// limit drops shows at once in the counters that stats() returns, so
// there is no short timeout, which an answer could miss on a busy
// machine. The rate limit counts over periods of a second: a test
// that counts on several queries falling in one period stops the
// clock with t.mock.timers.
async function answered(stats, send) {
	let before = stats().dropped.rateLimited;
	let ac = new AbortController();
	let reply = send({ signal: ac.signal }).then((r) => (r !== null));
	let dropped = (async function() {
		while (! ac.signal.aborted) {
			if (stats().dropped.rateLimited > before) {
				return false;
			}
			await new Promise((r) => setTimeout(r, 5));
		}
	})();
	try {
		return await Promise.race([ reply, dropped ]);
	} finally {
		ac.abort();
	}
}

// The records of a host as they are dumped: every record type is
// present, the ones not given as empty arrays.
function full(data) {
	return Object.assign({ a: [], aaaa: [], txt: [], mx: [], cname: [], ns: [], srv: [], caa: [] }, data);
}

function tmpDir() {
	return fs.mkdtempSync(path.join(os.tmpdir(), 'tr-ddns-test-'));
}

// Runs the command line program to completion.
function runCli(args, opts) {
	return new Promise(function(resolve, reject) {
		let env = Object.assign({}, process.env, opts?.env);
		for (let k of Object.keys(env)) {
			if (k.startsWith('TR_DDNS_OPT_') && (! (opts?.env && (k in opts.env)))) {
				delete env[k];
			}
		}
		let c = spawn(process.execPath, [ opts?.cli ?? CLI ].concat(args), { env: env, stdio: [ 'ignore', 'pipe', 'pipe' ] });
		let stdout = '', stderr = '';
		c.stdout.on('data', function(d) { stdout += d; });
		c.stderr.on('data', function(d) { stderr += d; });
		// A program that was expected to exit but keeps running is
		// killed, and the test sees the signal.
		let timer = setTimeout(function() { c.kill('SIGKILL'); }, opts?.timeoutMs ?? 10000);
		c.on('error', function(e) { clearTimeout(timer); reject(e); });
		c.on('close', function(code, signal) { clearTimeout(timer); resolve({ code, signal, stdout, stderr }); });
	});
}

// Starts the command line program as a server and waits until its HTTP
// API answers. Returns a handle with stop() and the collected output.
async function startCli(args, opts) {
	let env = Object.assign({}, process.env, opts?.env);
	for (let k of Object.keys(env)) {
		if (k.startsWith('TR_DDNS_OPT_') && (! (opts?.env && (k in opts.env)))) {
			delete env[k];
		}
	}
	let c = spawn(process.execPath, [ opts?.cli ?? CLI ].concat(args), { env: env, cwd: opts?.cwd, stdio: [ 'ignore', 'pipe', 'pipe' ] });
	let h = { child: c, stdout: '', stderr: '', exited: false, code: null, signal: null };
	c.stdout.on('data', function(d) { h.stdout += d; });
	c.stderr.on('data', function(d) { h.stderr += d; });
	h.closed = new Promise(function(resolve) {
		c.on('close', function(code, signal) { h.exited = true; h.code = code; h.signal = signal; resolve(h); });
	});
	h.stop = async function(signal) {
		if (! h.exited) {
			c.kill(signal ?? 'SIGTERM');
		}
		return h.closed;
	};
	if (opts?.waitUrl) {
		let ok = false;
		for (let i = 0; (i < 250) && (! h.exited); i++) {
			try {
				await fetch(opts.waitUrl, opts?.waitInit);
				ok = true;
				break;
			} catch (e) {
				await new Promise((r) => setTimeout(r, 20));
			}
		}
		if (! ok) {
			await h.stop('SIGKILL');
			throw new Error('Server did not start: ' + h.stdout + h.stderr);
		}
	}
	return h;
}

async function waitFor(fn, timeoutMs) {
	let end = Date.now() + (timeoutMs ?? 3000);
	while (true) {
		let v = await fn();
		if (v) {
			return v;
		}
		if (Date.now() > end) {
			throw new Error('Condition not met in time');
		}
		await new Promise((r) => setTimeout(r, 20));
	}
}

// Waits until a server accepts connections on the Unix domain socket,
// or until the program h, if given, has exited. The socket file is
// there a moment before the server listens on it, so seeing the file
// is not enough.
async function waitForSocket(socketPath, h, timeoutMs) {
	await waitFor(function() {
		if (h?.exited) {
			return true;
		}
		return new Promise(function(resolve) {
			let c = net.connect(socketPath);
			c.once('connect', function() { c.destroy(); resolve(true); });
			c.once('error', function() { resolve(false); });
		});
	}, timeoutMs ?? 10000);
}

module.exports = {
	ROOT, LIB, CLI, LAUNCHER, lib, Packet, TYPE, RCODE,
	freePort, freeTcpPort, freeUdpPort,
	buildQuery, udpExchange, tcpExchange, dnsQuery, answered,
	apiCall, socketCall, dohQuery, captureConsole, full, startStack, tmpDir, runCli, startCli, waitFor, waitForSocket
};
