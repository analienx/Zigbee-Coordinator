'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {EventEmitter} = require('node:events');
const {join} = require('node:path');
const {randomUUID} = require('node:crypto');
const {setTimeout: delay} = require('node:timers/promises');
const Collector = require('./p7u_f2_collect.js');
const {loadRuntime, transportFor, requestF2, runBounded, decode, isExpectedPort, errorCode, F2RetryGate, PORT} = Collector._test;
const {sameRecord} = require('../host/r4-b4/p7u_diagnostic_worker.cjs');

const app = process.env.P7U_TEST_APP;
assert.ok(app, 'P7U_TEST_APP must point to a fixture with real installed herdsman');
const runtime = loadRuntime(app);
const {Frame} = runtime;
const {Znp} = require(join(app, 'node_modules/zigbee-herdsman/dist/adapter/z-stack/znp/znp.js'));
const nonce = Buffer.from('0123456789abcdef', 'hex');
const resolvePort = p => {
    if (p === PORT || p === '/dev/ttyACM0') return '/dev/ttyACM0';
    if (p === '/dev/ttyACM1') return p;
    throw new Error('not found');
};

function payload(n = nonce) {
    const b = Buffer.alloc(248);
    b.write('R4D4'); b[4] = 4;
    b.writeUInt16LE(248, 6);
    b.writeUInt32LE(0x01ffffff, 12);
    b.writeUInt32LE(1, 28);
    n.copy(b, 132);
    b[156] = 1; b[157] = 4; b[158] = 1;
    b.writeUInt32LE(10, 236);
    return b;
}

function fixture() {
    let znp, transport, adapter, feed, onWrite = () => {};
    const sent = [];
    if (runtime.mode === 'legacy') {
        znp = new Znp(PORT, 115200, false);
        znp.initialized = true;
        znp.unpiParser.on('parsed', znp.onUnpiParsed.bind(znp));
        znp.unpiWriter.writeFrame = frame => { sent.push(frame.toBuffer()); return onWrite(frame); };
        feed = data => znp.unpiParser.write(data);
        adapter = {znp, closing: false, interpanLock: false};
    } else {
        transport = new EventEmitter();
        Object.assign(transport, {isOpen: true, isSerial: true, isOpening: false, isClosing: false,
            options: {path: PORT},
            write(data) { sent.push(Buffer.from(data)); return onWrite(Frame.fromBuffer(data[1], data.length-1, data)); }});
        znp = new Znp(transport);
        feed = data => transport.emit('data', data);
        adapter = {znp, transport, interpanLock: false};
    }
    const owner = transportFor(adapter, runtime, resolvePort);
    const original = znp.onFrame;
    const count = znp.unpiParser?.listenerCount('parsed');
    const transportCount = transport?.listenerCount('data');
    return {znp, transport, adapter, owner, feed, sent,
        setWrite: f => { onWrite = f; },
        assertClean() {
            if (runtime.mode === 'legacy') assert.equal(znp.unpiParser.listenerCount('parsed'), count);
            else {
                assert.equal(znp.onFrame, original);
                assert.equal(Object.hasOwn(znp, 'onFrame'), false);
                assert.equal(transport.listenerCount('data'), transportCount);
            }
        }};
}
const f2 = (n = nonce) => new Frame(3, 1, 0xf2, payload(n)).toBuffer();
const rpc = () => new Frame(3, 0, 0, Buffer.from([3, 0x21, 0xf2])).toBuffer();
const ping = () => new Frame(3, 1, 1, Buffer.from([0x59, 0])).toBuffer();

test('exact runtime and persistent serial identity', () => {
    assert.match(runtime.hostPackage, /^Zigbee2MQTT 2\.14\.[24] \/ zigbee-herdsman (10\.10\.0|11\.3\.0)$/);
    assert.ok(isExpectedPort(PORT, resolvePort));
    assert.ok(isExpectedPort('/dev/ttyACM0', resolvePort));
    assert.ok(!isExpectedPort('/dev/ttyACM1', resolvePort));
    assert.ok(!isExpectedPort('tcp://192.168.50.59:6638', resolvePort));
    assert.ok(!isExpectedPort(PORT, () => { throw Error('missing'); }));
    const f = fixture();
    assert.ok(f.owner.ready());
    if (runtime.mode === 'legacy') f.znp.path = '/dev/ttyACM1';
    else f.transport.options.path = '/dev/ttyACM1';
    assert.ok(!f.owner.ready());
});

test('real parser: split frames, wrong nonce, bad FCS, unrelated frame, matched response', async () => {
    const f = fixture();
    const seen = [];
    f.znp.on('received', x => seen.push(x.command.name));
    f.setWrite(frame => {
        assert.equal(frame.commandID, 0xf2);
        assert.deepEqual(frame.data, nonce);
        const bad = f2();
        bad[bad.length - 1] ^= 0x01;
        const good = f2();
        f.feed(Buffer.concat([ping(), f2(Buffer.alloc(8, 0x55)), bad, good.subarray(0, 33)]));
        f.feed(good.subarray(33));
        return false; // a transport backpressure signal is not a write failure
    });
    const data = await runBounded(f.znp.queue, () => requestF2(f.owner, runtime, nonce, 1000));
    assert.deepEqual(data, payload());
    assert.deepEqual(seen, ['ping']);
    assert.equal(f.sent.length, 1);
    f.assertClean();
});

test('real parser: RPC rejection, timeout, and immediate write failure clean up', async () => {
    const f = fixture();
    f.setWrite(() => f.feed(rpc()));
    await assert.rejects(requestF2(f.owner, runtime, nonce, 100), /F2_RPC_REJECTED/);
    f.assertClean();
    f.setWrite(() => {});
    await assert.rejects(requestF2(f.owner, runtime, nonce, 20), /F2_REPLY_TIMEOUT/);
    f.assertClean();
    f.setWrite(() => { throw Error('private data must not be copied'); });
    await assert.rejects(requestF2(f.owner, runtime, nonce, 100), /^Error: F2_WRITE_FAILED$/);
    f.assertClean();
    f.setWrite(() => f.feed(f2()));
    assert.deepEqual(await requestF2(f.owner, runtime, nonce, 100), payload());
    f.assertClean();
});

test('late prior F2 cannot satisfy the next nonce; invalid nonce writes nothing', async () => {
    const f = fixture();
    const next = Buffer.alloc(8, 0x19);
    await assert.rejects(requestF2(f.owner, runtime, Buffer.alloc(7)), /F2_NONCE_INVALID/);
    assert.equal(f.sent.length, 0);
    f.setWrite(() => {});
    await assert.rejects(requestF2(f.owner, runtime, nonce, 20), /F2_REPLY_TIMEOUT/);
    f.setWrite(() => f.feed(Buffer.concat([f2(nonce), f2(next)])));
    assert.deepEqual(await requestF2(f.owner, runtime, next, 100), payload(next));
    f.assertClean();
});

test('real mutex: native command cannot interleave with F2', async () => {
    const f = fixture();
    f.setWrite(frame => {
        if (frame.commandID === 0xf2) setTimeout(() => f.feed(f2()), 20);
        else if (frame.commandID === 1) f.feed(ping());
        else assert.fail('unexpected frame');
    });
    const reading = runBounded(f.znp.queue, () => requestF2(f.owner, runtime, nonce, 1000));
    await delay(1);
    const standard = f.znp.request(1, 'ping', {capabilities: 1});
    await delay(2);
    assert.equal(f.sent.length, 1);
    await reading;
    const response = await standard;
    assert.equal(response.payload.capabilities, 0x59);
    assert.deepEqual(f.sent.map(x => x[3]), [0xf2, 1]);
    f.assertClean();
});

test('real mutex: expired queued callback cannot send, even after release', async () => {
    const f = fixture();
    let release;
    const lock = f.znp.queue.run(() => new Promise(resolve => { release = resolve; }));
    let executed = false;
    assert.deepEqual(await runBounded(f.znp.queue, () => { executed = true; }, 15),
        {kind: 'SKIPPED', reason: 'OWNER_WAIT_TOO_LONG'});
    release(); await lock;
    await delay(1);
    assert.equal(executed, false);
    assert.equal(await runBounded(f.znp.queue, async () => 42), 42);
});

test('real mutex: clear() drops waiter but not collector deadline', async () => {
    const f = fixture();
    let release;
    const lock = f.znp.queue.run(() => new Promise(resolve => { release = resolve; }));
    let executed = false;
    const wait = runBounded(f.znp.queue, () => { executed = true; }, 20);
    await delay(2);
    f.znp.queue.clear();
    assert.deepEqual(await wait, {kind: 'SKIPPED', reason: 'OWNER_WAIT_TOO_LONG'});
    release(); await lock;
    assert.equal(executed, false);
});

test('unsupported interface or wrong owner is rejected before write', async () => {
    const f = fixture();
    assert.throws(() => transportFor({znp: {}}, runtime, resolvePort), /F2_MUTEX_API_UNAVAILABLE/);
    if (runtime.mode === 'legacy') f.znp.initialized = false;
    else f.transport.isOpen = false;
    await assert.rejects(requestF2(f.owner, runtime, nonce, 100), /F2_OWNER_NOT_READY/);
    assert.equal(f.sent.length, 0);
    f.assertClean();
    if (runtime.mode === 'transport') {
        f.transport.isOpen = true;
        Object.preventExtensions(f.znp);
        await assert.rejects(requestF2(f.owner, runtime, nonce, 100), /F2_HOOK_API_UNAVAILABLE/);
        assert.equal(f.sent.length, 0);
        f.assertClean();
    }
});

test('unchanged native decoder produces a journal-compatible record; rejects invalid data', () => {
    const b = payload();
    const data = decode(b, nonce, Buffer.alloc(32, 1));
    const record = {
        schema: 'p7u-b4-native-sample-v1', kind: 'VALID', utc: Date.now(),
        monotonicReceiveNs: '12345', hostRunId: randomUUID(), ownerGeneration: randomUUID(),
        processUptimeMs: 2000, probeLatencyMs: 2, sourceAbi: 4, imageRuntimeAttested: false,
        hostPackage: runtime.hostPackage, submissionState: 'RECEIVED', ...data
    };
    assert.ok(sameRecord(record).length > 0);
    assert.equal(data.sequence, 1);
    assert.equal(data.uartProgress.tickPeriodUs, 10);
    assert.throws(() => decode(b, Buffer.alloc(8), Buffer.alloc(32)), /F2_REPLY_FORMAT/);
    b.writeUInt32LE(0, 28);
    assert.throws(() => decode(b, nonce, Buffer.alloc(32)), /F2_REPLY_COUNTERS/);
    assert.equal(errorCode(new Error('secret data')), 'F2_INFRASTRUCTURE_ERROR');
    assert.equal(errorCode(new Error('P7U_F2_WRITER_HOLD_MANIFEST_INVALID')), 'P7U_F2_WRITER_HOLD_MANIFEST_INVALID');
});

test('stop holds worker termination until pending durable ACK', async () => {
    let terminated = false;
    const collector = new Collector({}, null, {}, null, null, null, null, null, null, {error() {}, info() {}, warning() {}});
    collector.worker = {terminate: async () => { terminated = true; }};
    collector.runtime = runtime;
    collector.observe = async () => ({kind: 'SKIPPED', reason: 'OTA_ACTIVE'});
    collector.worker.postMessage = message => {
        assert.equal(message.record.kind, 'SKIPPED');
        assert.equal(message.record.submissionState, 'NONE');
        assert.ok(sameRecord(message.record).length);
    };
    await collector.sample();
    const stopping = collector.stop();
    await delay(5);
    assert.equal(terminated, false);
    collector.settleAck();
    await stopping;
    assert.equal(terminated, true);
});

test('transient observation error is journaled as SKIPPED, contract mismatch fails closed', async () => {
    const logs = [];
    const collector = new Collector({}, null, {}, null, null, null, null, null, null,
        {error() {}, info() {}, warning: x => logs.push(x)});
    collector.runtime = runtime;
    let record;
    collector.worker = {postMessage: m => { record = m.record; }, terminate: async () => {}};
    collector.observe = async () => { throw new TypeError('arbitrary payload'); };
    await collector.sample();
    assert.equal(record.reason, 'F2_TYPE_ERROR');
    assert.equal(record.submissionState, 'NONE');
    assert.ok(logs[0].includes('F2_TYPE_ERROR'));
    assert.ok(!logs[0].includes('arbitrary payload'));
    collector.settleAck();
    collector.observe = async () => { throw new Error('F2_TRANSPORT_API_UNAVAILABLE'); };
    await assert.rejects(collector.sample(), /F2_TRANSPORT_API_UNAVAILABLE/);
    await collector.stop();
});

test('retry requires a matched ordinary SRSP and cooldown; three losses quarantine', async () => {
    const f = fixture();
    const gate = new F2RetryGate();
    gate.bind(f.znp);
    const original = f.znp.waitress.resolve;
    gate.failed('F2_REPLY_TIMEOUT', 1000);
    assert.equal(gate.reason(61_000), 'F2_WAIT_FOR_MATCHED_SRSP');
    f.feed(ping()); // real valid frame, but not matched to an outstanding waiter
    assert.equal(gate.reason(61_001), 'F2_WAIT_FOR_MATCHED_SRSP');
    f.setWrite(frame => {
        assert.equal(frame.commandID, 1);
        f.feed(ping());
    });
    await f.znp.request(1, 'ping', {capabilities: 1});
    assert.equal(gate.reason(60_999), 'F2_WAIT_FOR_MATCHED_SRSP');
    assert.equal(gate.reason(61_000), null);
    assert.equal(f.znp.waitress.resolve, original);
    assert.equal(Object.hasOwn(f.znp.waitress, 'resolve'), false);

    gate.failed('F2_REPLY_TIMEOUT', 61_000);
    await f.znp.request(1, 'ping', {capabilities: 1});
    assert.equal(gate.reason(121_000), null);
    gate.failed('F2_REPLY_TIMEOUT', 121_000);
    assert.equal(gate.reason(999_999), 'F2_PROBE_QUARANTINED');
    assert.equal(f.znp.waitress.resolve, original);

    // Rebinding the same owner cannot reopen a quarantined probe.
    gate.bind(f.znp);
    assert.equal(gate.reason(999_999), 'F2_PROBE_QUARANTINED');
    gate.bind(fixture().znp);
    assert.equal(gate.reason(), null);
    gate.clear();
});

test('invalid diagnostic body quarantines immediately; stop detaches progress witness', async () => {
    const f = fixture();
    const gate = new F2RetryGate();
    gate.bind(f.znp);
    gate.failed('F2_REPLY_FORMAT', 1000);
    assert.equal(gate.reason(999_999), 'F2_PROBE_QUARANTINED');
    gate.clear();
    gate.failed('F2_REPLY_TIMEOUT', 1000);
    assert.equal(Object.hasOwn(f.znp.waitress, 'resolve'), true);
    gate.clear();
    assert.equal(Object.hasOwn(f.znp.waitress, 'resolve'), false);
});
