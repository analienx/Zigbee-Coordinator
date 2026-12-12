// Read-only R4 F2 telemetry through the existing Zigbee2MQTT serial owner.
// No second port, firmware writes, reset or global herdsman patch.
'use strict';
const fs = require('node:fs');
const {join} = require('node:path');
const {createHmac, randomBytes, randomUUID} = require('node:crypto');
const {Worker} = require('node:worker_threads');

const PORT = '/dev/serial/by-id/usb-SMLIGHT_SMLIGHT_SLZB-06p7U_SLZB-06p7U115236-if00';
const ROOT = '/config/zigbee2mqtt/p7u-b4-diagnostics';
const WRITER = '/config/zigbee2mqtt/p7u_live_evidence/p7u_diagnostic_worker.cjs';
const PERIOD_MS = 10 * 60_000;
const PHASE_MS = 7 * 60_000;
const RESPONSE_MS = 3000;
const WAIT_MS = 2000;
const SUPPORTED = new Map([['10.10.0', 'legacy'], ['11.3.0', 'transport']]);

function loadRuntime(app = '/app') {
    const z2m = require(join(app, 'package.json')).version;
    if (typeof z2m !== 'string' || !/^\d+\.\d+\.\d+(?:[-+][\w.-]+)?$/.test(z2m))
        throw new Error('F2_Z2M_VERSION_API_UNAVAILABLE');
    const root = join(app, 'node_modules', 'zigbee-herdsman');
    const version = require(join(root, 'package.json')).version;
    const mode = SUPPORTED.get(version);
    if (!mode) throw new Error('F2_UNSUPPORTED_HERDSMAN');
    const {Frame} = require(join(root, 'dist/adapter/z-stack/unpi/frame.js'));
    if (typeof Frame !== 'function') throw new Error('F2_FRAME_API_UNAVAILABLE');
    return {mode, Frame, hostPackage: 'Zigbee2MQTT ' + z2m + ' / zigbee-herdsman ' + version};
}

function isExpectedPort(path, realpath = fs.realpathSync) {
    if (typeof path !== 'string' || !path.startsWith('/dev/')) return false;
    try {
        // Require the persistent identity even when discovery resolved its symlink.
        return realpath(PORT) === realpath(path);
    } catch { return false; }
}

function transportFor(adapter, runtime, realpath) {
    const znp = adapter?.znp;
    if (!znp) return null;
    if (typeof znp.queue?.run !== 'function' || typeof znp.queue.count !== 'number')
        throw new Error('F2_MUTEX_API_UNAVAILABLE');
    if (runtime.mode === 'legacy') {
        if (typeof znp.isInitialized !== 'function' ||
            typeof znp.unpiParser?.on !== 'function' || typeof znp.unpiParser?.off !== 'function' ||
            typeof znp.unpiWriter?.writeFrame !== 'function')
            throw new Error('F2_LEGACY_API_UNAVAILABLE');
        return {znp, ready: () => adapter.znp === znp && znp.isInitialized() && !adapter.closing &&
            isExpectedPort(znp.path, realpath)};
    }
    const t = znp.transport;
    if (!t || t !== adapter.transport || typeof t.write !== 'function' ||
        typeof t.isOpen !== 'boolean' || typeof znp.onFrame !== 'function' ||
        typeof runtime.Frame.fromBuffer !== 'function' ||
        typeof runtime.Frame.prototype.toBuffer !== 'function')
        throw new Error('F2_TRANSPORT_API_UNAVAILABLE');
    return {znp, transport: t, ready: () => adapter.znp === znp && adapter.transport === t &&
        znp.transport === t && t.isOpen && t.isSerial &&
        !t.isOpening && !t.isClosing && isExpectedPort(t.options?.path, realpath)};
}

// Resolve a nonce-correlated reply on the existing parser. The v11 hook is
// per-instance, per-request; no second frame parser or replacement data listener.
// Every unrelated or malformed frame continues through herdsman's own handler.
// Suppress only the matched F2 response, which herdsman cannot decode itself.
function requestF2(owner, runtime, nonce, timeout = RESPONSE_MS) {
    const {znp, transport} = owner;
    if (!Buffer.isBuffer(nonce) || nonce.length !== 8) return Promise.reject(new Error('F2_NONCE_INVALID'));
    return new Promise((resolve, reject) => {
        let settled = false, detach = () => {}, timer;
        const finish = (error, data) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            detach();
            if (error) reject(error); else resolve(data);
        };
        const accept = frame => {
            if (frame.type !== 3 || !Buffer.isBuffer(frame.data)) return false;
            if (frame.subsystem === 1 && frame.commandID === 0xf2 &&
                frame.data.length === 248 && nonce.equals(frame.data.subarray(132, 140))) {
                finish(null, Buffer.from(frame.data));
                return true;
            }
            if (frame.subsystem === 0 && frame.commandID === 0 &&
                frame.data.length === 3 && frame.data[1] === 0x21 && frame.data[2] === 0xf2) {
                finish(new Error('F2_RPC_REJECTED'));
                return true;
            }
            return false;
        };
        try {
            if (!owner.ready()) throw new Error('F2_OWNER_NOT_READY');
            if (runtime.mode === 'legacy') {
                const parser = znp.unpiParser;
                const listener = frame => { accept(frame); };
                detach = () => parser.off('parsed', listener);
                parser.on('parsed', listener);
            } else {
                const original = znp.onFrame;
                const own = Object.getOwnPropertyDescriptor(znp, 'onFrame');
                const hook = function(buffer, length, fcsPosition) {
                    let matched = false;
                    // Only inspect candidate SYS F2 / RPC error frames. Use
                    // upstream checksum validation; never trust arbitrary chunks.
                    if (Buffer.isBuffer(buffer) && buffer.length >= 5 &&
                        (buffer[2] === 0x61 && buffer[3] === 0xf2 ||
                         buffer[2] === 0x60 && buffer[3] === 0)) {
                        let frame;
                        try { frame = runtime.Frame.fromBuffer(length, fcsPosition, buffer); }
                        catch { /* stock handler receives malformed frames */ }
                        if (frame) matched = accept(frame);
                    }
                    if (!matched) return original.call(this, buffer, length, fcsPosition);
                };
                detach = () => {
                    if (znp.onFrame !== hook) return; // never overwrite another owner
                    if (own) Object.defineProperty(znp, 'onFrame', own);
                    else delete znp.onFrame;
                };
                try { Object.defineProperty(znp, 'onFrame', {value: hook, configurable: true, writable: true}); }
                catch { throw new Error('F2_HOOK_API_UNAVAILABLE'); }
            }
            timer = setTimeout(() => finish(new Error('F2_REPLY_TIMEOUT')), timeout);
            const frame = new runtime.Frame(1, 1, 0xf2, nonce);
            if (runtime.mode === 'legacy') znp.unpiWriter.writeFrame(frame);
            else transport.write(frame.toBuffer()); // false = backpressure, not rejection
        } catch (error) {
            finish(['F2_OWNER_NOT_READY', 'F2_HOOK_API_UNAVAILABLE'].includes(error.message) ? error : new Error('F2_WRITE_FAILED'));
        }
    });
}

// A queued mutex waiter can be discarded by herdsman's clear() on close.
// Bound the admission wait, and prevent an expired callback from transmitting.
// Once admitted, the mutex stays owned until the request actually settles.
function runBounded(queue, fn, waitMs = WAIT_MS) {
    return new Promise((resolve, reject) => {
        let expired = false;
        const timer = setTimeout(() => {
            expired = true;
            resolve({kind: 'SKIPPED', reason: 'OWNER_WAIT_TOO_LONG'});
        }, waitMs);
        Promise.resolve().then(() => queue.run(async () => {
            if (expired) return;
            clearTimeout(timer);
            return fn();
        })).then(value => {
            clearTimeout(timer);
            if (!expired) resolve(value);
        }, error => {
            clearTimeout(timer);
            if (!expired) reject(error);
        });
    });
}

// Optional telemetry must not repeatedly hold a sick coordinator's production
// mutex. A lost reply permits a fresh nonce only after cooldown AND a matched
// ordinary SRSP. Observe the existing Waitress result only during cooldown;
// no extra traffic, no payload retention, no modification to its return value.
class F2RetryGate {
    constructor() { this.failures = 0; this.hard = false; this.detach = () => {}; }
    bind(znp) {
        if (znp && znp !== this.znp) {
            this.clear();
            this.znp = znp;
        }
    }
    clear() {
        this.detach();
        this.detach = () => {};
        this.failures = 0;
        this.hard = false;
        this.progress = false;
        this.notBefore = 0;
    }
    reason(now = Date.now()) {
        if (this.hard) return 'F2_PROBE_QUARANTINED';
        if (this.failures && (!this.progress || now < this.notBefore))
            return 'F2_WAIT_FOR_MATCHED_SRSP';
        return null;
    }
    failed(code, now = Date.now()) {
        this.detach();
        if (code !== 'F2_REPLY_TIMEOUT' || ++this.failures >= 3) {
            this.hard = true;
            return;
        }
        this.progress = false;
        this.notBefore = now + 60_000;
        const waitress = this.znp?.waitress;
        if (typeof waitress?.resolve !== 'function') { this.hard = true; return; }
        const original = waitress.resolve;
        const own = Object.getOwnPropertyDescriptor(waitress, 'resolve');
        const gate = this;
        const hook = function(object) {
            const matched = original.call(this, object);
            if (matched === true && object?.type === 3 && [1, 4, 5, 7].includes(object.subsystem) &&
                object.command?.ID !== 0xf2 && object.command?.ID !== 0xf1) {
                gate.progress = true;
                gate.detach();
            }
            return matched;
        };
        this.detach = () => {
            if (waitress.resolve !== hook) return;
            try {
                if (own) Object.defineProperty(waitress, 'resolve', own);
                else delete waitress.resolve;
            } catch { gate.hard = true; }
        };
        try { Object.defineProperty(waitress, 'resolve', {value: hook, configurable: true, writable: true}); }
        catch { this.hard = true; }
    }
}

const LIFECYCLE_FIELDS = [
    'allProduced', 'allEnqueued', 'allAllocFailed', 'allSendFailed', 'allNpiReceived',
    'allFramedQueued', 'allFramingFailed', 'allTlSubmitted', 'allTlRejected', 'afDataProduced',
    'afDataEnqueued', 'afDataAllocFailed', 'afDataSendFailed', 'afDataNpiReceived',
    'afDataFramedQueued', 'afDataFramingFailed', 'afDataTlSubmitted', 'afDataTlRejected',
];
const UART_FIELDS = [
    'npiRequests', 'mtEntered', 'mtReturned', 'uartWriteAccepted', 'uartWriteRejected',
    'uartCallbackOk', 'uartCallbackError', 'uartLengthMismatch', 'stateFlags', 'uartRxBytes',
    'firstFaultKind', 'firstFaultStatusBits', 'firstFaultExpected', 'firstFaultActual',
    'firstFaultFlags', 'firstFaultTick', 'firstFaultCommand', 'npiWakes', 'b1FirstFailure', 'tickPeriodUs',
];

function decode(data, nonce, epochKey) {
    if (!Buffer.isBuffer(data) || data.length !== 248 || data.toString('ascii', 0, 4) !== 'R4D4' ||
        data[4] !== 4 || data[5] !== 0 || data.readUInt16LE(6) !== data.length ||
        data[157] !== 4 || data[158] > 1 || data[159] !== 0 || !nonce.equals(data.subarray(132, 140))) {
        throw new Error('F2_REPLY_FORMAT');
    }
    const u32 = offset => data.readUInt32LE(offset);
    const epoch = data.subarray(16, 24);
    const hasEpoch = !epoch.equals(Buffer.alloc(8));
    if (u32(8) !== Number(hasEpoch) || u32(12) !== 0x01ffffff || u32(24) !== 0 ||
        u32(28) === 0 || u32(32) > u32(36) || u32(40) > u32(44) ||
        u32(140) > u32(148) || u32(144) > u32(152) || Boolean(data[158]) === (data[156] === 255)) {
        throw new Error('F2_REPLY_COUNTERS');
    }
    const map = (fields, start) => Object.fromEntries(fields.map((key, index) => [key, u32(start + 4 * index)]));
    return {
        abi: 4, minor: 4, sequence: u32(28), validityMask: u32(12),
        srspDepth: u32(32), srspHighWater: u32(36), asyncDepth: u32(40),
        asyncHighWater: u32(44), srspEnqueued: u32(48), uartTxFinishedEvents: u32(52),
        mtLifecycle: map(LIFECYCLE_FIELDS, 56), uartProgress: map(UART_FIELDS, 160),
        congestion: {srspQueuedBytes: u32(140), asyncQueuedBytes: u32(144),
            srspBytesHighWater: u32(148), asyncBytesHighWater: u32(152),
            maxSrspQueueAgeTicks: u32(240), maxAsyncQueueAgeTicks: u32(128),
            maxReadyServiceGapTicks: u32(244)},
        radioEpochTag: hasEpoch ? createHmac('sha256', epochKey).update(epoch).digest('hex').slice(0, 24) : null,
        radioEpochHardwareVerified: false,
        resetReason: data[158] ? data[156] : null,
    };
}

// Never write arbitrary exception text (potentially containing network secrets).
function errorCode(error) {
    return /^(?:F2_|P7U_F2_WRITER_HOLD_)[A-Z0-9_]{1,60}$/.test(error?.message ?? '') ? error.message :
        'F2_' + (error instanceof TypeError ? 'TYPE_ERROR' : 'INFRASTRUCTURE_ERROR');
}

class P7uF2Collect {
    constructor(zigbee, _mqtt, state, _publish, _events, _enable, _restart, _add, _settings, logger) {
        this.zigbee = zigbee;
        this.state = state;
        this.logger = logger;
        this.run = randomUUID();
        this.owner = randomUUID();
        this.epochKey = randomBytes(32);
        this.id = 0;
        this.retryGate = new F2RetryGate();
    }

    start() {
        if (this.worker || this.stopping) return;
        try { this.runtime = loadRuntime(); }
        catch (error) {
            this.logger.error('p7u_f2_collect: unsupported runtime: ' + errorCode(error));
            return;
        }
        const worker = new Worker(WRITER, {workerData: {schema: 'p7u-f2-worker-v2', root: ROOT}});
        this.worker = worker;
        worker.on('message', message => {
            if (this.worker !== worker) return;
            if (message.type === 'ready') {
                if (!this.stopping) this.schedule(process.uptime() < 120 ? 75_000 : 1000);
            } else if (message.type === 'committed' && message.id === this.pendingId) {
                this.settleAck();
                if (this.stopping) return;
                const nextSlot = (PHASE_MS - Date.now() % PERIOD_MS + PERIOD_MS) % PERIOD_MS || PERIOD_MS;
                // Only pre-wire transient skips get a faster retry. Sent or
                // uncertain failures remain on the normal phase cadence.
                const fastRetry = this.lastOutcome === 'SKIPPED' &&
                    !['F2_PROBE_QUARANTINED', 'F2_WAIT_FOR_MATCHED_SRSP'].includes(this.lastReason);
                const delay = fastRetry ? Math.min(120_000, nextSlot) : nextSlot;
                this.logger.info('p7u_f2_collect: ' + this.lastOutcome + ', committed #' +
                    message.receipt.sequence + '; next ' + new Date(Date.now() + delay).toISOString());
                this.schedule(delay);
            } else if (message.type === 'fatal') {
                this.settleAck();
                this.disable('writer fatal: ' + errorCode(new Error(message.reason)));
            }
        });
        worker.on('error', () => {
            if (this.worker !== worker) return;
            this.settleAck();
            this.disable('writer error');
        });
        worker.on('exit', () => {
            if (this.worker !== worker) return;
            this.settleAck();
            if (!this.stopping) this.disable('writer exited');
        });
    }

    settleAck() {
        clearTimeout(this.ack);
        this.pendingId = undefined;
        const resolve = this.ackResolve;
        this.ackResolve = undefined;
        this.pendingAck = undefined;
        if (resolve) resolve();
    }

    stop() {
        if (this.stopPromise) return this.stopPromise;
        this.stopping = true;
        clearTimeout(this.timer);
        this.stopPromise = (async () => {
            // An admitted request keeps the mutex until response/timeout.
            // A queued request cannot send after stop. Allow a pending durable
            // append to ACK before terminating its worker.
            if (this.inFlight) await this.inFlight.catch(() => {});
            this.retryGate.clear();
            if (this.pendingAck) await this.pendingAck;
            const worker = this.worker;
            this.worker = undefined;
            if (worker) await worker.terminate();
        })();
        return this.stopPromise;
    }

    disable(reason) {
        if (this.stopping) return;
        this.logger.error('p7u_f2_collect: collection stopped: ' + reason);
        void this.stop().catch(() => this.logger.error('p7u_f2_collect: worker shutdown failed'));
    }

    schedule(delay) {
        if (this.stopping || !this.worker) return;
        clearTimeout(this.timer);
        this.timer = setTimeout(() => {
            if (this.stopping || this.inFlight || this.pendingId !== undefined) return;
            this.inFlight = this.sample().catch(error => this.disable('journal infrastructure: ' + errorCode(error)))
                .finally(() => { this.inFlight = undefined; });
        }, delay);
        this.timer.unref();
    }

    admission(adapter, owner) {
        if (this.stopping || !this.worker || !owner?.ready() ||
            adapter.interpanLock || owner.znp.queue.count > 0) return 'ZNP_NOT_READY_OR_BUSY';
        const gateReason = this.retryGate.reason();
        if (gateReason) return gateReason;
        for (const device of this.zigbee.devicesIterator()) {
            if (this.state.get(device).update?.state === 'updating') return 'OTA_ACTIVE';
        }
        return null;
    }

    async observe(started) {
        const adapter = this.zigbee.zhController?.adapter;
        const owner = transportFor(adapter, this.runtime);
        if (owner) this.retryGate.bind(owner.znp);
        const reason = this.admission(adapter, owner);
        if (reason) return {kind: 'SKIPPED', reason};
        return runBounded(owner.znp.queue, async () => {
            const reason = this.admission(adapter, owner);
            if (reason) return {kind: 'SKIPPED', reason};
            if (this.zigbee.zhController?.adapter !== adapter || performance.now() - started > WAIT_MS)
                return {kind: 'SKIPPED', reason: 'OWNER_CHANGED_OR_WAIT_TOO_LONG'};
            const nonce = randomBytes(8);
            try {
                const native = decode(await requestF2(owner, this.runtime, nonce), nonce, this.epochKey);
                if (native.radioEpochTag !== null && this.lastSequence?.tag === native.radioEpochTag &&
                    native.sequence <= this.lastSequence.number) throw new Error('F2_SEQUENCE_NOT_ADVANCING');
                this.lastSequence = {tag: native.radioEpochTag, number: native.sequence};
                this.retryGate.clear();
                return {kind: 'VALID', submissionState: 'RECEIVED', ...native};
            } catch (error) {
                const reason = errorCode(error);
                if (reason.endsWith('_API_UNAVAILABLE')) throw error;
                if (reason === 'F2_OWNER_NOT_READY') return {kind: 'SKIPPED', reason};
                if (!this.stopping) this.retryGate.failed(reason);
                return {kind: 'FAILED', reason, failureClass: reason,
                    submissionState: 'SENT_OR_UNCERTAIN', timingQuality: 'HOST_TIMING_UNCERTAIN'};
            }
        });
    }

    async sample() {
        if (!this.worker || this.stopping) return;
        const started = performance.now();
        let sample;
        try { sample = await this.observe(started); }
        catch (error) {
            const reason = errorCode(error);
            // Contract mismatch is not transient. Never keep probing unknown interfaces.
            if (reason.endsWith('_API_UNAVAILABLE')) throw error;
            this.logger.warning('p7u_f2_collect: observation deferred: ' + reason);
            sample = {kind: 'SKIPPED', reason};
        }
        if (!this.worker || this.stopping) return;
        if (sample.kind === 'SKIPPED') Object.assign(sample, {submissionState: 'NONE', timingQuality: 'NOT_PROBED'});
        this.lastOutcome = sample.kind;
        this.lastReason = sample.reason;
        const record = {
            schema: 'p7u-b4-native-sample-v1', utc: Date.now(),
            monotonicReceiveNs: process.hrtime.bigint().toString(),
            hostRunId: this.run, ownerGeneration: this.owner,
            processUptimeMs: Math.round(process.uptime() * 1000),
            probeLatencyMs: Math.round(performance.now() - started),
            sourceAbi: 4, imageRuntimeAttested: false, hostPackage: this.runtime.hostPackage,
            ...sample,
        };
        this.pendingId = ++this.id;
        this.pendingAck = new Promise(resolve => { this.ackResolve = resolve; });
        this.ack = setTimeout(() => {
            this.settleAck();
            this.disable('journal ACK timed out');
        }, 15_000);
        this.ack.unref();
        try { this.worker.postMessage({type: 'append', id: this.pendingId, record}); }
        catch (error) { this.settleAck(); throw error; }
    }
}
module.exports = P7uF2Collect;
module.exports._test = {loadRuntime, transportFor, requestF2, runBounded, decode, isExpectedPort, errorCode, F2RetryGate, PORT};
