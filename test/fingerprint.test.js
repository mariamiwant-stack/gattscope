'use strict';

/* test/fingerprint.test.js — проверка движка classify/findings без железа.
   Запуск: node test/fingerprint.test.js  (exit 0 = ок) */

const assert = require('assert');
const { profile } = require('../lib/fingerprint');

let passed = 0, failed = 0;
function test(name, fn) {
  try { fn(); passed++; console.log('  ok  ' + name); }
  catch (e) { failed++; console.error('FAIL  ' + name + '\n      ' + e.message); }
}

/* моковый target — Nordic UART + Secure DFU, как в UI-макете */
const nordic = {
  mac: 'C4:3A:9E:71:0D:42',
  vendor: 'Nordic Semiconductor',
  paired: false,
  manufacturer: [{ company: 0x0059 }],
  deviceInfo: { manufacturer: 'Nordic' },
  services: [
    { uuid: '00001800-0000-1000-8000-00805f9b34fb', chars: [
      { uuid: '00002a00-0000-1000-8000-00805f9b34fb', handle: '0x0003', props: ['Read'], name: 'Device Name', value: { text: 'Nordic_UART_42' } }
    ]},
    { uuid: '0000180a-0000-1000-8000-00805f9b34fb', chars: [
      { uuid: '00002a25-0000-1000-8000-00805f9b34fb', handle: '0x000F', props: ['Read'], name: 'Serial Number', value: { text: '123456' } },
      { uuid: '00002a26-0000-1000-8000-00805f9b34fb', handle: '0x000D', props: ['Read'], name: 'Firmware Revision', value: { text: 'S140 s132' } }
    ]},
    { uuid: '6e400001-b5a3-f393-e0a9-e50e24dcca9e', chars: [
      { uuid: '6e400002-b5a3-f393-e0a9-e50e24dcca9e', handle: '0x0012', props: ['Write', 'WriteWithoutResponse'], name: '' },
      { uuid: '6e400003-b5a3-f393-e0a9-e50e24dcca9e', handle: '0x0014', props: ['Notify'], name: '' }
    ]},
    { uuid: '0000fe59-0000-1000-8000-00805f9b34fb', chars: [] }
  ]
};

test('классифицирует Nordic UART с высокой уверенностью', () => {
  const { fingerprint } = profile(nordic);
  assert(/Nordic/i.test(fingerprint.guess), 'guess should mention Nordic, got: ' + fingerprint.guess);
  assert(fingerprint.confidence >= 0.6, 'confidence too low: ' + fingerprint.confidence);
  assert(fingerprint.matchedBy.length > 0, 'matchedBy empty');
});

test('находит DFU как high', () => {
  const { findings } = profile(nordic);
  const dfu = findings.find(f => f.source === 'signature:nordic-dfu');
  assert(dfu, 'DFU finding missing');
  assert.strictEqual(dfu.severity, 'high');
});

test('находит writable без шифрования как medium', () => {
  const { findings } = profile(nordic);
  const w = findings.find(f => f.source === 'rule:writable-no-pairing');
  assert(w, 'writable finding missing');
  assert.strictEqual(w.severity, 'medium');
});

test('серийник → low, прошивка → info', () => {
  const { findings } = profile(nordic);
  assert(findings.find(f => f.source === 'rule:identity-leak' && f.severity === 'low'), 'serial finding missing');
  assert(findings.find(f => f.source === 'rule:fw-disclosure' && f.severity === 'info'), 'fw finding missing');
});

test('findings отсортированы high→info', () => {
  const { findings } = profile(nordic);
  const order = { high: 0, medium: 1, low: 2, info: 3 };
  for (let i = 1; i < findings.length; i++) {
    assert(order[findings[i - 1].severity] <= order[findings[i].severity], 'not sorted');
  }
});

test('paired устройство не даёт writable-no-pairing', () => {
  const { findings } = profile({ ...nordic, paired: true });
  assert(!findings.find(f => f.source === 'rule:writable-no-pairing'), 'should skip for paired');
});

test('counts совпадают с findings', () => {
  const { findings, counts } = profile(nordic);
  const sum = counts.high + counts.medium + counts.low + counts.info;
  assert.strictEqual(sum, findings.length);
});

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
