'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const { spawn, exec } = require('child_process');

const PORT = Number(process.env.PORT || 8787);
const HOST = '127.0.0.1';
const ROOT = __dirname;
const COLLECTOR = path.join(ROOT, 'bt-collector.ps1');
const PT_SCRIPT = path.join(ROOT, 'bt-pentest.ps1');
const INDEX = path.join(ROOT, 'index.html');

const MAX_EVENTS = 1500;
const MAX_BLE_DEVICES = 400;

/* ---------- справочники ---------- */
const DB_DIR = path.join(ROOT, 'db');
function loadDb(name) {
  try { return JSON.parse(fs.readFileSync(path.join(DB_DIR, name), 'utf8')); }
  catch { return {}; }
}
const OUI = loadDb('oui.json');
const COMPANIES = loadDb('companies.json');
const SERVICES = loadDb('services.json');

/* ---------- модули Этапа 1 ---------- */
const fingerprint = require('./lib/fingerprint');
const reconModel = require('./lib/recon-model');
const advisor = require('./lib/llm-advisor');
const PENTEST_HTML = path.join(ROOT, 'pentest.html');

/* контракт транспорта — UI гасит кнопки по false */
const CAPABILITIES = {
  transport: 'winrt',
  scan: true,
  gattClient: true,
  rawTx: false,
  sniff: false,
  advInject: false
};

function macHex(mac) { return String(mac || '').replace(/[^0-9A-Fa-f]/g, '').toUpperCase(); }

function lookupVendor(mac) {
  const hex = macHex(mac);
  if (hex.length !== 12) return '';
  for (const len of [9, 7, 6]) {
    const key = hex.slice(0, len);
    if (OUI[key]) return OUI[key];
  }
  return '';
}

function isRandomAddress(mac) {
  const hex = macHex(mac);
  if (hex.length < 2) return false;
  return (parseInt(hex.slice(0, 2), 16) & 0x02) !== 0;
}

function companyName(id) { return COMPANIES[String(id)] || ''; }
function serviceName(u) { return SERVICES[String(u)] || ''; }

/* ---------- разбор BLE AD-структур ---------- */
const AD_TYPES = {
  0x01: 'Flags',
  0x02: 'Incomplete 16-bit Service UUIDs',
  0x03: 'Complete 16-bit Service UUIDs',
  0x04: 'Incomplete 32-bit Service UUIDs',
  0x05: 'Complete 32-bit Service UUIDs',
  0x06: 'Incomplete 128-bit Service UUIDs',
  0x07: 'Complete 128-bit Service UUIDs',
  0x08: 'Shortened Local Name',
  0x09: 'Complete Local Name',
  0x0A: 'TX Power Level',
  0x0D: 'Class of Device',
  0x0E: 'Simple Pairing Hash C',
  0x0F: 'Simple Pairing Randomizer R',
  0x10: 'Device ID',
  0x12: 'Slave Connection Interval Range',
  0x14: '16-bit Service Solicitation UUIDs',
  0x15: '128-bit Service Solicitation UUIDs',
  0x16: 'Service Data (16-bit UUID)',
  0x17: 'Public Target Address',
  0x18: 'Random Target Address',
  0x19: 'Appearance',
  0x1A: 'Advertising Interval',
  0x1B: 'LE Bluetooth Device Address',
  0x1C: 'LE Role',
  0x1D: 'Simple Pairing Hash C-256',
  0x1E: 'Simple Pairing Randomizer R-256',
  0x20: 'Service Data (32-bit UUID)',
  0x22: 'LE Secure Connections Confirmation',
  0x23: 'LE Secure Connections Random',
  0x24: 'URI',
  0x25: 'Indoor Positioning',
  0x26: 'Transport Discovery Data',
  0x27: 'LE Supported Features',
  0x28: 'Channel Map Update Indication',
  0x29: 'PB-ADV',
  0x2A: 'Mesh Message',
  0x2B: 'Mesh Beacon',
  0x2C: 'BIGInfo',
  0x2D: 'Broadcast_Code',
  0x2E: 'Resolvable Set Identifier',
  0x2F: 'Advertising Interval (long)',
  0x30: 'Broadcast_Name',
  0x31: 'Encrypted Advertising Data',
  0x32: 'Periodic Advertising Response Timing',
  0x34: 'Electronic Shelf Label',
  0x3D: '3D Information Data',
  0xFF: 'Manufacturer Specific Data'
};

function hexToBytes(hex) {
  const out = [];
  const s = String(hex || '');
  for (let i = 0; i + 1 < s.length; i += 2) out.push(parseInt(s.slice(i, i + 2), 16));
  return out;
}
function u16(b, i) { return ((b[i] || 0) | ((b[i + 1] || 0) << 8)) >>> 0; }
function int8(v) { return v > 127 ? v - 256 : v; }
function hex2(n) { return Number(n).toString(16).padStart(2, '0'); }
function hex4(n) { return Number(n).toString(16).padStart(4, '0'); }
function utf8(b) { return Buffer.from(b).toString('utf8'); }
function uuidFromBytes(b, i) {
  const s = Buffer.from(b.slice(i, i + 16)).toString('hex');
  return `${s.slice(0,8)}-${s.slice(8,12)}-${s.slice(12,16)}-${s.slice(16,20)}-${s.slice(20,32)}`;
}

function decodeFlags(b) {
  const v = b[0] || 0;
  const flags = [];
  if (v & 0x01) flags.push('LE Limited Discoverable');
  if (v & 0x02) flags.push('LE General Discoverable');
  if (v & 0x04) flags.push('BR/EDR Not Supported');
  if (v & 0x08) flags.push('LE + BR/EDR (Controller)');
  if (v & 0x10) flags.push('LE + BR/EDR (Host)');
  return flags;
}

function decodeApple(b) {
  if (b.length >= 23 && b[0] === 0x02 && b[1] === 0x15) {
    const uuid = uuidFromBytes(b, 2);
    const major = (b[18] << 8) | b[19];
    const minor = (b[20] << 8) | b[21];
    const tx = int8(b[22]);
    return `iBeacon ${uuid} major=${major} minor=${minor} tx=${tx}dBm`;
  }
  if (b.length >= 1) return 'Apple frame 0x' + hex2(b[0]);
  return '';
}

function decodeEddystone(b) {
  if (!b.length) return '';
  const t = b[0];
  if (t === 0x00 && b.length >= 18) {
    return 'Eddystone-UID ns=' + Buffer.from(b.slice(2, 12)).toString('hex') +
           ' inst=' + Buffer.from(b.slice(12, 18)).toString('hex');
  }
  if (t === 0x10 && b.length >= 2) {
    const schemes = ['http://www.', 'https://www.', 'http://', 'https://'];
    const exp = ['.com/', '.org/', '.edu/', '.net/', '.info/', '.biz/', '.gov/'];
    let url = '';
    for (let i = 2; i < b.length; i++) {
      const c = b[i];
      if (c < exp.length) url += exp[c];
      else url += String.fromCharCode(c);
    }
    return 'Eddystone-URL ' + (schemes[b[1]] || '') + url;
  }
  if (t === 0x20 && b.length >= 5) {
    return 'Eddystone-TLM ver=' + b[1] +
           ' batt=' + (((b[2] << 8) | b[3])) + 'mV' +
           ' temp=' + (b[4] - 128) + 'C';
  }
  return 'Eddystone type 0x' + hex2(t);
}

function decodeSection(type, hex) {
  const b = hexToBytes(hex);
  const base = { type, name: AD_TYPES[type] || 'Unknown', hex };
  let text = '';
  try {
    switch (type) {
      case 0x01: {
        const flags = decodeFlags(b);
        text = flags.join(', ') || 'нет флагов';
        break;
      }
      case 0x02: case 0x03: {
        const list = [];
        for (let i = 0; i + 1 < b.length; i += 2) {
          const u = u16(b, i);
          const nm = serviceName(u);
          list.push('0x' + hex4(u) + (nm ? ' (' + nm + ')' : ''));
        }
        text = list.join(', ');
        break;
      }
      case 0x04: case 0x05: {
        const list = [];
        for (let i = 0; i + 3 < b.length; i += 4) {
          list.push('0x' + b.slice(i, i + 4).reverse().map(hex2).join(''));
        }
        text = list.join(', ');
        break;
      }
      case 0x06: case 0x07: {
        const list = [];
        for (let i = 0; i + 15 < b.length; i += 16) list.push(uuidFromBytes(b, i));
        text = list.join(', ');
        break;
      }
      case 0x08: case 0x09: text = utf8(b); break;
      case 0x0A: text = int8(b[0] || 0) + ' dBm'; break;
      case 0x16: {
        const u = u16(b, 0);
        const nm = serviceName(u);
        text = '0x' + hex4(u) + (nm ? ' (' + nm + ')' : '') + ' · data ' + hex.slice(4);
        if (u === 0xFEAA) {
          const ed = decodeEddystone(b.slice(2));
          if (ed) text += ' · ' + ed;
        }
        break;
      }
      case 0x19: text = 'Appearance 0x' + hex4(u16(b, 0)); break;
      case 0x1A: text = (u16(b, 0) * 1.25) + ' мс'; break;
      case 0x1B: {
        const addr = b.slice(0, 6).reverse().map(hex2).join(':');
        text = addr + (b[6] === 0 ? ' (public)' : ' (random)');
        break;
      }
      case 0x1C: text = b[0] === 0 ? 'Peripheral' : (b[0] === 1 ? 'Central' : '0x' + hex2(b[0] || 0)); break;
      case 0x24: text = utf8(b); break;
      case 0x30: text = utf8(b); break;
      case 0xFF: {
        const cid = u16(b, 0);
        const nm = companyName(cid);
        text = 'Company 0x' + hex4(cid) + (nm ? ' (' + nm + ')' : '') + ' · data ' + hex.slice(4);
        if (cid === 0x004C) {
          const h = decodeApple(b.slice(2));
          if (h) text += ' · ' + h;
        }
        break;
      }
      default: text = hex || '—';
    }
  } catch {
    text = hex || '—';
  }
  base.text = text;
  return base;
}

const state = {
  startedAt: Date.now(),
  ble: { ok: false, message: 'запуск коллектора...' },
  devices: new Map(),
  audio: new Set(),
  bleDevices: new Map(),
  events: [],
  audioLevel: { ts: 0, device: '', peak: 0 },
  counts: { connect: 0, disconnect: 0, audio: 0, ble: 0 }
};

const clients = new Set();
let child = null;
let shuttingDown = false;

/* ---------- pentest-агент ---------- */
let ptProc = null;
let ptBuf = '';
let ptSeq = 0;
const ptPending = new Map();

const CHAR_NAMES = {
  '2a00': 'Device Name',
  '2a01': 'Appearance',
  '2a04': 'Peripheral Preferred Connection Parameters',
  '2a05': 'Service Changed',
  '2a19': 'Battery Level',
  '2a24': 'Model Number String',
  '2a25': 'Serial Number String',
  '2a26': 'Firmware Revision String',
  '2a27': 'Hardware Revision String',
  '2a28': 'Software Revision String',
  '2a29': 'Manufacturer Name String',
  '2a37': 'Heart Rate Measurement',
  '2a38': 'Body Sensor Location',
  '2a6e': 'Temperature',
  '2a6f': 'Humidity'
};

function shortUuid(uuid) {
  const s = String(uuid || '').toLowerCase();
  const m = s.match(/^0000([0-9a-f]{4})-0000-1000-8000-00805f9b34fb$/);
  return m ? m[1] : '';
}

function enrichPtResponse(out) {
  if (!out || !out.data || !Array.isArray(out.data.services)) return;
  for (const s of out.data.services) {
    const short = shortUuid(s.uuid);
    s.short = short;
    s.name = short ? (SERVICES[String(parseInt(short, 16))] || '') : '';
    if (Array.isArray(s.chars)) {
      for (const c of s.chars) {
        const cs = shortUuid(c.uuid);
        c.short = cs;
        c.name = cs ? (CHAR_NAMES[cs] || '') : '';
      }
    }
  }
}

function startPentest() {
  if (shuttingDown) return;
  try {
    ptProc = spawn('powershell.exe', [
      '-NoProfile',
      '-ExecutionPolicy', 'Bypass',
      '-Sta',
      '-File', PT_SCRIPT
    ], { windowsHide: true });
  } catch (e) {
    setTimeout(startPentest, 3000);
    return;
  }

  ptProc.stdout.setEncoding('utf8');
  ptProc.stdout.on('data', (chunk) => {
    ptBuf += chunk;
    let idx;
    while ((idx = ptBuf.indexOf('\n')) >= 0) {
      const line = ptBuf.slice(0, idx).trim();
      ptBuf = ptBuf.slice(idx + 1);
      if (!line) continue;
      let msg;
      try { msg = JSON.parse(line); } catch { continue; }

      if (msg.type === 'notify') {
        const mac = ptCurrentMac;
        ptRecord(mac, { kind: 'notify', char: msg.char, hex: msg.hex, length: msg.length });
        broadcast({ ...msg, mac });
      } else if (msg.type === 'pt_ready' || msg.type === 'pt_exit') {
        broadcast(msg);
      }
      if (msg.id && ptPending.has(msg.id)) {
        const rec = ptPending.get(msg.id);
        clearTimeout(rec.timer);
        ptPending.delete(msg.id);
        rec.resolve(msg);
      }
    }
  });

  ptProc.stderr.setEncoding('utf8');
  ptProc.stderr.on('data', (d) => {
    const text = String(d).trim();
    if (text) broadcast({ type: 'pt_log', ts: now(), level: 'error', text });
  });

  ptProc.on('exit', () => {
    ptProc = null;
    for (const [id, rec] of ptPending) {
      clearTimeout(rec.timer);
      rec.resolve({ ok: false, error: 'агент остановился' });
      ptPending.delete(id);
    }
    if (!shuttingDown) setTimeout(startPentest, 2000);
  });
}

function ptCommand(action, params, timeoutMs = 25000) {
  return new Promise((resolve) => {
    if (!ptProc) return resolve({ ok: false, error: 'агент не запущен' });
    const id = 'pt' + (++ptSeq);
    const timer = setTimeout(() => {
      ptPending.delete(id);
      resolve({ ok: false, error: 'таймаут операции' });
    }, timeoutMs);
    ptPending.set(id, { resolve, timer });
    try {
      ptProc.stdin.write(JSON.stringify({ id, action, ...params }) + '\n');
    } catch (e) {
      clearTimeout(timer);
      ptPending.delete(id);
      resolve({ ok: false, error: String(e) });
    }
  });
}

/* ---------- история по устройствам ---------- */
const PT_DATA_DIR = path.join(ROOT, 'data');
const PT_HISTORY_FILE = path.join(PT_DATA_DIR, 'pt-history.json');

let ptHistory = new Map();
let ptCurrentMac = null;
let ptSaveTimer = null;

/* кэш последнего recon-отчёта по MAC (для advisor и экспорта) */
const lastRecon = new Map();

function buildMarkdownReport(r) {
  const t = r.target || {};
  const fp = r.fingerprint || {};
  const lines = [];
  lines.push(`# BLE Recon — ${t.name || '(без имени)'}`);
  lines.push('');
  lines.push(`- **MAC:** ${t.mac}`);
  lines.push(`- **Адрес:** ${t.random ? 'random' : 'public'}`);
  lines.push(`- **RSSI:** ${t.rssi} dBm`);
  lines.push(`- **Спаривание:** ${t.paired ? 'есть' : 'нет'}`);
  lines.push(`- **Fingerprint:** ${fp.guess} (${Math.round((fp.confidence || 0) * 100)}%)`);
  if (fp.vendor) lines.push(`- **Vendor:** ${fp.vendor}`);
  if (t.deviceInfo && Object.keys(t.deviceInfo).length) {
    lines.push(`- **Device Information:** ${JSON.stringify(t.deviceInfo)}`);
  }
  lines.push('');
  lines.push('## Findings');
  if (!(r.findings || []).length) lines.push('_нет_');
  for (const f of r.findings || []) {
    lines.push(`### [${f.severity.toUpperCase()}] ${f.title}`);
    lines.push(`- **Где:** ${f.where}`);
    lines.push(`- **Почему:** ${f.why}`);
    lines.push(`- **Источник:** ${f.source}`);
    lines.push('');
  }
  lines.push('## GATT');
  for (const s of t.services || []) {
    lines.push(`### Сервис ${s.uuid}`);
    for (const c of s.chars || []) {
      const v = c.value && c.value.hex ? ` = \`${c.value.hex}\`${c.value.text ? ' "' + c.value.text + '"' : ''}` : '';
      lines.push(`- ${c.uuid}${c.name ? ' (' + c.name + ')' : ''} [${(c.props || []).join(', ')}]${v}`);
      for (const d of c.descriptors || []) {
        if (d.name) lines.push(`  - desc ${d.name}${d.note ? ': ' + d.note : ''}`);
      }
    }
  }
  lines.push('');
  lines.push(`_Сгенерировано GATTScope · ${new Date().toISOString()}_`);
  return lines.join('\n');
}

function loadPtHistory() {
  try {
    const raw = fs.readFileSync(PT_HISTORY_FILE, 'utf8');
    const obj = JSON.parse(raw);
    if (obj && obj.devices && typeof obj.devices === 'object') {
      for (const [mac, arr] of Object.entries(obj.devices)) {
        if (Array.isArray(arr)) ptHistory.set(mac, arr);
      }
    }
    if (obj && obj.currentMac) ptCurrentMac = obj.currentMac;
  } catch {}
}

function savePtHistory() {
  try {
    if (!fs.existsSync(PT_DATA_DIR)) fs.mkdirSync(PT_DATA_DIR, { recursive: true });
    const devices = {};
    for (const [mac, arr] of ptHistory) devices[mac] = arr;
    const payload = { generatedAt: new Date().toISOString(), currentMac: ptCurrentMac, devices };
    const tmp = PT_HISTORY_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(payload, null, 2));
    fs.renameSync(tmp, PT_HISTORY_FILE);
  } catch {}
}

function scheduleSavePt() {
  if (ptSaveTimer) return;
  ptSaveTimer = setTimeout(() => {
    ptSaveTimer = null;
    savePtHistory();
  }, 1200);
}

function ptRecord(mac, entry) {
  if (!mac) return;
  let arr = ptHistory.get(mac);
  if (!arr) {
    arr = [];
    ptHistory.set(mac, arr);
  }
  arr.push({ ts: entry.ts || Date.now(), ...entry });
  if (arr.length > 3000) arr.splice(0, arr.length - 3000);
  scheduleSavePt();
}

loadPtHistory();

function now() { return Date.now(); }

function pushEvent(ev) {
  state.events.push(ev);
  if (state.events.length > MAX_EVENTS) {
    state.events.splice(0, state.events.length - MAX_EVENTS);
  }
}

function broadcast(obj) {
  const payload = `data: ${JSON.stringify(obj)}\n\n`;
  for (const res of clients) {
    try {
      res.write(payload);
    } catch {
      clients.delete(res);
    }
  }
}

function handleMessage(msg) {
  const ts = msg.ts || now();

  switch (msg.type) {
    case 'hello':
      break;

    case 'ble_status':
      state.ble = { ok: !!msg.ok, message: String(msg.message || '') };
      pushEvent({ type: 'ble_status', ts, ok: state.ble.ok, message: state.ble.message });
      broadcast({ type: 'ble_status', ts, ok: state.ble.ok, message: state.ble.message });
      break;

    case 'snapshot': {
      for (const d of msg.devices || []) {
        if (!d || !d.mac) continue;
        const prev = state.devices.get(d.mac) || {};
        state.devices.set(d.mac, {
          ...prev,
          ...d,
          lastSeen: ts,
          connectedAt: prev.connectedAt || ts,
          vendor: lookupVendor(d.mac),
          random: isRandomAddress(d.mac)
        });
      }
      state.audio = new Set(msg.audio || []);
      pushEvent({ type: 'snapshot', ts, devices: (msg.devices || []).length, audio: state.audio.size });
      broadcast(snapshotPayload());
      break;
    }

    case 'connect': {
      const d = msg.device || {};
      if (!d.mac) break;
      const prev = state.devices.get(d.mac) || {};
      state.devices.set(d.mac, {
        ...prev,
        ...d,
        lastSeen: ts,
        connectedAt: ts,
        vendor: lookupVendor(d.mac),
        random: isRandomAddress(d.mac)
      });
      state.counts.connect++;
      const ev = { type: 'connect', ts, device: d };
      pushEvent(ev);
      broadcast(ev);
      break;
    }

    case 'disconnect': {
      const d = msg.device || {};
      if (!d.mac) break;
      const prev = state.devices.get(d.mac) || {};
      state.devices.set(d.mac, { ...prev, ...d, lastSeen: ts, connectedAt: null });
      state.counts.disconnect++;
      const ev = { type: 'disconnect', ts, device: d };
      pushEvent(ev);
      broadcast(ev);
      break;
    }

    case 'audio': {
      if (msg.action === 'add') state.audio.add(msg.name);
      else state.audio.delete(msg.name);
      state.counts.audio++;
      const ev = { type: 'audio', ts, action: msg.action, name: msg.name };
      pushEvent(ev);
      broadcast(ev);
      break;
    }

    case 'audio_level': {
      state.audioLevel = {
        ts,
        device: String(msg.device || ''),
        peak: Math.max(0, Math.min(1, Number(msg.peak) || 0)),
        rms: Math.max(0, Math.min(1, Number(msg.rms) || 0)),
        bands: Array.isArray(msg.bands)
          ? msg.bands.slice(0, 64).map(v => Math.max(0, Math.min(1, Number(v) || 0)))
          : []
      };
      broadcast({
        type: 'audio_level',
        ts,
        device: state.audioLevel.device,
        peak: state.audioLevel.peak,
        rms: state.audioLevel.rms,
        bands: state.audioLevel.bands
      });
      break;
    }

    case 'device_info': {
      if (!msg.mac) break;
      const prev = state.devices.get(msg.mac) || {};
      state.devices.set(msg.mac, {
        ...prev,
        mac: msg.mac,
        name: msg.name || prev.name,
        cls: msg.class || prev.cls,
        status: msg.status || prev.status,
        profiles: msg.profiles || prev.profiles || [],
        instanceId: msg.instanceId || prev.instanceId,
        instances: msg.instances || prev.instances || [],
        vendor: lookupVendor(msg.mac),
        random: isRandomAddress(msg.mac),
        lastSeen: ts
      });
      broadcast({ type: 'device_info', ts, mac: msg.mac, profiles: msg.profiles || [] });
      break;
    }

    case 'ble': {
      const mac = msg.mac;
      if (!mac) break;

      const random = isRandomAddress(mac);
      const vendor = random ? 'Random / private address' : lookupVendor(mac);
      const sections = (msg.sections || []).map(s => decodeSection(s.type, s.hex));
      const manufacturer = (msg.manufacturer || []).map(m => ({
        company: m.company,
        companyName: m.companyName || companyName(m.company),
        hex: m.hex
      }));
      const services = (msg.services || []).map(s => String(s));
      const serviceDetails = services.map(s => ({
        uuid: s,
        name: serviceName(parseInt(s, 16)) || ''
      }));

      let rec = state.bleDevices.get(mac);
      if (!rec) {
        rec = {
          mac,
          name: '',
          rssi: null,
          count: 0,
          firstSeen: ts,
          lastSeen: ts,
          history: []
        };
      }
      rec.count++;
      rec.lastSeen = ts;
      if (msg.name) rec.name = msg.name;
      rec.rssi = msg.rssi;
      rec.vendor = vendor;
      rec.random = random;
      rec.addrType = msg.addrType || '';
      rec.advType = msg.advType || '';
      rec.isConnectable = !!msg.isConnectable;
      rec.isScannable = !!msg.isScannable;
      rec.isScanResponse = !!msg.isScanResponse;
      rec.isDirected = !!msg.isDirected;
      rec.isAnonymous = !!msg.isAnonymous;
      rec.txPower = (msg.txPower === null || msg.txPower === undefined) ? null : msg.txPower;
      rec.services = services;
      rec.serviceDetails = serviceDetails;
      rec.manufacturer = manufacturer;
      rec.sections = sections;
      rec.history.push({ t: ts, rssi: msg.rssi });
      if (rec.history.length > 80) rec.history.shift();
      state.bleDevices.set(mac, rec);

      if (state.bleDevices.size > MAX_BLE_DEVICES) {
        let oldestMac = null;
        let oldest = Infinity;
        for (const [k, v] of state.bleDevices) {
          if (v.lastSeen < oldest) { oldest = v.lastSeen; oldestMac = k; }
        }
        if (oldestMac) state.bleDevices.delete(oldestMac);
      }

      state.counts.ble++;
      const ev = {
        type: 'ble',
        ts,
        mac,
        name: rec.name,
        rssi: rec.rssi,
        vendor,
        companyName: (manufacturer[0] && manufacturer[0].companyName) || ''
      };
      pushEvent(ev);

      broadcast({
        type: 'ble',
        ts,
        mac,
        name: rec.name,
        rssi: rec.rssi,
        count: rec.count,
        vendor,
        random,
        addrType: rec.addrType,
        advType: rec.advType,
        isConnectable: rec.isConnectable,
        isScannable: rec.isScannable,
        isScanResponse: rec.isScanResponse,
        isDirected: rec.isDirected,
        isAnonymous: rec.isAnonymous,
        txPower: rec.txPower,
        services,
        serviceDetails,
        manufacturer,
        sections
      });
      break;
    }

    default:
      break;
  }
}

function snapshotPayload() {
  return {
    type: 'snapshot',
    ts: now(),
    startedAt: state.startedAt,
    ble: state.ble,
    devices: [...state.devices.values()],
    audio: [...state.audio],
    audioLevel: state.audioLevel,
    bleDevices: [...state.bleDevices.values()],
    events: state.events.slice(-400),
    counts: state.counts
  };
}

function startCollector() {
  if (shuttingDown) return;

  child = spawn('powershell.exe', [
    '-NoProfile',
    '-ExecutionPolicy', 'Bypass',
    '-Sta',
    '-File', COLLECTOR
  ], { windowsHide: true });

  let buf = '';
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (chunk) => {
    buf += chunk;
    let idx;
    while ((idx = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (!line) continue;
      let msg;
      try { msg = JSON.parse(line); } catch { continue; }
      try { handleMessage(msg); } catch (e) { /* ignore malformed event */ }
    }
  });

  child.stderr.setEncoding('utf8');
  child.stderr.on('data', (d) => {
    const text = String(d).trim();
    if (!text) return;
    broadcast({ type: 'collector_stderr', ts: now(), text });
  });

  child.on('exit', (code) => {
    if (shuttingDown) return;
    state.ble = { ok: false, message: `коллектор остановился (код ${code}), перезапуск...` };
    broadcast({ type: 'ble_status', ts: now(), ok: false, message: state.ble.message });
    setTimeout(startCollector, 1500);
  });
}

function sendJson(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  res.end(body);
}

function sendCsv(res) {
  const rows = [['timestamp', 'iso', 'type', 'mac', 'name', 'rssi', 'detail']];
  for (const e of state.events) {
    const iso = new Date(e.ts).toISOString();
    if (e.type === 'connect' || e.type === 'disconnect') {
      rows.push([e.ts, iso, e.type, e.device.mac, e.device.name, '', e.device.cls || '']);
    } else if (e.type === 'audio') {
      rows.push([e.ts, iso, 'audio_' + e.action, '', e.name, '', '']);
    } else if (e.type === 'ble') {
      rows.push([e.ts, iso, 'ble', e.mac, e.name, e.rssi, e.companyName || '']);
    } else {
      rows.push([e.ts, iso, e.type, '', e.message || '', '', '']);
    }
  }
  const csv = rows.map(r => r.map(v => `"${String(v == null ? '' : v).replace(/"/g, '""')}"`).join(',')).join('\r\n');
  res.writeHead(200, {
    'Content-Type': 'text/csv; charset=utf-8',
    'Content-Disposition': 'attachment; filename="bt-events.csv"',
    'Cache-Control': 'no-store'
  });
  res.end('\uFEFF' + csv);
}

function serveIndex(res) {
  fs.readFile(INDEX, (err, data) => {
    if (err) {
      res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Не найден index.html рядом с bt-server.js');
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(data);
  });
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || HOST}`);

  if (url.pathname === '/') return serveIndex(res);

  if (url.pathname === '/events') {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      'Connection': 'keep-alive',
      'X-Accel-Buffering': 'no'
    });
    res.write('retry: 2000\n\n');
    res.write(`data: ${JSON.stringify(snapshotPayload())}\n\n`);
    clients.add(res);
    req.on('close', () => clients.delete(res));
    return;
  }

  if (url.pathname === '/api/state') {
    return sendJson(res, 200, snapshotPayload());
  }

  if (url.pathname === '/pentest') {
    return fs.readFile(PENTEST_HTML, (err, data) => {
      if (err) { res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' }); return res.end('нет pentest.html'); }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(data);
    });
  }

  if (url.pathname === '/api/capabilities') {
    return sendJson(res, 200, CAPABILITIES);
  }

  /* recon: полный авто-обход + fingerprint + findings */
  if (url.pathname === '/api/pt/recon' && req.method === 'POST') {
    let body = '';
    req.on('data', c => body += c);
    req.on('end', async () => {
      let msg;
      try { msg = JSON.parse(body || '{}'); } catch { return sendJson(res, 400, { ok: false, error: 'bad json' }); }
      const mac = String(msg.mac || '');
      if (!mac) return sendJson(res, 400, { ok: false, error: 'no mac' });

      const out = await ptCommand('recon', { mac }, 60000);
      if (!out.ok) {
        ptRecord(mac, { kind: 'op', action: 'recon', ok: false, error: out.error || '', ms: out.ms });
        return sendJson(res, 200, { ok: false, error: out.error || 'разведка не удалась', ms: out.ms });
      }
      ptCurrentMac = mac;

      const adv = state.bleDevices.get(mac) || { mac };
      const target = reconModel.buildTarget(adv, out.data);
      const prof = fingerprint.profile(target);
      const result = { ok: true, ms: out.ms, target, fingerprint: prof.fingerprint, findings: prof.findings, counts: prof.counts };

      ptRecord(mac, {
        kind: 'recon',
        ok: true,
        ms: out.ms,
        fingerprint: prof.fingerprint,
        findingsCount: prof.findings.length,
        services: target.services.length,
        chars: target.services.reduce((n, s) => n + s.chars.length, 0)
      });
      // кэшируем последний target для отчёта и advisor
      lastRecon.set(mac, result);
      sendJson(res, 200, result);
    });
    return;
  }

  /* Claude advisor: статус / конфиг / вопрос */
  if (url.pathname === '/api/advisor/status') {
    return sendJson(res, 200, advisor.getStatus());
  }

  if (url.pathname === '/api/advisor/config' && req.method === 'POST') {
    let body = '';
    req.on('data', c => body += c);
    req.on('end', () => {
      let msg;
      try { msg = JSON.parse(body || '{}'); } catch { return sendJson(res, 400, { ok: false, error: 'bad json' }); }
      const patch = {};
      if (typeof msg.anthropicKey === 'string') patch.anthropicKey = msg.anthropicKey.trim();
      if (typeof msg.model === 'string' && msg.model.trim()) patch.model = msg.model.trim();
      advisor.saveConfig(patch);
      sendJson(res, 200, { ok: true, status: advisor.getStatus() });
    });
    return;
  }

  if (url.pathname === '/api/advisor/ask' && req.method === 'POST') {
    let body = '';
    req.on('data', c => body += c);
    req.on('end', async () => {
      let msg;
      try { msg = JSON.parse(body || '{}'); } catch { return sendJson(res, 400, { ok: false, error: 'bad json' }); }
      const mac = String(msg.mac || ptCurrentMac || '');
      const cached = lastRecon.get(mac);
      if (!cached) return sendJson(res, 200, { ok: false, error: 'сначала выполни авто-recon для этого устройства' });
      const resp = await advisor.ask({
        target: cached.target,
        profile: { fingerprint: cached.fingerprint, findings: cached.findings },
        history: Array.isArray(msg.history) ? msg.history : [],
        question: String(msg.question || '')
      });
      sendJson(res, 200, resp);
    });
    return;
  }

  /* отчёт по target: JSON / Markdown */
  if (url.pathname === '/api/report') {
    const mac = url.searchParams.get('mac') || ptCurrentMac || '';
    const fmt = url.searchParams.get('fmt') || 'json';
    const cached = lastRecon.get(mac);
    if (!cached) return sendJson(res, 404, { error: 'нет recon-данных для ' + mac });
    if (fmt === 'md') {
      const md = buildMarkdownReport(cached);
      res.writeHead(200, {
        'Content-Type': 'text/markdown; charset=utf-8',
        'Content-Disposition': `attachment; filename="report-${mac.replace(/:/g, '')}.md"`
      });
      return res.end(md);
    }
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Disposition': `attachment; filename="report-${mac.replace(/:/g, '')}.json"`
    });
    return res.end(JSON.stringify(cached, null, 2));
  }

  if (url.pathname === '/api/device-props') {
    const id = url.searchParams.get('id') || '';
    if (!id || id.length > 400 || !/^[A-Za-z0-9_\\&{}\-\.:;# ]+$/.test(id)) {
      return sendJson(res, 400, { error: 'bad instance id' });
    }
    const safe = id.replace(/'/g, "''");
    const script =
      '[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false; ' +
      `$p = Get-PnpDeviceProperty -InstanceId '${safe}' -ErrorAction SilentlyContinue; ` +
      'if ($p) { $p | Select-Object KeyName,Data | ConvertTo-Json -Compress -Depth 4 } else { "[]" }';
    const ps = spawn('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', script], { windowsHide: true });
    let out = '';
    ps.stdout.setEncoding('utf8');
    ps.stdout.on('data', (d) => { out += d; });
    ps.stderr.setEncoding('utf8');
    ps.stderr.on('data', () => {});
    const timer = setTimeout(() => { try { ps.kill(); } catch {} }, 12000);
    ps.on('close', () => {
      clearTimeout(timer);
      let data = [];
      try { data = JSON.parse((out || '').trim() || '[]'); } catch { data = []; }
      if (!Array.isArray(data)) data = [data];
      sendJson(res, 200, { instanceId: id, props: data });
    });
    return;
  }

  if (url.pathname === '/api/pt' && req.method === 'POST') {
    let body = '';
    req.on('data', c => body += c);
    req.on('end', async () => {
      let msg;
      try { msg = JSON.parse(body || '{}'); } catch { return sendJson(res, 400, { ok: false, error: 'bad json' }); }
      const allowed = new Set(['connect', 'disconnect', 'services', 'read', 'write', 'subscribe', 'unsubscribe', 'advertise', 'advertise_stop', 'status', 'recon']);
      const action = String(msg.action || '');
      if (!allowed.has(action)) return sendJson(res, 400, { ok: false, error: 'unknown action' });

      const effectiveMac = action === 'connect' ? (msg.mac || null) : ptCurrentMac;

      const out = await ptCommand(action, {
        mac: msg.mac,
        char: msg.char,
        hex: msg.hex,
        withResponse: !!msg.withResponse
      });
      enrichPtResponse(out);

      const entry = {
        kind: 'op',
        action,
        request: {
          mac: msg.mac || null,
          char: msg.char || null,
          hex: msg.hex || null,
          withResponse: !!msg.withResponse
        },
        ok: !!out.ok,
        ms: out.ms,
        error: out.error || ''
      };
      if (out.data && out.data.status) entry.status = out.data.status;
      if (out.data && out.data.hex != null) entry.hex = out.data.hex;
      if (action === 'connect' && out.ok && out.data) {
        entry.services = (out.data.services || []).map(s => ({
          uuid: s.uuid,
          short: s.short,
          name: s.name,
          chars: (s.chars || []).map(c => ({ uuid: c.uuid, short: c.short, name: c.name, props: c.props }))
        }));
      }

      ptRecord(effectiveMac, entry);

      if (action === 'connect' && out.ok) ptCurrentMac = msg.mac || null;
      if (action === 'disconnect') ptCurrentMac = null;

      sendJson(res, 200, out);
    });
    return;
  }

  if (url.pathname === '/api/pt/history') {
    const mac = url.searchParams.get('mac') || '';
    return sendJson(res, 200, { mac, entries: ptHistory.get(mac) || [] });
  }

  if (url.pathname === '/api/pt/dump.json') {
    const devices = {};
    for (const [mac, arr] of ptHistory) devices[mac] = arr;
    const payload = {
      generatedAt: new Date().toISOString(),
      currentMac: ptCurrentMac,
      pentest: { devices },
      monitor: {
        devices: [...state.devices.values()],
        bleDevices: [...state.bleDevices.values()],
        audioLevel: state.audioLevel,
        events: state.events.slice(-1500)
      }
    };
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Disposition': 'attachment; filename="bt-dump.json"',
      'Cache-Control': 'no-store'
    });
    return res.end(JSON.stringify(payload, null, 2));
  }

  if (url.pathname === '/api/export.json') {
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Disposition': 'attachment; filename="bt-state.json"'
    });
    return res.end(JSON.stringify(snapshotPayload(), null, 2));
  }

  if (url.pathname === '/api/export.csv') return sendCsv(res);

  if (url.pathname === '/health') {
    return sendJson(res, 200, {
      ok: true,
      uptimeSec: Math.round((Date.now() - state.startedAt) / 1000),
      devices: state.devices.size,
      bleDevices: state.bleDevices.size,
      clients: clients.size,
      pt: !!ptProc
    });
  }

  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('not found');
});

server.on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    console.error(`Порт ${PORT} занят. Задайте другой: set PORT=8788 && node bt-server.js`);
    process.exit(1);
  }
  console.error(err);
  process.exit(1);
});

server.listen(PORT, HOST, () => {
  console.log(`\n  GATTScope  →  http://${HOST}:${PORT}\n`);
  startCollector();
  startPentest();
  if (process.argv.includes('--open-pentest')) {
    exec(`start "" "http://${HOST}:${PORT}/pentest"`);
  } else if (process.argv.includes('--open')) {
    exec(`start "" "http://${HOST}:${PORT}"`);
  }
});

function shutdown() {
  shuttingDown = true;
  savePtHistory();
  for (const res of clients) {
    try { res.end(); } catch {}
  }
  if (child && !child.killed) {
    try { child.kill(); } catch {}
  }
  if (ptProc && !ptProc.killed) {
    try { ptProc.kill(); } catch {}
  }
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 800);
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
process.on('exit', () => {
  if (child && !child.killed) { try { child.kill(); } catch {} }
});