'use strict';

/*
  lib/fingerprint.js — классификатор устройства и движок findings (Этап 1).

  Чистая логика поверх recon-данных. Без железа, без WinRT.
  Единственный источник правды по правилам определения и слабых мест.

  Вход: нормализованный объект recon (см. lib/recon-model.js → buildTarget).
  Выход:
    fingerprint: { guess, confidence, vendor, matchedBy[] }
    findings: [ { id, severity, title, where, why, evidence, source } ]
*/

/* ---------- справочник сигнатур ----------
   Каждая сигнатура: как опознать устройство/поверхность атаки по UUID/компании.
   match: функция по target → null | { score, label, note } */
const SIGNATURES = [
  {
    id: 'nordic-uart',
    label: 'Nordic UART Service (nRF)',
    vendor: 'Nordic Semiconductor',
    serviceUuid: '6e400001-b5a3-f393-e0a9-e50e24dcca9e',
    score: 0.6
  },
  {
    id: 'nordic-dfu',
    label: 'Nordic Secure DFU (OTA)',
    vendor: 'Nordic Semiconductor',
    serviceShort: 'fe59',
    score: 0.5,
    finding: {
      severity: 'high',
      title: 'Открытый сервис OTA-обновления (Nordic DFU)',
      why: 'Сервис 0xFE59 доступен без аутентификации. Потенциальная заливка произвольной прошивки через DFU-режим.',
      source: 'signature:nordic-dfu'
    }
  },
  {
    id: 'mi-band',
    label: 'Xiaomi / Mi Band',
    vendor: 'Xiaomi',
    serviceShort: 'fee0',
    score: 0.5
  },
  {
    id: 'espressif',
    label: 'ESP32 / Espressif',
    vendor: 'Espressif',
    companyId: 0x02E5,
    score: 0.4
  },
  {
    id: 'apple-continuity',
    label: 'Apple Continuity',
    vendor: 'Apple',
    companyId: 0x004C,
    score: 0.45
  },
  {
    id: 'telink-ota',
    label: 'Telink OTA',
    vendor: 'Telink',
    serviceUuid: '00010203-0405-0607-0809-0a0b0c0d1912',
    score: 0.4,
    finding: {
      severity: 'high',
      title: 'Telink OTA-характеристика доступна',
      why: 'Характеристика OTA Telink часто принимает прошивку без защиты — кандидат на заливку образа.',
      source: 'signature:telink-ota'
    }
  }
];

/* вендорские fingerprint по company ID из рекламы */
const COMPANY_FP = {
  0x004C: 'Apple',
  0x0006: 'Microsoft',
  0x0075: 'Samsung',
  0x00E0: 'Google',
  0x02E5: 'Espressif',
  0x0059: 'Nordic Semiconductor',
  0x0157: 'Xiaomi'
};

function shortOf(uuid) {
  const s = String(uuid || '').toLowerCase();
  const m = s.match(/^0000([0-9a-f]{4})-0000-1000-8000-00805f9b34fb$/);
  if (m) return m[1];
  // уже короткий ("fe59" / "0xfe59")
  const m2 = s.replace(/^0x/, '');
  if (/^[0-9a-f]{4}$/.test(m2)) return m2;
  return '';
}

function hasProp(props, name) {
  if (!Array.isArray(props)) return false;
  const n = name.toLowerCase();
  return props.some(p => String(p).toLowerCase().includes(n));
}

/* ---------- классификатор ---------- */
function classify(target) {
  const matchedBy = [];
  let best = { score: 0, label: '', vendor: '' };

  const serviceUuids = new Set();
  const serviceShorts = new Set();
  for (const s of target.services || []) {
    const u = String(s.uuid || '').toLowerCase();
    if (u) serviceUuids.add(u);
    const sh = shortOf(u);
    if (sh) serviceShorts.add(sh);
  }

  const companyIds = new Set((target.manufacturer || []).map(m => Number(m.company)));

  for (const sig of SIGNATURES) {
    let hit = false;
    if (sig.serviceUuid && serviceUuids.has(sig.serviceUuid.toLowerCase())) { hit = true; matchedBy.push('service:' + sig.serviceUuid.slice(0, 8)); }
    if (sig.serviceShort && serviceShorts.has(sig.serviceShort.toLowerCase())) { hit = true; matchedBy.push('service:' + sig.serviceShort); }
    if (sig.companyId != null && companyIds.has(sig.companyId)) { hit = true; matchedBy.push('company:0x' + sig.companyId.toString(16).padStart(4, '0')); }
    if (hit && sig.score > best.score) best = { score: sig.score, label: sig.label, vendor: sig.vendor };
  }

  // вклад company ID из рекламы, если сигнатура не дала вендора
  let vendor = best.vendor || target.vendor || '';
  for (const cid of companyIds) {
    if (COMPANY_FP[cid]) {
      if (!vendor) vendor = COMPANY_FP[cid];
      if (best.score < 0.3) { best.score = 0.3; best.label = COMPANY_FP[cid] + ' device'; }
      matchedBy.push('company:0x' + cid.toString(16).padStart(4, '0'));
    }
  }

  // Device Information даёт имя производителя
  const dis = (target.deviceInfo || {});
  if (dis.manufacturer && !vendor) vendor = dis.manufacturer;

  const guess = best.label || (vendor ? vendor + ' device' : 'Неизвестное BLE-устройство');
  let confidence = Math.min(0.98, best.score + (matchedBy.length - 1) * 0.08);
  // если вендор опознан (OUI / company / DIS) — уверенность не ниже 0.3
  if (vendor && confidence < 0.3) confidence = 0.3;
  if (confidence < 0) confidence = 0;
  if (!best.label && !vendor) confidence = Math.max(0.1, confidence);

  return {
    guess,
    confidence: Math.round(confidence * 100) / 100,
    vendor,
    matchedBy: [...new Set(matchedBy)]
  };
}

/* ---------- движок findings (правила) ---------- */
function analyzeFindings(target) {
  const findings = [];
  let n = 0;
  const add = (f) => findings.push({ id: 'F' + (++n), ...f });

  // 1. сигнатурные findings (DFU/OTA и т.п.)
  const serviceShorts = new Set();
  const serviceUuids = new Set();
  for (const s of target.services || []) {
    const u = String(s.uuid || '').toLowerCase();
    serviceUuids.add(u);
    const sh = shortOf(u);
    if (sh) serviceShorts.add(sh);
  }
  for (const sig of SIGNATURES) {
    if (!sig.finding) continue;
    const hit =
      (sig.serviceShort && serviceShorts.has(sig.serviceShort.toLowerCase())) ||
      (sig.serviceUuid && serviceUuids.has(sig.serviceUuid.toLowerCase()));
    if (hit) {
      add({
        severity: sig.finding.severity,
        title: sig.finding.title,
        where: sig.serviceShort ? ('0x' + sig.serviceShort.toUpperCase()) : sig.serviceUuid,
        why: sig.finding.why,
        evidence: { pairing: target.paired ? 'paired' : 'none' },
        source: sig.finding.source
      });
    }
  }

  // 2. правила по характеристикам
  for (const s of target.services || []) {
    for (const c of s.chars || []) {
      const props = c.props || [];
      const writable = hasProp(props, 'write');
      const notifies = hasProp(props, 'notify') || hasProp(props, 'indicate');
      const readable = hasProp(props, 'read');
      const short = shortOf(c.uuid);
      const name = c.name || '';
      const where = (c.handle ? ('handle ' + c.handle) : c.uuid);

      // writable без признаков шифрования/pairing
      if (writable && !target.paired) {
        add({
          severity: 'medium',
          title: 'Запись без шифрования' + (name ? (' (' + name + ')') : ''),
          where,
          why: 'Характеристика принимает write без требования спаривания — канал управления открыт для любого рядом.',
          evidence: { uuid: c.uuid, props },
          source: 'rule:writable-no-pairing'
        });
      }

      // чувствительные readable identity-поля
      if (readable && (short === '2a25')) {
        add({
          severity: 'low',
          title: 'Серийный номер читается анонимно',
          where,
          why: 'Serial Number раскрывается без авторизации — помогает в идентификации и инвентаризации устройства.',
          evidence: { uuid: c.uuid, value: c.value && c.value.text },
          source: 'rule:identity-leak'
        });
      }

      // раскрытие версии прошивки → info (сопоставление с CVE)
      if (readable && (short === '2a26' || short === '2a28')) {
        add({
          severity: 'info',
          title: 'Раскрыта версия прошивки/ПО',
          where,
          why: 'Версия стека раскрыта — можно сопоставить с известными CVE этой платформы.',
          evidence: { uuid: c.uuid, value: c.value && c.value.text },
          source: 'rule:fw-disclosure'
        });
      }

      // notify без шифрования — поток данных виден
      if (notifies && !target.paired) {
        add({
          severity: 'info',
          title: 'Поток уведомлений без шифрования' + (name ? (' (' + name + ')') : ''),
          where,
          why: 'Notify/Indicate доступны без спаривания — данные устройства можно слушать в открытую после подписки.',
          evidence: { uuid: c.uuid, props },
          source: 'rule:open-notify'
        });
      }
    }
  }

  // сортировка по важности
  const order = { high: 0, medium: 1, low: 2, info: 3 };
  findings.sort((a, b) => (order[a.severity] - order[b.severity]));
  return findings;
}

function profile(target) {
  const fingerprint = classify(target);
  const findings = analyzeFindings(target);
  const counts = { high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  return { fingerprint, findings, counts };
}

module.exports = { profile, classify, analyzeFindings, shortOf, SIGNATURES };
