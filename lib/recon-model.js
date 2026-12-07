'use strict';

/*
  lib/recon-model.js — нормализация сырого ответа recon (из bt-pentest.ps1)
  в объект target для движка fingerprint/findings.

  Также разбор значений характеристик (hex → text) и имён по справочникам.
*/

const CHAR_NAMES = {
  '2a00': 'Device Name', '2a01': 'Appearance', '2a04': 'Preferred Conn Params',
  '2a05': 'Service Changed', '2a19': 'Battery Level', '2a23': 'System ID',
  '2a24': 'Model Number', '2a25': 'Serial Number', '2a26': 'Firmware Revision',
  '2a27': 'Hardware Revision', '2a28': 'Software Revision', '2a29': 'Manufacturer Name',
  '2a37': 'Heart Rate Measurement', '2a38': 'Body Sensor Location',
  '2a6e': 'Temperature', '2a6f': 'Humidity'
};

const DESC_NAMES = {
  '2900': 'Characteristic Extended Properties',
  '2901': 'Characteristic User Description',
  '2902': 'Client Characteristic Configuration (CCCD)',
  '2903': 'Server Characteristic Configuration',
  '2904': 'Characteristic Presentation Format',
  '2905': 'Characteristic Aggregate Format'
};

function shortUuid(uuid) {
  const s = String(uuid || '').toLowerCase();
  const m = s.match(/^0000([0-9a-f]{4})-0000-1000-8000-00805f9b34fb$/);
  if (m) return m[1];
  const m2 = s.replace(/^0x/, '');
  if (/^[0-9a-f]{4}$/.test(m2)) return m2;
  return '';
}

function hexToText(hex) {
  const s = String(hex || '');
  let out = '';
  let printable = 0, total = 0;
  for (let i = 0; i + 1 < s.length; i += 2) {
    const b = parseInt(s.slice(i, i + 2), 16);
    total++;
    if (b >= 0x20 && b <= 0x7e) { out += String.fromCharCode(b); printable++; }
    else out += '.';
  }
  // текст, только если большинство байт печатные
  if (total > 0 && printable / total >= 0.7) return out;
  return '';
}

function spaceHex(hex) {
  const s = String(hex || '').toUpperCase();
  return s.replace(/(.{2})/g, '$1 ').trim();
}

function describeDescriptor(uuid, hex) {
  const sh = shortUuid(uuid);
  const name = DESC_NAMES[sh] || '';
  let note = '';
  if (sh === '2902') {
    const v = parseInt((hex || '').slice(0, 2), 16) || 0;
    note = (v & 0x01) ? 'Notify включён' : ((v & 0x02) ? 'Indicate включён' : 'подписка выкл');
  } else if (sh === '2901') {
    note = hexToText(hex);
  }
  return { uuid, short: sh, name, hex, note };
}

/*
  buildTarget(adv, reconData) → нормализованный target
    adv: запись из BLE-скана (name, rssi, vendor, random, manufacturer, addrType, txPower)
    reconData: out.data из команды recon
*/
function buildTarget(adv, reconData) {
  adv = adv || {};
  reconData = reconData || {};

  const deviceInfo = {};
  const services = (reconData.services || []).map(s => {
    const sShort = shortUuid(s.uuid);
    const chars = (s.chars || []).map(c => {
      const cShort = shortUuid(c.uuid);
      const text = hexToText(c.valueHex);
      // накопление Device Information
      if (cShort === '2a29' && text) deviceInfo.manufacturer = text;
      if (cShort === '2a24' && text) deviceInfo.model = text;
      if (cShort === '2a25' && text) deviceInfo.serial = text;
      if (cShort === '2a26' && text) deviceInfo.firmware = text;
      if (cShort === '2a27' && text) deviceInfo.hardware = text;
      if (cShort === '2a28' && text) deviceInfo.software = text;
      return {
        uuid: c.uuid,
        short: cShort,
        name: cShort ? (CHAR_NAMES[cShort] || '') : '',
        handle: c.handle || '',
        props: c.props || [],
        userDescription: c.userDescription || '',
        value: {
          hex: c.valueHex || '',
          hexSpaced: spaceHex(c.valueHex),
          text,
          readOk: !!c.readOk,
          status: c.valueStatus || ''
        },
        descriptors: (c.descriptors || []).map(d => describeDescriptor(d.uuid, d.hex))
      };
    });
    return { uuid: s.uuid, short: sShort, chars };
  });

  return {
    mac: reconData.mac || adv.mac || '',
    name: reconData.name || adv.name || '',
    vendor: adv.vendor || deviceInfo.manufacturer || '',
    random: !!adv.random,
    addrType: adv.addrType || '',
    rssi: adv.rssi != null ? adv.rssi : null,
    txPower: adv.txPower != null ? adv.txPower : null,
    paired: !!reconData.paired,
    gattStatus: reconData.gattStatus || '',
    manufacturer: adv.manufacturer || [],
    deviceInfo,
    services
  };
}

module.exports = { buildTarget, shortUuid, hexToText, spaceHex, describeDescriptor };
