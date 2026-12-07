'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = __dirname;
const DB = path.join(ROOT, 'db');
if (!fs.existsSync(DB)) fs.mkdirSync(DB);

function parseManuf(file) {
  const map = {};
  if (!fs.existsSync(file)) return map;
  const lines = fs.readFileSync(file, 'utf8').split(/\r?\n/);
  for (const line of lines) {
    if (!line || line.startsWith('#')) continue;
    const parts = line.split(/\t+/);
    if (parts.length < 2) continue;
    const prefix = parts[0].trim().replace(/\/\d+$/, '').replace(/:/g, '').toUpperCase();
    if (!/^[0-9A-F]{6,9}$/.test(prefix)) continue;
    const vendor = (parts[2] || parts[1] || '').trim();
    if (vendor) map[prefix] = vendor;
  }
  return map;
}

function parseCompanyIds(file) {
  const map = {};
  if (!fs.existsSync(file)) return map;
  const lines = fs.readFileSync(file, 'utf8').split(/\r?\n/);
  let cur = null;
  for (const line of lines) {
    let m = line.match(/^\s*-\s*value:\s*(0x[0-9A-Fa-f]+)/);
    if (m) { cur = parseInt(m[1], 16); continue; }
    m = line.match(/^\s*name:\s*(.+?)\s*$/);
    if (m && cur != null) {
      const name = m[1].trim().replace(/^['"]|['"]$/g, '').replace(/''/g, "'");
      if (name) map[cur] = name;
      cur = null;
    }
  }
  return map;
}

function parseServiceUuids(file) {
  const map = {};
  if (!fs.existsSync(file)) return map;
  const lines = fs.readFileSync(file, 'utf8').split(/\r?\n/);
  let cur = null;
  for (const line of lines) {
    let m = line.match(/^\s*-\s*uuid:\s*(0x[0-9A-Fa-f]+)/);
    if (m) { cur = parseInt(m[1], 16); continue; }
    m = line.match(/^\s*name:\s*(.+?)\s*$/);
    if (m && cur != null) {
      const name = m[1].trim().replace(/^['"]|['"]$/g, '');
      if (name) map[cur] = name;
      cur = null;
    }
  }
  return map;
}

const oui = parseManuf(path.join(ROOT, 'manuf.txt'));
const companies = parseCompanyIds(path.join(process.env.TEMP || '.', 'company_identifiers.yaml'));
const services = parseServiceUuids(path.join(process.env.TEMP || '.', 'service_uuids.yaml'));

if (Object.keys(oui).length) fs.writeFileSync(path.join(DB, 'oui.json'), JSON.stringify(oui));
else console.warn('manuf.txt not found: db/oui.json left unchanged');
if (Object.keys(companies).length) fs.writeFileSync(path.join(DB, 'companies.json'), JSON.stringify(companies));
if (Object.keys(services).length) fs.writeFileSync(path.join(DB, 'services.json'), JSON.stringify(services));

console.log('oui:', Object.keys(oui).length);
console.log('companies:', Object.keys(companies).length);
console.log('services:', Object.keys(services).length);
