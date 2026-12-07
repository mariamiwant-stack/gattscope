'use strict';

/*
  lib/llm-advisor.js — интеграция Claude API (Этап 1).

  Принцип: LLM получает СТРУКТУРИРОВАННЫЙ отчёт (fingerprint + findings + GATT),
  а не сырой дамп, и возвращает анализ + предложения payload.
  LLM предлагает — агент исполняет. Прямого доступа к железу у модели нет.

  Ключ хранится локально в data/config.json (вне git). Сетевой вызов — только к api.anthropic.com.
*/

const fs = require('fs');
const path = require('path');
const https = require('https');

const DATA_DIR = path.join(__dirname, '..', 'data');
const CONFIG_FILE = path.join(DATA_DIR, 'config.json');

const DEFAULT_MODEL = 'claude-sonnet-4-5';
const API_HOST = 'api.anthropic.com';
const API_PATH = '/v1/messages';
const API_VERSION = '2023-06-01';

function loadConfig() {
  try { return JSON.parse(fs.readFileSync(CONFIG_FILE, 'utf8')) || {}; }
  catch { return {}; }
}

function saveConfig(patch) {
  const cur = loadConfig();
  const next = { ...cur, ...patch };
  try {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(CONFIG_FILE, JSON.stringify(next, null, 2));
  } catch (e) { /* ignore */ }
  return next;
}

function getStatus() {
  const cfg = loadConfig();
  const key = process.env.ANTHROPIC_API_KEY || cfg.anthropicKey || '';
  return {
    configured: !!key,
    model: cfg.model || DEFAULT_MODEL,
    source: process.env.ANTHROPIC_API_KEY ? 'env' : (cfg.anthropicKey ? 'config' : 'none')
  };
}

const SYSTEM_PROMPT = [
  'Ты — ассистент BLE-пентестера внутри инструмента GATTScope (локальный, авторизованное тестирование).',
  'Тебе дают структурированный отчёт recon по одному BLE-устройству: fingerprint, список сервисов/характеристик с их свойствами и значениями, дескрипторы, findings.',
  'Твоя задача: кратко объяснить что это за устройство и где поверхность атаки, затем предложить КОНКРЕТНЫЕ следующие шаги.',
  'Когда предлагаешь отправить данные в характеристику — выдавай блок строго в формате JSON внутри тегов <suggest>...</suggest>:',
  '<suggest>{"action":"write","char":"<uuid>","hex":"AABBCC","withResponse":true,"note":"зачем"}</suggest>',
  'или <suggest>{"action":"subscribe","char":"<uuid>","note":"слушать ответ"}</suggest>',
  'или <suggest>{"action":"read","char":"<uuid>","note":"..."}</suggest>.',
  'Не выдумывай UUID — бери только из отчёта. Отвечай по-русски, технически, без воды. hex — только валидные байты без пробелов.'
].join(' ');

function buildContext(target, profile) {
  const lines = [];
  lines.push(`Устройство: ${target.name || '(без имени)'} / ${target.mac}`);
  if (profile && profile.fingerprint) {
    lines.push(`Fingerprint: ${profile.fingerprint.guess} (уверенность ${Math.round((profile.fingerprint.confidence || 0) * 100)}%, vendor: ${profile.fingerprint.vendor || '—'})`);
  }
  lines.push(`Спаривание: ${target.paired ? 'есть' : 'нет'}; адрес: ${target.random ? 'random' : 'public'}; RSSI: ${target.rssi}`);
  if (target.deviceInfo && Object.keys(target.deviceInfo).length) {
    lines.push('Device Information: ' + JSON.stringify(target.deviceInfo));
  }
  lines.push('\nСервисы и характеристики:');
  for (const s of target.services || []) {
    lines.push(`- Сервис ${s.uuid}${s.short ? ' (0x' + s.short + ')' : ''}`);
    for (const c of s.chars || []) {
      const v = c.value && c.value.hex ? ` = ${c.value.hex}${c.value.text ? ' "' + c.value.text + '"' : ''}` : '';
      const d = (c.descriptors || []).filter(x => x.name).map(x => x.name + (x.note ? ':' + x.note : '')).join('; ');
      lines.push(`    • ${c.uuid}${c.name ? ' (' + c.name + ')' : ''} [${(c.props || []).join(',')}]${v}${d ? ' {desc: ' + d + '}' : ''}`);
    }
  }
  if (profile && profile.findings && profile.findings.length) {
    lines.push('\nFindings:');
    for (const f of profile.findings) {
      lines.push(`- [${f.severity}] ${f.title} @ ${f.where} — ${f.why} (${f.source})`);
    }
  }
  return lines.join('\n');
}

function callAnthropic(key, model, messages, systemPrompt) {
  const payload = JSON.stringify({
    model,
    max_tokens: 1500,
    system: systemPrompt,
    messages
  });
  const options = {
    host: API_HOST, path: API_PATH, method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-api-key': key,
      'anthropic-version': API_VERSION,
      'content-length': Buffer.byteLength(payload)
    }
  };
  return new Promise((resolve, reject) => {
    const req = https.request(options, (res) => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', c => body += c);
      res.on('end', () => {
        try {
          const j = JSON.parse(body);
          if (res.statusCode >= 400) {
            return reject(new Error((j.error && j.error.message) || ('HTTP ' + res.statusCode)));
          }
          const text = (j.content || []).filter(b => b.type === 'text').map(b => b.text).join('\n');
          resolve({ text, usage: j.usage || null });
        } catch (e) {
          reject(new Error('плохой ответ API: ' + body.slice(0, 300)));
        }
      });
    });
    req.on('error', reject);
    req.setTimeout(60000, () => { req.destroy(new Error('таймаут запроса к Claude')); });
    req.write(payload);
    req.end();
  });
}

/* извлечь <suggest>{...}</suggest> из текста ответа */
function extractSuggestions(text) {
  const out = [];
  const re = /<suggest>\s*([\s\S]*?)\s*<\/suggest>/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    try {
      const obj = JSON.parse(m[1]);
      if (obj && obj.action) out.push(obj);
    } catch { /* skip malformed */ }
  }
  return out;
}

function stripSuggestTags(text) {
  return String(text || '').replace(/<suggest>[\s\S]*?<\/suggest>/g, '').replace(/\n{3,}/g, '\n\n').trim();
}

/*
  ask({ target, profile, history, question }) → { ok, text, suggestions, usage }
    history: [{role:'user'|'assistant', content:'...'}] предыдущие сообщения чата
    question: текущий вопрос пользователя (или '' для первичного анализа)
*/
async function ask({ target, profile, history, question }) {
  const st = getStatus();
  if (!st.configured) {
    return { ok: false, error: 'Ключ Claude не задан. Открой настройки и вставь API-ключ.' };
  }
  const cfg = loadConfig();
  const key = process.env.ANTHROPIC_API_KEY || cfg.anthropicKey;
  const model = cfg.model || DEFAULT_MODEL;

  const messages = [];
  // первое сообщение — контекст recon
  const ctx = buildContext(target || {}, profile || {});
  if (!history || !history.length) {
    const firstQ = question && question.trim()
      ? `Отчёт recon:\n\n${ctx}\n\nВопрос оператора: ${question}`
      : `Отчёт recon:\n\n${ctx}\n\nДай первичный анализ: что это, где поверхность атаки, с чего начать. Предложи 1-2 конкретных следующих шага через <suggest>.`;
    messages.push({ role: 'user', content: firstQ });
  } else {
    // контекст вшиваем в system-подобную роль через первое user-сообщение истории,
    // далее — вся история + текущий вопрос
    messages.push({ role: 'user', content: `Контекст устройства (recon):\n\n${ctx}` });
    messages.push({ role: 'assistant', content: 'Принял контекст. Готов анализировать.' });
    for (const h of history) {
      if (h && (h.role === 'user' || h.role === 'assistant') && h.content) {
        messages.push({ role: h.role, content: String(h.content) });
      }
    }
    messages.push({ role: 'user', content: question || 'Продолжай.' });
  }

  try {
    const res = await callAnthropic(key, model, messages, SYSTEM_PROMPT);
    return {
      ok: true,
      text: stripSuggestTags(res.text),
      raw: res.text,
      suggestions: extractSuggestions(res.text),
      usage: res.usage
    };
  } catch (e) {
    return { ok: false, error: String(e.message || e) };
  }
}

module.exports = { ask, getStatus, saveConfig, loadConfig, buildContext, extractSuggestions, DEFAULT_MODEL };
