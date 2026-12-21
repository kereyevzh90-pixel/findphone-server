// Сервер "Найти телефон": без зависимостей, только Node.js 18+
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const PORT = process.env.PORT || 3000;
const DB = process.env.DB_FILE || path.join(__dirname, 'data.json');
let db = {};
try { db = JSON.parse(fs.readFileSync(DB, 'utf8')); } catch {}
const save = () => fs.writeFileSync(DB, JSON.stringify(db));
const hash = (pw, salt) => crypto.scryptSync(pw, salt, 32).toString('hex');
const same = (a, b) => a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));

// защита от подбора пароля: 10 неудач за 10 минут с одного IP -> блок
const fails = new Map();
const blocked = ip => (fails.get(ip) || []).filter(t => Date.now() - t < 600000).length >= 10;
const fail = ip => fails.set(ip, [...(fails.get(ip) || []).filter(t => Date.now() - t < 600000), Date.now()]);

function auth(id, pw, ip, create) {
  if (typeof id !== 'string' || typeof pw !== 'string' || !/^[\w-]{3,32}$/.test(id) || pw.length < 6) return 'bad';
  if (blocked(ip)) return 'blocked';
  const d = db[id];
  if (!d) { if (!create) { fail(ip); return 'denied'; }
    const salt = crypto.randomBytes(16).toString('hex'); db[id] = { salt, h: hash(pw, salt), loc: null, history: [] }; save(); return 'ok'; }
  if (same(d.h, hash(pw, d.salt))) return 'ok';
  fail(ip); return 'denied';
}

http.createServer((req, res) => {
  const ip = req.headers['x-forwarded-for']?.split(',')[0].trim() || req.socket.remoteAddress;
  const send = (code, obj) => { res.writeHead(code, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(obj)); };
  if (req.method === 'GET' && (req.url === '/' || req.url === '/index.html')) {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(fs.readFileSync(path.join(__dirname, 'index.html')));
  }
  if (req.method !== 'POST') return send(404, { error: 'not found' });
  let body = ''; req.on('data', c => { body += c; if (body.length > 10000) req.destroy(); });
  req.on('end', () => {
    let j; try { j = JSON.parse(body); } catch { return send(400, { error: 'json' }); }
    if (req.url === '/api/report') { // от телефона; первый отчёт с новым ID создаёт аккаунт
      const r = auth(j.id, j.password, ip, true);
      if (r !== 'ok') return send(r === 'blocked' ? 429 : 403, { error: r });
      const lat = +j.lat, lon = +j.lon; if (!isFinite(lat) || !isFinite(lon)) return send(400, { error: 'coords' });
      const p = { lat, lon, acc: +j.acc || null, battery: +j.battery ?? null, shutdown: !!j.shutdown, event: String(j.event || '').slice(0, 40), ssid: String(j.ssid || '').slice(0, 40), provider: String(j.provider || '').slice(0, 20), t: Date.now() };
      db[j.id].loc = p; db[j.id].history = [...db[j.id].history, p].slice(-200); save(); return send(200, { ok: true });
    }
    if (req.url === '/api/location') { // с компьютера
      const r = auth(j.id, j.password, ip, false);
      if (r !== 'ok') return send(r === 'blocked' ? 429 : 403, { error: r });
      return send(200, { seen: db[j.id].seen || 0, ssid: db[j.id].ssid || '', loc: db[j.id].loc, history: db[j.id].history.slice(-50) });
    }
    if (req.url === '/api/ring' || req.url === '/api/poll') { // кнопка "позвонить" и опрос телефона
      const r = auth(j.id, j.password, ip, false);
      if (r !== 'ok') return send(r === 'blocked' ? 429 : 403, { error: r });
      if (req.url === '/api/ring') { db[j.id].ring = true; save(); return send(200, { ok: true }); }
      db[j.id].seen = Date.now(); db[j.id].ssid = String(j.ssid || '').slice(0, 40); const ring = !!db[j.id].ring; db[j.id].ring = false; save();
      return send(200, { ring });
    }
    send(404, { error: 'not found' });
  });
}).listen(PORT, () => console.log('Сервер запущен: http://localhost:' + PORT));
