// www-asos -> www: sayt manzilini qo'yadi va Capacitor sozlamasini yozadi.
// Manzil sozlama.json dan yoki SAYT va DOKON o'zgaruvchilaridan olinadi.
import fs from 'node:fs'; import path from 'node:path';
const S = JSON.parse(fs.readFileSync('sozlama.json', 'utf8')), raw = (process.env.SAYT || S.sayt || '').trim().replace(/\/+$/, ''), dokon = process.env.DOKON ? process.env.DOKON === 'true' : !!S.dokon;
let host = ''; if (raw) { let u; try { u = new URL(raw); } catch { } if (!u || u.protocol !== 'https:' || u.pathname !== '/') { console.error(`Sayt manzili noto'g'ri: "${raw}". Misol: https://darslar.example.uz`); process.exit(1); } host = u.host; }
if (dokon && !host) { console.error("Do'kon uchun sayt manzili shart."); process.exit(1); }
fs.rmSync('www', { recursive: true, force: true }); fs.cpSync('www-asos', 'www', { recursive: true });
for (const f of fs.readdirSync('www', { recursive: true })) { if (!f.endsWith('.html')) continue; const p = path.join('www', f); let h = fs.readFileSync(p, 'utf8'); if (dokon) h = h.replace(/<a [^>]*href="__SAYT__\/(?:narxlar|sotib-olish|faollashtirish)[^"]*"[^>]*>[\s\S]*?<\/a>/g, ''); fs.writeFileSync(p, host ? h.replaceAll('__SAYT__', 'https://' + host) : h.replace(/__SAYT__[^"]*/g, '/ulanmagan.html')); }
fs.writeFileSync('capacitor.config.json', JSON.stringify({ appId: S.id, appName: S.nomi, webDir: 'www', appendUserAgent: 'TarmoqIlova/1' + (dokon ? ' dokon' : ''), server: { errorPath: 'xato.html', ...(host && { allowNavigation: [host] }) }, plugins: { SystemBars: { insetsHandling: 'css', initialViewportFitValueHint: 'cover' } }, android: { allowMixedContent: false, webContentsDebuggingEnabled: false }, ios: { contentInset: 'never' } }, null, 2) + '\n');
console.log(host ? `Tayyor: https://${host}${dokon ? ", do'kon nusxasi" : ''}` : "Tayyor: sayt ulanmagan, faqat oflayn qism ishlaydi");
