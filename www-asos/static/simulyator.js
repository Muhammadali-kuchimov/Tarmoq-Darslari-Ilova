import { Sahna, tozaM, U } from './sim.js';
const D = JSON.parse(document.querySelector('#data').textContent), KEY = 'simulyator', el = document.querySelector('#sim');
const S = new Sahna(el, { shapes: D.shapes, onChange: M => { try { localStorage.setItem(KEY, JSON.stringify(M)); } catch { } } });
const model = x => ({ n: Object.fromEntries(Object.entries(x.pos).map(([k, [a, b]]) => [k, { k: x.d[k]?.type || x.h[k].type, x: a, y: b, b: x.joy?.[k] || 1, q: x.qavat?.[k] || 0 }])), d: x.d, h: x.h, l: x.l, b: x.b });
const s = el.querySelector('#s-na'); D.sxema.forEach((x, i) => s.add(new Option(U(x.nom), i))); s.onchange = () => { const i = s.value; s.value = ''; if (i === '') return; if (Object.keys(S.N).length && !confirm(U("Hozirgi sxema o'rniga yangisi ochilsinmi? Kerak bo'lsa, avval faylga saqlang."))) return; S.och(model(D.sxema[i])); S.ayt('Sxema ochildi: ' + D.sxema[i].nom); };
let M = null; try { const x = JSON.parse(localStorage.getItem(KEY)); if (x && Object.keys(x.n).length) M = tozaM(x); } catch { } S.och(M || model(D.sxema[0])); if (!M) S.ayt('Boshlash uchun "Paket yuborish" tugmasini bosing.'); window.__S = S;
