// Browser front end. The file is read with Blob.slice, parsed by the same core the CLI uses, and
// rendered with textContent only (never innerHTML), because app metadata is untrusted input.

import { InspectError, blobSource, inspect, renderMarkdown, sections, toJson } from '../src/core/index.js';

const $ = (id) => document.getElementById(id);
const drop = $('drop');
const input = $('file');
const status = $('status');
const result = $('result');
let current = null;
let iconUrl = null;

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (cls) e.className = cls;
  return e;
}

function download(name, bytes, type) {
  const url = URL.createObjectURL(new Blob([bytes], { type }));
  const a = el('a');
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function render(report) {
  const id = report.identity;
  $('app-name').textContent = id.appName ?? id.bundleId ?? id.packageName ?? 'Unknown app';
  const kind = report.platform === 'ios' ? 'iOS app (.ipa)' : report.format === 'aab' ? 'Android App Bundle (.aab)' : 'Android app (.apk)';
  $('app-kind').textContent = `${kind}, ${id.bundleId ?? id.packageName ?? ''}, version ${id.versionName ?? '?'} (${id.versionCode ?? '?'})`;

  if (iconUrl) URL.revokeObjectURL(iconUrl);
  iconUrl = null;
  const icon = $('icon');
  if (report.iconBytes) {
    const type = report.icon?.format === 'webp' ? 'image/webp' : report.icon?.format === 'jpeg' ? 'image/jpeg' : 'image/png';
    iconUrl = URL.createObjectURL(new Blob([report.iconBytes], { type }));
    icon.src = iconUrl;
    icon.hidden = false;
    $('dl-icon').hidden = false;
  } else {
    icon.hidden = true;
    $('dl-icon').hidden = true;
  }

  const root = $('sections');
  root.replaceChildren();
  // Warnings first after Identity: they are what people look for.
  const all = sections(report);
  const w = all.findIndex((s) => s.title === 'Warnings');
  if (w > 1) all.splice(1, 0, ...all.splice(w, 1));
  for (const s of all) {
    const box = el('section', undefined, s.title === 'Warnings' ? 'card warnings' : 'card');
    box.append(el('h3', s.title));
    if (s.kv) {
      const dl = el('dl');
      for (const [k, v] of s.kv) dl.append(el('dt', k), el('dd', v));
      box.append(dl);
    }
    if (s.list) {
      const ul = el('ul');
      for (const item of s.list) {
        const m = /^\[(high|medium|low)\] (.*)$/.exec(item);
        if (m && s.title === 'Warnings') {
          const li = el('li');
          li.append(el('span', m[1], `badge ${m[1]}`), document.createTextNode(` ${m[2]}`));
          ul.append(li);
        } else ul.append(el('li', item));
      }
      box.append(ul);
    }
    if (s.table) {
      const wrap = el('div', undefined, 'table-wrap');
      const table = el('table');
      const head = el('tr');
      s.table.head.forEach((h, i) => head.append(el('th', h, i ? 'num' : '')));
      table.append(head);
      for (const row of s.table.rows) {
        const tr = el('tr');
        row.forEach((c, i) => tr.append(el('td', c, i ? 'num' : 'path')));
        table.append(tr);
      }
      wrap.append(table);
      box.append(wrap);
    }
    root.append(box);
  }
  result.hidden = false;
}

async function handle(file) {
  if (!file) return;
  result.hidden = true;
  status.className = 'status';
  status.textContent = `Reading ${file.name} on this device...`;
  const started = performance.now();
  try {
    current = await inspect(blobSource(file), { fileName: file.name });
    render(current);
    status.textContent = `Inspected ${file.name} locally in ${Math.round(performance.now() - started)} ms. Nothing was uploaded.`;
  } catch (e) {
    current = null;
    status.className = 'status error';
    status.textContent = e instanceof InspectError ? e.message : `Could not read this file: ${e.message}`;
    if (!(e instanceof InspectError)) console.error(e);
  }
}

input.addEventListener('change', () => handle(input.files[0]));
for (const ev of ['dragenter', 'dragover']) drop.addEventListener(ev, (e) => (e.preventDefault(), drop.classList.add('over')));
for (const ev of ['dragleave', 'drop']) drop.addEventListener(ev, () => drop.classList.remove('over'));
drop.addEventListener('drop', (e) => {
  e.preventDefault();
  handle(e.dataTransfer.files[0]);
});
// Dropping outside the box should not navigate away from the page.
window.addEventListener('dragover', (e) => e.preventDefault());
window.addEventListener('drop', (e) => e.preventDefault());

const base = () => (current.file.name ?? 'app').replace(/\.[^.]+$/, '');
$('dl-json').addEventListener('click', () => current && download(`${base()}-report.json`, toJson(current), 'application/json'));
$('dl-md').addEventListener('click', () => current && download(`${base()}-report.md`, renderMarkdown(current), 'text/markdown'));
$('dl-icon').addEventListener('click', () => {
  if (!current?.iconBytes) return;
  const ext = current.icon?.format === 'webp' ? 'webp' : current.icon?.format === 'jpeg' ? 'jpg' : 'png';
  download(`${base()}-icon.${ext}`, current.iconBytes, `image/${ext === 'jpg' ? 'jpeg' : ext}`);
});

if (typeof DecompressionStream === 'undefined') {
  status.className = 'status error';
  status.textContent = 'This browser lacks DecompressionStream, which the inspector needs. Use a current version of Chrome, Edge, Firefox or Safari.';
}
