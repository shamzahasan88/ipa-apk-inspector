// Report rendering: plain text, Markdown and JSON. Both text formats are built from one section model.

export function humanSize(n) {
  if (n === null || n === undefined) return 'unknown';
  if (n < 1024) return `${n} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let v = n;
  let i = -1;
  do {
    v /= 1024;
    i++;
  } while (v >= 1024 && i < units.length - 1);
  return `${v >= 100 ? v.toFixed(0) : v.toFixed(1)} ${units[i]}`;
}

const day = (iso) => (iso ? iso.slice(0, 10) : 'unknown');
const yesNo = (b) => (b ? 'yes' : 'no');
const or = (v, d = 'unknown') => (v === null || v === undefined || v === '' ? d : String(v));

/** JSON without the raw icon bytes. */
export function toJson(report) {
  const { iconBytes, ...rest } = report;
  return JSON.stringify(rest, (k, v) => (v instanceof Uint8Array ? `<${v.length} bytes>` : v), 2);
}

/** Section model: [{ title, kv?: [[k, v]], list?: [string], table?: { head, rows } }]. */
export function sections(r) {
  const out = [];
  const id = r.identity;
  const isIos = r.platform === 'ios';
  out.push({
    title: 'Identity',
    kv: [
      ['App name', or(id.appName)],
      [isIos ? 'Bundle ID' : 'Package', or(isIos ? id.bundleId : id.packageName)],
      ['Version', `${or(id.versionName)} (${or(id.versionCode)})`],
      ...(isIos
        ? [
            ['Minimum iOS', or(id.minimumOsVersion)],
            ['Devices', id.deviceFamily.length ? id.deviceFamily.join(', ') : 'unknown'],
            ['Architectures', id.architectures.length ? id.architectures.join(', ') : 'unknown'],
            ['Built with', [id.sdk, id.xcode ? `Xcode ${id.xcode}` : null].filter(Boolean).join(', ') || 'unknown'],
          ]
        : [
            ['Min SDK', or(id.minSdk)],
            ['Target SDK', or(id.targetSdk)],
            ...(id.compileSdk ? [['Compile SDK', String(id.compileSdk)]] : []),
            ['ABIs', id.abis.length ? id.abis.join(', ') : 'none (no native code)'],
            ...(r.format === 'aab' ? [['Modules', id.modules.join(', ') || 'unknown']] : []),
          ]),
      ['Format', `${r.format}, ${humanSize(r.file.size)}`],
      ...(r.frameworks.length ? [['Frameworks', r.frameworks.join(', ')]] : []),
    ],
  });
  if (r.icon) {
    const dims = r.icon.width ? `${r.icon.width}x${r.icon.height}` : 'size unknown';
    const extra = [r.icon.density, r.icon.crushed ? (r.icon.converted ? 'converted from Xcode crushed PNG' : 'Xcode crushed PNG, not converted') : null, r.icon.adaptiveForeground ? 'adaptive icon foreground' : null].filter(Boolean);
    out.push({ title: 'Icon', kv: [['File', r.icon.path], ['Image', `${r.icon.format ?? 'png'}, ${dims}${extra.length ? `, ${extra.join(', ')}` : ''}`]] });
  }
  if (r.android) androidSections(r, out);
  if (r.ios) iosSections(r, out);
  sizeSection(r, out);
  out.push({ title: 'Warnings', list: r.warnings.length ? r.warnings.map((w) => `[${w.level}] ${w.message}`) : ['None found.'] });
  if (r.notes.length) out.push({ title: 'Notes', list: r.notes });
  return out;
}

function androidSections(r, out) {
  const a = r.android;
  const perms = a.permissions.map((p) => `${p.name}${p.dangerous ? '  [dangerous]' : p.special ? '  [special access]' : ''}${p.maxSdkVersion ? `  (up to API ${p.maxSdkVersion})` : ''}`);
  const dangerous = a.permissions.filter((p) => p.dangerous).length;
  out.push({ title: `Permissions (${a.permissions.length}, ${dangerous} dangerous)`, list: perms.length ? perms : ['None requested.'] });
  const f = a.flags;
  const nsc = f.networkSecurityConfig;
  out.push({
    title: 'Security flags',
    kv: [
      ['debuggable', yesNo(f.debuggable)],
      ['allowBackup', `${yesNo(f.allowBackup)}${f.allowBackupSet ? '' : ' (default)'}`],
      ['usesCleartextTraffic', `${yesNo(f.usesCleartextTraffic)}${f.usesCleartextTrafficSet ? '' : ' (default for target SDK)'}`],
      ['networkSecurityConfig', nsc ? `${nsc.path}${nsc.baseCleartext !== null ? `, base cleartext ${yesNo(nsc.baseCleartext)}` : ''}${nsc.cleartextDomains.length ? `, cleartext for ${nsc.cleartextDomains.join(', ')}` : ''}${nsc.trustsUserCertificates ? ', trusts user installed CAs' : ''}` : 'none'],
    ],
  });
  const comps = a.exportedWithoutPermission.map((c) => `${c.type} ${c.name}${c.launcher ? '  (launcher, expected)' : ''}${c.exportedImplicitly ? '  (exported by its intent filter)' : ''}`);
  const counts = Object.entries(a.componentCounts).filter(([, n]) => n).map(([t, n]) => `${n} ${t}`).join(', ');
  out.push({ title: `Exported components without a permission (${comps.length})`, list: [...(comps.length ? comps : ['None.']), ...(counts ? [`All components: ${counts}.`] : [])] });
  const s = a.signing;
  const c = s.certificate;
  out.push({
    title: 'Signing',
    kv: [
      ['Schemes', s.schemes.length ? s.schemes.join(', ') : r.format === 'aab' ? 'none (unsigned bundle)' : 'none (unsigned)'],
      ...(s.sourceStamp ? [['Source stamp', 'present']] : []),
      ...(c
        ? [
            ['Subject', c.subject],
            ['Issuer', c.selfSigned ? 'self signed' : c.issuer],
            ['Valid', `${day(c.notBefore)} to ${day(c.notAfter)}`],
            ['SHA-256', or(c.sha256 && c.sha256.toUpperCase().match(/../g).join(':'), 'not available')],
          ]
        : [['Certificate', s.signed ? 'could not be read' : 'none']]),
    ],
  });
}

function iosSections(r, out) {
  const i = r.ios;
  const p = i.provisioning;
  if (p) {
    const cert = p.certificates[0];
    out.push({
      title: 'Provisioning profile',
      kv: [
        ['Type', p.type],
        ['Name', or(p.name)],
        ['Team', `${or(p.teamName)} (${or(p.teamId)})`],
        ['App ID', or(p.bundleIdPattern)],
        ['Created', day(p.creationDate)],
        ['Expires', day(p.expirationDate)],
        ['Devices', p.type === 'enterprise' ? 'all (enterprise)' : String(p.deviceCount)],
        ...(cert ? [['Certificate', `${or(cert.commonName, cert.subject)}, expires ${day(cert.notAfter)}`]] : []),
        ...(p.certificates.length > 1 ? [['Certificates', `${p.certificates.length} allowed`]] : []),
      ],
    });
  } else out.push({ title: 'Provisioning profile', list: ['None embedded.'] });
  const ent = Object.entries(i.entitlements).map(([k, v]) => `${k}: ${short(v)}`);
  out.push({ title: `Entitlements${i.entitlementsSource ? ` (from the ${i.entitlementsSource})` : ''}`, list: ent.length ? ent : ['None.'] });
  const ats = i.ats;
  out.push({
    title: 'App Transport Security',
    list: !ats
      ? ['Default (HTTPS required everywhere).']
      : [
          `NSAllowsArbitraryLoads: ${yesNo(ats.allowsArbitraryLoads)}`,
          ...(ats.allowsArbitraryLoadsInWebContent ? ['NSAllowsArbitraryLoadsInWebContent: yes'] : []),
          ...(ats.allowsArbitraryLoadsForMedia ? ['NSAllowsArbitraryLoadsForMedia: yes'] : []),
          ...(ats.allowsLocalNetworking ? ['NSAllowsLocalNetworking: yes'] : []),
          ...ats.exceptionDomains.map((d) => `Exception ${d.domain}${d.includesSubdomains ? ' (and subdomains)' : ''}${d.allowsInsecureHttp ? ': plain HTTP allowed' : ''}${d.minimumTlsVersion ? `, minimum ${d.minimumTlsVersion}` : ''}`),
        ],
  });
  out.push({ title: 'URL schemes', list: i.urlSchemes.length ? i.urlSchemes : ['None.'] });
  const usage = Object.entries(i.usageDescriptions).map(([k, v]) => `${k}: ${v ? `"${v}"` : '(empty)'}`);
  out.push({ title: `Usage descriptions (${usage.length})`, list: usage.length ? usage : ['None.'] });
  if (i.backgroundModes.length) out.push({ title: 'Background modes', list: i.backgroundModes });
  if (i.extensions.length) out.push({ title: `App extensions (${i.extensions.length})`, list: i.extensions.map((e) => `${e.name}${e.bundleId ? ` (${e.bundleId})` : ''}${e.type ? `, ${e.type}` : ''}`) });
  if (i.embeddedFrameworks.length) out.push({ title: `Embedded frameworks (${i.embeddedFrameworks.length})`, list: i.embeddedFrameworks });
}

function short(v) {
  if (Array.isArray(v)) return v.length > 4 ? `[${v.slice(0, 4).map(short).join(', ')}, ...] (${v.length})` : `[${v.map(short).join(', ')}]`;
  if (v instanceof Uint8Array) return `<${v.length} bytes>`;
  if (v instanceof Date) return v.toISOString();
  if (v && typeof v === 'object') return '{...}';
  return String(v);
}

function sizeSection(r, out) {
  const s = r.size;
  out.push({
    title: 'Size',
    kv: [
      ['File', humanSize(s.fileSize)],
      ['Uncompressed', `${humanSize(s.uncompressedSize)} in ${s.entries} files`],
    ],
  });
  out.push({ title: 'Top folders', table: { head: ['Folder', 'Files', 'Uncompressed', 'Compressed'], rows: s.folders.map((f) => [f.path, String(f.files), humanSize(f.size), humanSize(f.compressedSize)]) } });
  out.push({ title: 'Largest files', table: { head: ['File', 'Uncompressed', 'Compressed'], rows: s.largestFiles.map((f) => [f.path, humanSize(f.size), humanSize(f.compressedSize)]) } });
}

function title(r) {
  const id = r.identity;
  const name = id.appName ?? id.bundleId ?? id.packageName ?? 'Unknown app';
  const kind = r.platform === 'ios' ? 'iOS app (.ipa)' : r.format === 'aab' ? 'Android App Bundle (.aab)' : 'Android app (.apk)';
  return { name, kind };
}

export function renderText(r) {
  const { name, kind } = title(r);
  const lines = [`${name}  ${kind}${r.file.name ? `  ${r.file.name}` : ''}`, ''];
  for (const s of sections(r)) {
    lines.push(s.title.toUpperCase());
    if (s.kv) {
      const w = Math.max(...s.kv.map(([k]) => k.length));
      for (const [k, v] of s.kv) lines.push(`  ${k.padEnd(w)}  ${v}`);
    }
    if (s.list) for (const x of s.list) lines.push(`  ${x}`);
    if (s.table) {
      const rows = [s.table.head, ...s.table.rows];
      const widths = s.table.head.map((_, c) => Math.max(...rows.map((row) => row[c].length)));
      for (const row of rows) lines.push(`  ${row.map((cell, c) => (c === 0 ? cell.padEnd(widths[c]) : cell.padStart(widths[c]))).join('  ')}`.trimEnd());
    }
    lines.push('');
  }
  return lines.join('\n');
}

const mdEscape = (s) => String(s).replace(/([|\\`*_])/g, '\\$1');

export function renderMarkdown(r) {
  const { name, kind } = title(r);
  const lines = [`# ${mdEscape(name)}`, '', `${kind}${r.file.name ? `, \`${r.file.name}\`` : ''}`, ''];
  for (const s of sections(r)) {
    lines.push(`## ${s.title}`, '');
    if (s.kv) {
      lines.push('| Field | Value |', '| --- | --- |');
      for (const [k, v] of s.kv) lines.push(`| ${mdEscape(k)} | ${mdEscape(v)} |`);
    }
    if (s.list) for (const x of s.list) lines.push(`- ${mdEscape(x)}`);
    if (s.table) {
      lines.push(`| ${s.table.head.join(' | ')} |`, `| ${s.table.head.map((_, c) => (c === 0 ? '---' : '---:')).join(' | ')} |`);
      for (const row of s.table.rows) lines.push(`| ${row.map(mdEscape).join(' | ')} |`);
    }
    lines.push('');
  }
  return lines.join('\n');
}
