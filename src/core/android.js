// Android: .apk (binary XML manifest + resources.arsc) and .aab (protocol buffer manifest + resources.pb).

import { DANGEROUS_PERMISSIONS, DENSITY, SPECIAL_PERMISSIONS } from './android-data.js';
import { androidSigning } from './apksig.js';
import { parseArsc, parseAxml } from './axml.js';
import { detectFrameworks, expiryWarning, sizeBreakdown, str } from './common.js';
import { isPng, pngInfo } from './png.js';
import { parseProtoXml, parseResourceTable } from './proto.js';
import { InspectError, readEntry } from './zip.js';

/** Google Play's minimum target API level for new apps and updates (in force since August 2025). */
export const PLAY_MIN_TARGET_SDK = 35;
const COMPONENTS = ['activity', 'activity-alias', 'service', 'receiver', 'provider'];

export async function inspectAndroid(zip, { format, fileSize, now = new Date(), wantIcon = true }) {
  const aab = format === 'aab';
  const prefix = aab ? 'base/' : '';
  const notes = [];
  const warnings = [];

  const manifestName = aab ? 'base/manifest/AndroidManifest.xml' : 'AndroidManifest.xml';
  const manifestBytes = await readEntry(zip, manifestName, 16 * 1024 * 1024);
  if (!manifestBytes) throw new InspectError(`This is not an Android ${aab ? 'App Bundle' : 'APK'}: ${manifestName} is missing.`);
  const parseXml = aab ? parseProtoXml : parseAxml;
  const manifest = parseXml(manifestBytes);
  if (!manifest || manifest.tag !== 'manifest') throw new InspectError('The Android manifest does not start with <manifest>.');

  let table = null;
  try {
    const tableBytes = await readEntry(zip, aab ? 'base/resources.pb' : 'resources.arsc', 128 * 1024 * 1024);
    if (tableBytes) table = aab ? parseResourceTable(tableBytes) : parseArsc(tableBytes);
  } catch (e) {
    notes.push(`The resource table could not be read (${e.message}); labels and icons given as references are not resolved.`);
  }

  const resolve = (value, depth = 0) => {
    if (!value || typeof value !== 'object' || !('ref' in value)) return value;
    if (!table || depth > 8) return null;
    const list = table.get(value.ref);
    if (!list.length) return null;
    const pick = list.find((x) => !x.language && !x.density) ?? list.find((x) => !x.language) ?? list[0];
    return resolve(pick.value, depth + 1);
  };
  const resolveString = (v) => {
    const r = resolve(v);
    return typeof r === 'string' ? r : r === null || r === undefined ? null : typeof r === 'object' ? null : String(r);
  };

  const pkg = str(manifest.attrs.package);
  const app = manifest.children.find((c) => c.tag === 'application') ?? { tag: 'application', attrs: {}, children: [] };
  const usesSdk = manifest.children.find((c) => c.tag === 'uses-sdk')?.attrs ?? {};
  const minSdk = intOf(resolve(usesSdk.minSdkVersion)) ?? 1;
  const targetSdk = intOf(resolve(usesSdk.targetSdkVersion)) ?? minSdk;

  // Permissions.
  const permissions = manifest.children
    .filter((c) => c.tag === 'uses-permission' || c.tag === 'uses-permission-sdk-23' || c.tag === 'uses-permission-sdk-m')
    .map((c) => ({
      name: str(c.attrs.name) ?? '',
      maxSdkVersion: intOf(c.attrs.maxSdkVersion),
      dangerous: DANGEROUS_PERMISSIONS.has(c.attrs.name),
      special: SPECIAL_PERMISSIONS.has(c.attrs.name),
    }))
    .filter((p) => p.name)
    .sort((a, b) => Number(b.dangerous) - Number(a.dangerous) || Number(b.special) - Number(a.special) || a.name.localeCompare(b.name));
  const declaredPermissions = manifest.children
    .filter((c) => c.tag === 'permission')
    .map((c) => ({ name: str(c.attrs.name), protectionLevel: protection(c.attrs.protectionLevel) }));

  // Components.
  const fullName = (n) => {
    const s = str(n);
    if (!s) return null;
    if (s.startsWith('.')) return (pkg ?? '') + s;
    return s.includes('.') ? s : `${pkg ?? ''}.${s}`;
  };
  const components = [];
  for (const c of app.children.filter((x) => COMPONENTS.includes(x.tag))) {
    const filters = c.children.filter((x) => x.tag === 'intent-filter');
    const launcher = filters.some(
      (f) => f.children.some((x) => x.tag === 'action' && x.attrs.name === 'android.intent.action.MAIN') && f.children.some((x) => x.tag === 'category' && (x.attrs.name === 'android.intent.category.LAUNCHER' || x.attrs.name === 'android.intent.category.LEANBACK_LAUNCHER')),
    );
    let exported;
    let implicit = false;
    if (typeof c.attrs.exported === 'boolean') exported = c.attrs.exported;
    else if (c.tag === 'provider') (exported = targetSdk < 17), (implicit = true);
    else (exported = filters.length > 0), (implicit = filters.length > 0);
    const permission = str(c.attrs.permission) ?? (c.tag === 'provider' ? str(c.attrs.readPermission) ?? str(c.attrs.writePermission) : null);
    const enabled = c.attrs.enabled !== false;
    components.push({ type: c.tag, name: fullName(c.attrs.name) ?? '(unnamed)', exported, exportedImplicitly: implicit && exported, permission, launcher, enabled });
  }
  const openComponents = components.filter((c) => c.exported && !c.permission && c.enabled);

  // Application flags.
  const debuggable = app.attrs.debuggable === true;
  const allowBackupSet = typeof app.attrs.allowBackup === 'boolean';
  const allowBackup = allowBackupSet ? app.attrs.allowBackup : true;
  const cleartextSet = typeof app.attrs.usesCleartextTraffic === 'boolean';
  let usesCleartextTraffic = cleartextSet ? app.attrs.usesCleartextTraffic : targetSdk < 28;
  let networkSecurityConfig = null;
  if (app.attrs.networkSecurityConfig) {
    networkSecurityConfig = await readNetworkSecurityConfig(zip, resolve(app.attrs.networkSecurityConfig), prefix, parseXml).catch((e) => {
      notes.push(`The network security config could not be read: ${e.message}`);
      return null;
    });
  }
  // A network security config overrides usesCleartextTraffic for the domains it covers (API 24+).
  const cleartextDomains = networkSecurityConfig?.cleartextDomains ?? [];
  const cleartextEverywhere = networkSecurityConfig && networkSecurityConfig.baseCleartext !== null ? networkSecurityConfig.baseCleartext : usesCleartextTraffic;

  // ABIs and frameworks.
  const names = [...zip.entries.keys()];
  const abiRe = aab ? /^[^/]+\/lib\/([^/]+)\/[^/]+\.so$/ : /^lib\/([^/]+)\/[^/]+\.so$/;
  const abis = [...new Set(names.map((n) => abiRe.exec(n)?.[1]).filter(Boolean))].sort();
  const modules = aab ? [...new Set(names.map((n) => n.split('/')[0]).filter((d) => !['BUNDLE-METADATA', 'META-INF', 'BundleConfig.pb'].includes(d) && zip.entries.has(`${d}/manifest/AndroidManifest.xml`)))].sort() : [];

  // Signing.
  const signing = await androidSigning(zip, { checkBlock: !aab });

  // Icon.
  const iconRef = app.attrs.icon ?? app.attrs.roundIcon;
  const icon = wantIcon && iconRef ? await pickIcon(zip, table, iconRef, prefix, parseXml, resolve) : null;
  if (wantIcon && !iconRef) notes.push('The manifest names no application icon.');
  if (icon?.note) notes.push(icon.note);

  // Warnings.
  if (debuggable) warnings.push({ level: 'high', message: 'The app is debuggable (android:debuggable = true). Release builds must not be; Google Play rejects them.' });
  const cert = signing.certificate;
  if (!signing.signed) warnings.push({ level: aab ? 'low' : 'high', message: aab ? 'The bundle is not signed. Google Play needs an upload key signature.' : 'The APK is not signed, so Android will not install it.' });
  if (cert && /CN=Android Debug/.test(cert.subject)) warnings.push({ level: 'high', message: 'Signed with the Android debug certificate (CN=Android Debug). Fine for testing, never for release.' });
  if (cert) expiryWarning(warnings, 'The signing certificate', cert.notAfter, now);
  if (!aab && signing.signed && !signing.schemes.some((s) => s.startsWith('v2') || s.startsWith('v3')) && targetSdk >= 30) {
    warnings.push({ level: 'high', message: 'Only a v1 (JAR) signature is present. Android 11 and later refuse to install apps that target API 30 or higher without a v2 or newer signature.' });
  }
  if (cleartextEverywhere) warnings.push({ level: 'medium', message: cleartextSet || networkSecurityConfig?.baseCleartext ? 'Cleartext (plain HTTP) traffic is allowed for all hosts.' : `Cleartext (plain HTTP) traffic is allowed by default because targetSdkVersion is ${targetSdk} (below 28).` });
  else if (cleartextDomains.length) warnings.push({ level: 'low', message: `Cleartext (plain HTTP) traffic is allowed for ${cleartextDomains.join(', ')}.` });
  const nonLauncher = openComponents.filter((c) => !c.launcher);
  if (nonLauncher.length) warnings.push({ level: 'medium', message: `${nonLauncher.length} exported component${nonLauncher.length === 1 ? '' : 's'} with no permission: ${nonLauncher.slice(0, 5).map((c) => c.name).join(', ')}${nonLauncher.length > 5 ? ` and ${nonLauncher.length - 5} more` : ''}.` });
  if (allowBackup && !debuggable) warnings.push({ level: 'low', message: allowBackupSet ? 'android:allowBackup is true, so app data can be copied through backups.' : 'android:allowBackup is not set and defaults to true, so app data can be copied through backups.' });
  if (targetSdk < PLAY_MIN_TARGET_SDK) warnings.push({ level: 'low', message: `targetSdkVersion ${targetSdk} is below ${PLAY_MIN_TARGET_SDK}, the minimum Google Play accepts for new apps and updates.` });
  if (aab && modules.length > 1) notes.push(`The bundle has ${modules.length} modules: ${modules.join(', ')}.`);
  if (abis.length === 0 && names.some((n) => n.endsWith('.so'))) notes.push('Native libraries exist outside lib/<abi>/.');

  return {
    platform: 'android',
    format,
    identity: {
      appName: resolveString(app.attrs.label),
      packageName: pkg,
      versionName: resolveString(manifest.attrs.versionName),
      versionCode: intOf(resolve(manifest.attrs.versionCode)),
      minSdk,
      targetSdk,
      compileSdk: intOf(resolve(manifest.attrs.compileSdkVersion)) ?? intOf(manifest.attrs.platformBuildVersionCode),
      abis,
      modules,
    },
    icon: icon?.bytes ? { path: icon.path, density: icon.density, format: icon.format, width: icon.width, height: icon.height, adaptiveForeground: icon.adaptiveForeground } : null,
    iconBytes: icon?.bytes ?? null,
    android: {
      permissions,
      declaredPermissions,
      flags: { debuggable, allowBackup, allowBackupSet, usesCleartextTraffic, usesCleartextTrafficSet: cleartextSet, networkSecurityConfig },
      exportedWithoutPermission: openComponents,
      componentCounts: Object.fromEntries(COMPONENTS.map((t) => [t, components.filter((c) => c.type === t).length])),
      signing,
    },
    frameworks: detectFrameworks(names),
    size: sizeBreakdown(zip, fileSize, { depth: aab ? 2 : 1 }),
    warnings,
    notes,
  };
}

function intOf(v) {
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  if (typeof v === 'string' && /^-?\d+$/.test(v.trim())) return Number(v.trim());
  return null;
}

function protection(v) {
  if (typeof v === 'string') return v;
  if (typeof v !== 'number') return 'normal';
  const base = ['normal', 'dangerous', 'signature', 'signatureOrSystem'][v & 0xf] ?? `0x${v.toString(16)}`;
  return base;
}

/** File path of a resolved resource value (arsc gives a string, resources.pb a { file }). */
function filePath(v) {
  if (typeof v === 'string' && v.startsWith('res/')) return v;
  if (v && typeof v === 'object' && typeof v.file === 'string') return v.file;
  return null;
}

async function readNetworkSecurityConfig(zip, resolved, prefix, parseXml) {
  const path = filePath(resolved);
  if (!path) return null;
  const bytes = await readEntry(zip, prefix + path, 4 * 1024 * 1024);
  if (!bytes) return null;
  const root = parseXml(bytes);
  const base = root?.children.find((c) => c.tag === 'base-config');
  const baseCleartext = typeof base?.attrs.cleartextTrafficPermitted === 'boolean' ? base.attrs.cleartextTrafficPermitted : null;
  const cleartextDomains = [];
  const walk = (node, inherited) => {
    for (const c of node.children.filter((x) => x.tag === 'domain-config')) {
      const allowed = typeof c.attrs.cleartextTrafficPermitted === 'boolean' ? c.attrs.cleartextTrafficPermitted : inherited;
      if (allowed) for (const d of c.children.filter((x) => x.tag === 'domain')) cleartextDomains.push(d.text ?? '');
      walk(c, allowed);
    }
  };
  if (root) walk(root, false);
  const userCerts = JSON.stringify(root ?? {}).includes('"src":"user"');
  return { path, baseCleartext, cleartextDomains: cleartextDomains.filter(Boolean), trustsUserCertificates: userCerts };
}

/** Picks the densest bitmap for the icon resource; follows an adaptive icon to its foreground bitmap. */
async function pickIcon(zip, table, ref, prefix, parseXml, resolve, depth = 0) {
  if (depth > 3) return null;
  let candidates = [];
  if (ref && typeof ref === 'object' && 'ref' in ref) {
    if (!table) return { note: 'The icon could not be resolved without the resource table.' };
    candidates = table.get(ref.ref).map((x) => ({ density: x.density, path: filePath(resolve(x.value)) })).filter((x) => x.path);
  } else if (filePath(ref)) candidates = [{ density: 0, path: filePath(ref) }];
  if (!candidates.length) return { note: 'The icon resource points to no file.' };
  const bitmaps = candidates.filter((c) => /\.(png|webp|jpe?g)$/i.test(c.path));
  const score = (d) => (d === 0xfffe || d === 0xffff ? 0 : d || 160);
  if (bitmaps.length) {
    bitmaps.sort((a, b) => score(b.density) - score(a.density));
    const best = bitmaps[0];
    const bytes = await readEntry(zip, prefix + best.path, 16 * 1024 * 1024);
    if (!bytes) return { note: `The icon file ${best.path} is missing from the archive.` };
    const fmt = isPng(bytes) ? 'png' : /\.webp$/i.test(best.path) ? 'webp' : /\.jpe?g$/i.test(best.path) ? 'jpeg' : 'unknown';
    const meta = fmt === 'png' ? pngInfo(bytes) : null;
    const out = { path: prefix + best.path, density: DENSITY[best.density] ?? String(best.density), format: fmt, width: meta?.width ?? null, height: meta?.height ?? null, bytes };
    if (fmt !== 'png') out.note = `The icon is a ${fmt.toUpperCase()} file; it is saved in its original format, not converted to PNG.`;
    return out;
  }
  // Only XML drawables: an adaptive icon or a vector.
  const xmlPath = candidates.find((c) => c.path.endsWith('.xml'))?.path;
  if (!xmlPath) return { note: 'The icon has no bitmap form.' };
  const xmlBytes = await readEntry(zip, prefix + xmlPath, 4 * 1024 * 1024);
  const root = xmlBytes ? parseXml(xmlBytes) : null;
  if (root?.tag === 'adaptive-icon') {
    const fg = root.children.find((c) => c.tag === 'foreground')?.attrs.drawable;
    const sub = fg ? await pickIcon(zip, table, fg, prefix, parseXml, resolve, depth + 1) : null;
    if (sub?.bytes) return { ...sub, adaptiveForeground: true, note: sub.note ?? 'The icon is an adaptive icon; only its foreground bitmap layer was extracted, without the background.' };
    return { note: 'The icon is an adaptive icon drawn with vector layers; rendering vector drawables is not supported, so no icon was extracted.' };
  }
  return { note: `The icon is a ${root?.tag ?? 'XML'} drawable; rendering vector drawables is not supported, so no icon was extracted.` };
}
