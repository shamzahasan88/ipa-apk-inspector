// iOS: Payload/<Name>.app inside an .ipa.

import { indexOfAscii } from './bytes.js';
import { expiryWarning, detectFrameworks, sizeBreakdown, str } from './common.js';
import { parseCertificate, parseSignedData } from './der.js';
import { machoEntitlements, machoSlices } from './macho.js';
import { parsePlist } from './plist.js';
import { isPng, pngInfo, uncrushPng } from './png.js';
import { InspectError, readEntry } from './zip.js';

const MAX_EXECUTABLE = 512 * 1024 * 1024;

/** Capability that needs a usage description: [test(info, entitlements), required keys, label]. */
const CAPABILITY_RULES = [
  [(i) => bgModes(i).includes('location'), ['NSLocationAlwaysAndWhenInUseUsageDescription'], 'background location (UIBackgroundModes location)'],
  [(i) => !!i.NSLocationAlwaysAndWhenInUseUsageDescription, ['NSLocationWhenInUseUsageDescription'], 'always location access'],
  [(i) => bgModes(i).some((m) => m.startsWith('bluetooth-')), ['NSBluetoothAlwaysUsageDescription'], 'background Bluetooth'],
  [(i, e) => e['com.apple.developer.healthkit'] === true, ['NSHealthShareUsageDescription', 'NSHealthUpdateUsageDescription'], 'HealthKit', true],
  [(i, e) => e['com.apple.developer.homekit'] === true, ['NSHomeKitUsageDescription'], 'HomeKit'],
  [(i, e) => e['com.apple.developer.siri'] === true, ['NSSiriUsageDescription'], 'Siri'],
  [(i, e) => Array.isArray(e['com.apple.developer.nfc.readersession.formats']), ['NFCReaderUsageDescription'], 'NFC tag reading'],
  [(i) => Array.isArray(i.NSBonjourServices) && i.NSBonjourServices.length > 0, ['NSLocalNetworkUsageDescription'], 'local network (NSBonjourServices)'],
];

function bgModes(info) {
  return Array.isArray(info.UIBackgroundModes) ? info.UIBackgroundModes.filter((m) => typeof m === 'string') : [];
}

/** DTXcode is a packed number: "1640" is Xcode 16.4, "0941" is 9.4.1. Unknown shapes pass through. */
export function xcodeVersion(raw) {
  if (!raw || !/^\d{4}$/.test(raw)) return raw;
  const major = Number(raw.slice(0, 2));
  const patch = Number(raw[3]);
  return `${major}.${raw[2]}${patch ? `.${patch}` : ''}`;
}

const FAMILY = { 1: 'iPhone', 2: 'iPad', 3: 'Apple TV', 4: 'Apple Watch', 6: 'Mac', 7: 'Apple Vision' };

export async function inspectIpa(zip, { fileSize, now = new Date(), wantIcon = true } = {}) {
  const infoName = [...zip.entries.keys()].find((n) => /^Payload\/[^/]+\.app\/Info\.plist$/.test(n));
  if (!infoName) throw new InspectError('This is not an iOS app archive: Payload/<Name>.app/Info.plist is missing.');
  const appDir = infoName.slice(0, -'Info.plist'.length);
  const info = parsePlist(await readEntry(zip, infoName, 8 * 1024 * 1024));
  if (!info || typeof info !== 'object') throw new InspectError('Info.plist could not be read.');
  const notes = [];
  const warnings = [];

  // Provisioning profile.
  let profile = null;
  const profileBuf = await readEntry(zip, `${appDir}embedded.mobileprovision`, 4 * 1024 * 1024);
  if (profileBuf) {
    profile = await readProfile(profileBuf).catch((e) => {
      notes.push(`The provisioning profile could not be read: ${e.message}`);
      return null;
    });
  }

  // Executable: architectures and signed entitlements.
  const exeName = str(info.CFBundleExecutable);
  let archs = [];
  let signedEntitlements = null;
  const exeEntry = exeName ? zip.entries.get(appDir + exeName) : null;
  if (exeEntry && exeEntry.size <= MAX_EXECUTABLE) {
    try {
      const exe = await readEntry(zip, exeEntry, MAX_EXECUTABLE);
      const slices = machoSlices(exe);
      archs = slices.map((s) => s.arch);
      for (const s of slices) {
        signedEntitlements = machoEntitlements(exe, s);
        if (signedEntitlements) break;
      }
    } catch (e) {
      notes.push(`The executable could not be read: ${e.message}`);
    }
  } else if (exeEntry) notes.push('The executable is larger than the read limit; architectures and signed entitlements were skipped.');
  else notes.push(exeName ? `The executable ${exeName} named in Info.plist is missing from the bundle.` : 'Info.plist names no executable (CFBundleExecutable).');

  const entitlements = signedEntitlements ?? profile?.entitlements ?? {};
  const entitlementsSource = signedEntitlements ? 'code signature' : profile ? 'provisioning profile' : null;

  // Usage descriptions.
  const usageDescriptions = {};
  for (const [k, v] of Object.entries(info)) {
    if (/UsageDescription$/.test(k)) usageDescriptions[k] = typeof v === 'string' ? v : '';
  }
  for (const [k, v] of Object.entries(usageDescriptions)) {
    if (!v.trim()) warnings.push({ level: 'medium', message: `${k} is present but empty; App Review rejects empty purpose strings.` });
  }
  for (const [test, keys, label, anyOf] of CAPABILITY_RULES) {
    if (!test(info, entitlements)) continue;
    const missing = keys.filter((k) => !usageDescriptions[k]);
    if (anyOf ? missing.length === keys.length : missing.length) {
      warnings.push({ level: 'medium', message: `The app uses ${label} but Info.plist has no ${(anyOf ? keys : missing).join(' or ')}.` });
    }
  }

  // App Transport Security.
  const atsRaw = info.NSAppTransportSecurity && typeof info.NSAppTransportSecurity === 'object' ? info.NSAppTransportSecurity : null;
  const ats = atsRaw ? readAts(atsRaw) : null;
  if (ats?.allowsArbitraryLoads) warnings.push({ level: 'medium', message: 'App Transport Security is off for all connections (NSAllowsArbitraryLoads = true).' });
  const insecure = ats?.exceptionDomains.filter((d) => d.allowsInsecureHttp) ?? [];
  if (insecure.length) warnings.push({ level: 'low', message: `Plain HTTP is allowed for ${insecure.map((d) => d.domain).join(', ')}.` });

  // URL schemes.
  const urlSchemes = [];
  if (Array.isArray(info.CFBundleURLTypes)) {
    for (const t of info.CFBundleURLTypes) if (Array.isArray(t?.CFBundleURLSchemes)) for (const s of t.CFBundleURLSchemes) if (typeof s === 'string') urlSchemes.push(s);
  }

  // Profile and certificate warnings.
  if (profile) {
    expiryWarning(warnings, 'The provisioning profile', profile.expirationDate, now);
    for (const c of profile.certificates) expiryWarning(warnings, `The signing certificate "${c.commonName ?? c.subject}"`, c.notAfter, now);
    if (profile.type === 'development') warnings.push({ level: 'low', message: 'This is a development build (get-task-allow = true): debuggers can attach, and it installs only on the listed devices.' });
    if (profile.bundleIdPattern && !matchesAppId(profile.bundleIdPattern, str(info.CFBundleIdentifier))) {
      warnings.push({ level: 'high', message: `The provisioning profile is for ${profile.bundleIdPattern}, not ${info.CFBundleIdentifier}.` });
    }
  } else {
    notes.push('No embedded.mobileprovision: the app is unsigned, a simulator build, or was processed by the App Store.');
  }
  if (!zip.entries.has(`${appDir}_CodeSignature/CodeResources`)) warnings.push({ level: 'medium', message: 'The app has no _CodeSignature folder, so it is not code signed and will not install on a device.' });

  const icon = wantIcon ? await extractIcon(zip, appDir, info) : null;
  if (icon?.note) notes.push(icon.note);

  const rel = [...zip.entries.keys()].filter((n) => n.startsWith(appDir)).map((n) => n.slice(appDir.length));
  const extensions = [];
  for (const n of rel.filter((x) => /^PlugIns\/[^/]+\.appex\/Info\.plist$/.test(x)).slice(0, 40)) {
    try {
      const p = parsePlist(await readEntry(zip, appDir + n, 1024 * 1024));
      extensions.push({ name: n.split('/')[1], bundleId: str(p?.CFBundleIdentifier), type: str(p?.NSExtension?.NSExtensionPointIdentifier) });
    } catch {
      extensions.push({ name: n.split('/')[1], bundleId: null, type: null });
    }
  }
  const frameworks = [...new Set(rel.map((n) => /^Frameworks\/([^/]+\.(?:framework|dylib))/.exec(n)?.[1]).filter(Boolean))].sort();

  return {
    platform: 'ios',
    format: 'ipa',
    identity: {
      appName: str(info.CFBundleDisplayName) ?? str(info.CFBundleName),
      bundleId: str(info.CFBundleIdentifier),
      versionName: str(info.CFBundleShortVersionString),
      versionCode: str(info.CFBundleVersion),
      minimumOsVersion: str(info.MinimumOSVersion) ?? str(info.LSMinimumSystemVersion),
      deviceFamily: Array.isArray(info.UIDeviceFamily) ? info.UIDeviceFamily.map((n) => FAMILY[Number(n)] ?? String(n)) : [],
      sdk: str(info.DTSDKName),
      xcode: xcodeVersion(str(info.DTXcode)),
      executable: exeName,
      architectures: archs,
    },
    icon: icon?.bytes ? { path: icon.path, width: icon.width, height: icon.height, crushed: icon.crushed, converted: icon.converted } : null,
    iconBytes: icon?.bytes ?? null,
    ios: {
      provisioning: profile ? { ...profile, entitlements: undefined } : null,
      entitlements,
      entitlementsSource,
      ats,
      urlSchemes,
      usageDescriptions,
      backgroundModes: bgModes(info),
      extensions,
      embeddedFrameworks: frameworks,
    },
    frameworks: detectFrameworks(rel),
    size: sizeBreakdown(zip, fileSize, { strip: appDir, depth: 1 }),
    warnings,
    notes,
  };
}

function matchesAppId(pattern, bundleId) {
  if (!bundleId) return true;
  if (pattern === '*') return true;
  if (pattern.endsWith('*')) return bundleId.startsWith(pattern.slice(0, -1));
  return pattern === bundleId;
}

function readAts(a) {
  const domains = [];
  const ex = a.NSExceptionDomains && typeof a.NSExceptionDomains === 'object' ? a.NSExceptionDomains : {};
  for (const [domain, d] of Object.entries(ex)) {
    const o = d && typeof d === 'object' ? d : {};
    domains.push({
      domain,
      includesSubdomains: o.NSIncludesSubdomains === true,
      allowsInsecureHttp: o.NSExceptionAllowsInsecureHTTPLoads === true || o.NSTemporaryExceptionAllowsInsecureHTTPLoads === true,
      minimumTlsVersion: str(o.NSExceptionMinimumTLSVersion) ?? str(o.NSTemporaryExceptionMinimumTLSVersion),
    });
  }
  return {
    allowsArbitraryLoads: a.NSAllowsArbitraryLoads === true,
    allowsArbitraryLoadsInWebContent: a.NSAllowsArbitraryLoadsInWebContent === true,
    allowsArbitraryLoadsForMedia: a.NSAllowsArbitraryLoadsForMedia === true,
    allowsLocalNetworking: a.NSAllowsLocalNetworking === true,
    exceptionDomains: domains,
  };
}

/** embedded.mobileprovision: a CMS SignedData envelope around an XML plist. */
export async function readProfile(u8) {
  let content = null;
  try {
    content = parseSignedData(u8).content;
  } catch {
    content = null;
  }
  if (!content) {
    // Fall back to the plist text inside the envelope.
    const start = indexOfAscii(u8, '<?xml');
    const end = indexOfAscii(u8, '</plist>');
    if (start < 0 || end < 0) throw new InspectError('No property list found in the profile.');
    content = u8.subarray(start, end + 8);
  }
  const p = parsePlist(content);
  const ent = p.Entitlements && typeof p.Entitlements === 'object' ? p.Entitlements : {};
  const devices = Array.isArray(p.ProvisionedDevices) ? p.ProvisionedDevices : [];
  const type = p.ProvisionsAllDevices === true ? 'enterprise' : devices.length ? (ent['get-task-allow'] === true ? 'development' : 'ad hoc') : 'app store';
  const certificates = [];
  for (const der of Array.isArray(p.DeveloperCertificates) ? p.DeveloperCertificates : []) {
    if (!(der instanceof Uint8Array)) continue;
    try {
      certificates.push(await parseCertificate(der));
    } catch {
      // skip unreadable certificate
    }
  }
  const appId = str(ent['application-identifier']);
  const iso = (d) => (d instanceof Date && !Number.isNaN(d.getTime()) ? d.toISOString() : null);
  return {
    type,
    name: str(p.Name),
    uuid: str(p.UUID),
    appIdName: str(p.AppIDName),
    teamName: str(p.TeamName),
    teamId: Array.isArray(p.TeamIdentifier) ? str(p.TeamIdentifier[0]) : null,
    bundleIdPattern: appId ? appId.replace(/^[A-Z0-9]{10}\./, '') : null,
    creationDate: iso(p.CreationDate),
    expirationDate: iso(p.ExpirationDate),
    deviceCount: devices.length,
    platforms: Array.isArray(p.Platform) ? p.Platform : [],
    certificates,
    entitlements: ent,
  };
}

/** Picks the largest app icon PNG next to Info.plist and converts it from CgBI when needed. */
async function extractIcon(zip, appDir, info) {
  const names = new Set();
  for (const key of ['CFBundleIcons', 'CFBundleIcons~ipad']) {
    const primary = info[key]?.CFBundlePrimaryIcon;
    if (Array.isArray(primary?.CFBundleIconFiles)) primary.CFBundleIconFiles.forEach((f) => typeof f === 'string' && names.add(f.replace(/\.png$/i, '')));
    if (typeof primary?.CFBundleIconName === 'string') names.add(primary.CFBundleIconName);
  }
  if (Array.isArray(info.CFBundleIconFiles)) info.CFBundleIconFiles.forEach((f) => typeof f === 'string' && names.add(f.replace(/\.png$/i, '')));
  if (typeof info.CFBundleIconFile === 'string') names.add(info.CFBundleIconFile.replace(/\.png$/i, ''));
  const candidates = [...zip.entries.values()].filter((e) => {
    if (!e.name.startsWith(appDir) || !/\.png$/i.test(e.name)) return false;
    const base = e.name.slice(appDir.length);
    if (base.includes('/')) return false;
    return [...names].some((n) => base.startsWith(n)) || /^(AppIcon|Icon)/i.test(base);
  });
  if (!candidates.length) {
    if (zip.entries.has(`${appDir}Assets.car`)) return { note: 'The app icon is only in the compiled asset catalog (Assets.car), which this tool does not read, so no icon was extracted.' };
    return { note: 'No app icon file was found in the bundle.' };
  }
  // Rank by pixel area from the PNG header, then by file size.
  const ranked = [];
  for (const e of candidates) {
    const head = await readEntry(zip, e, 16 * 1024 * 1024);
    const meta = isPng(head) ? pngInfo(head) : null;
    ranked.push({ e, head, area: meta ? meta.width * meta.height : 0, meta });
  }
  ranked.sort((a, b) => b.area - a.area || b.e.size - a.e.size);
  const best = ranked[0];
  if (!best.meta) return { note: `The icon ${best.e.name.slice(appDir.length)} is not a readable PNG.` };
  let bytes = best.head;
  let converted = false;
  if (best.meta.crushed) {
    try {
      bytes = await uncrushPng(best.head);
      converted = true;
    } catch (err) {
      return { path: best.e.name, width: best.meta.width, height: best.meta.height, crushed: true, converted: false, bytes, note: `The icon is an Xcode crushed PNG that could not be converted (${err.message}); it was saved as is and may not open in every viewer.` };
    }
  }
  return { path: best.e.name, width: best.meta.width, height: best.meta.height, crushed: best.meta.crushed, converted, bytes };
}
