// Pieces shared by the Android and iOS inspectors.

export const NEAR_EXPIRY_DAYS = 30;
const DAY = 24 * 60 * 60 * 1000;

/** 'expired' | 'near' | 'ok' | null for an ISO date, relative to `now`. */
export function expiryState(iso, now) {
  if (!iso) return null;
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return null;
  if (t <= now.getTime()) return 'expired';
  if (t - now.getTime() <= NEAR_EXPIRY_DAYS * DAY) return 'near';
  return 'ok';
}

export function daysUntil(iso, now) {
  return Math.floor((Date.parse(iso) - now.getTime()) / DAY);
}

/** Adds an expiry warning for a certificate or profile when needed. */
export function expiryWarning(warnings, what, iso, now) {
  const state = expiryState(iso, now);
  if (state === 'expired') warnings.push({ level: 'high', message: `${what} expired on ${iso.slice(0, 10)}.` });
  else if (state === 'near') warnings.push({ level: 'medium', message: `${what} expires on ${iso.slice(0, 10)} (in ${daysUntil(iso, now)} days).` });
}

/**
 * Size breakdown: totals, the top folders and the largest files.
 * `strip` removes a common prefix (Payload/Name.app/) so folders read naturally; `depth` is how many
 * path segments make a group (2 for app bundles, where base/lib is more useful than base).
 */
export function sizeBreakdown(zip, fileSize, { strip = '', depth = 1, top = 10 } = {}) {
  const groups = new Map();
  const files = [];
  let compressed = 0;
  let uncompressed = 0;
  for (const e of zip.entries.values()) {
    compressed += e.compressedSize;
    uncompressed += e.size;
    let path = e.name;
    if (strip && path.startsWith(strip)) path = path.slice(strip.length);
    const segs = path.split('/');
    const key = segs.length > depth ? segs.slice(0, depth).join('/') + '/' : '(top level files)';
    const g = groups.get(key) ?? { path: key, files: 0, size: 0, compressedSize: 0 };
    g.files++;
    g.size += e.size;
    g.compressedSize += e.compressedSize;
    groups.set(key, g);
    files.push({ path: e.name, size: e.size, compressedSize: e.compressedSize });
  }
  return {
    fileSize,
    entries: zip.entries.size,
    compressedSize: compressed,
    uncompressedSize: uncompressed,
    folders: [...groups.values()].sort((a, b) => b.size - a.size).slice(0, top),
    largestFiles: files.sort((a, b) => b.size - a.size).slice(0, top),
  };
}

/** Frameworks and engines recognizable from file names. */
export function detectFrameworks(names) {
  const found = new Set();
  const rules = [
    [/(^|\/)libflutter\.so$|Flutter\.framework\//, 'Flutter'],
    [/(^|\/)libreactnativejni\.so$|(^|\/)libreactnative\.so$|React\.framework\/|(^|\/)main\.jsbundle$|index\.android\.bundle$/, 'React Native'],
    [/(^|\/)libhermes\.so$|hermes\.framework\//, 'Hermes JavaScript engine'],
    [/(^|\/)libunity\.so$|UnityFramework\.framework\//, 'Unity'],
    [/(^|\/)libmonodroid\.so$|(^|\/)libmonosgen-2\.0\.so$|Xamarin|(^|\/)assemblies\/[^/]+\.dll$/, '.NET (Xamarin / MAUI)'],
    [/(^|\/)libcapacitor|capacitor\.config\.json$|Capacitor\.framework\//, 'Capacitor'],
    [/(^|\/)cordova\.js$|Cordova\.framework\//, 'Cordova'],
    [/(^|\/)libgodot_android\.so$|(^|\/)godot\.\w+\.pck$/, 'Godot'],
    [/kotlin\/kotlin\.kotlin_builtins$|(^|\/)kotlin\//, 'Kotlin'],
  ];
  for (const n of names) for (const [re, label] of rules) if (re.test(n)) found.add(label);
  return [...found].sort();
}

export function str(v) {
  if (typeof v === 'number') return String(v);
  return typeof v === 'string' && v.trim() ? v.trim() : null;
}
