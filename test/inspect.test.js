import assert from 'node:assert/strict';
import { readFile, readdir, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { bytesSource, inspect, renderMarkdown, renderText, toJson } from '../src/core/index.js';
import { decodePng, pngInfo } from '../src/core/png.js';
import { main } from '../src/node/cli.js';

const root = fileURLToPath(new URL('..', import.meta.url));
const dir = join(root, 'test', 'fixtures');
const tmp = join(dir, 'out');
let meta;

before(async () => {
  meta = JSON.parse(await readFile(join(dir, 'fixtures.json'), 'utf8'));
});

async function run(name, opts = {}) {
  const u8 = new Uint8Array(await readFile(join(dir, name)));
  return inspect(bytesSource(u8), { fileName: name, ...opts });
}

const has = (r, level, re) => r.warnings.some((w) => w.level === level && re.test(w.message));

test('demo.apk: identity, permissions, flags, components, signing', async () => {
  const r = await run('demo.apk');
  assert.equal(r.platform, 'android');
  assert.equal(r.format, 'apk');
  assert.deepEqual(
    { ...r.identity },
    { appName: 'Example Demo', packageName: 'com.example.demo', versionName: '1.4.2', versionCode: 42, minSdk: 24, targetSdk: 34, compileSdk: null, abis: ['arm64-v8a', 'armeabi-v7a'], modules: [] },
  );
  const perms = Object.fromEntries(r.android.permissions.map((p) => [p.name, p]));
  assert.equal(perms['android.permission.CAMERA'].dangerous, true);
  assert.equal(perms['android.permission.INTERNET'].dangerous, false);
  assert.equal(perms['android.permission.SYSTEM_ALERT_WINDOW'].special, true);
  assert.equal(perms['android.permission.READ_EXTERNAL_STORAGE'].maxSdkVersion, 32);
  assert.equal(r.android.flags.debuggable, true);
  assert.equal(r.android.flags.usesCleartextTraffic, true);
  assert.equal(r.android.flags.allowBackupSet, false);
  const open = r.android.exportedWithoutPermission.map((c) => c.name).sort();
  assert.deepEqual(open, ['com.example.demo.DeepLinkActivity', 'com.example.demo.MainActivity', 'com.example.demo.SyncService']);
  assert.deepEqual(r.android.signing.schemes, ['v1', 'v2', 'v3']);
  assert.equal(r.android.signing.certificate.commonName, 'Example Demo');
  assert.equal(r.android.signing.certificate.sha256, meta.certs['demo.apk']);
  assert.equal(r.icon.path, 'res/mipmap-xxxhdpi-v4/ic_launcher.png');
  assert.equal(r.icon.width, 192);
  assert.deepEqual(r.frameworks, ['Flutter']);
  assert.ok(has(r, 'high', /debuggable/));
  assert.ok(has(r, 'medium', /certificate expires on/));
  assert.ok(has(r, 'medium', /Cleartext/));
  assert.ok(has(r, 'medium', /2 exported components/));
  assert.ok(!r.warnings.some((w) => /MainActivity/.test(w.message)), 'the launcher activity is not a warning');
  assert.equal(r.warnings[0].level, 'high', 'warnings are sorted by level');
});

test('legacy.apk: blanked attribute names, debug cert, v1 only, network security config, adaptive icon', async () => {
  const r = await run('legacy.apk');
  assert.equal(r.identity.packageName, 'com.example.legacy');
  assert.equal(r.identity.versionName, '0.9');
  assert.equal(r.identity.appName, 'Legacy Demo');
  assert.deepEqual(r.android.signing.schemes, ['v1']);
  assert.equal(r.android.flags.networkSecurityConfig.baseCleartext, false);
  assert.deepEqual(r.android.flags.networkSecurityConfig.cleartextDomains, ['legacy.example.com']);
  assert.equal(r.icon.adaptiveForeground, true);
  assert.equal(r.icon.path, 'res/b2.png');
  assert.ok(has(r, 'high', /debug certificate/));
  assert.ok(has(r, 'high', /expired on/));
  assert.ok(has(r, 'high', /Only a v1/));
  assert.ok(has(r, 'low', /legacy\.example\.com/));
  assert.ok(!has(r, 'low', /allowBackup/));
});

test('demo.aab: protocol buffer manifest, resources.pb, jar signature', async () => {
  const r = await run('demo.aab');
  assert.equal(r.format, 'aab');
  assert.equal(r.identity.appName, 'Example Demo');
  assert.equal(r.identity.versionCode, 43);
  assert.equal(r.identity.versionName, '1.5.0');
  assert.equal(r.identity.minSdk, 26);
  assert.equal(r.identity.targetSdk, 35);
  assert.equal(r.identity.compileSdk, 35);
  assert.deepEqual(r.identity.abis, ['arm64-v8a', 'x86_64']);
  assert.deepEqual(r.identity.modules, ['base']);
  assert.equal(r.icon.path, 'base/res/mipmap-xxhdpi-v4/ic_launcher.png');
  assert.deepEqual(r.android.signing.schemes, ['v1']);
  assert.equal(r.android.signing.certificate.sha256, meta.certs['demo.aab']);
  assert.equal(r.android.signing.certificate.notAfter.slice(0, 2), '20', 'GeneralizedTime after 2049 is read correctly');
  assert.deepEqual(r.frameworks, ['React Native']);
  assert.ok(has(r, 'medium', /PushReceiver/));
  assert.ok(!has(r, 'high', /./), 'no high warnings for a clean bundle');
});

test('demo.ipa: profile, entitlements, ATS, URL schemes, usage descriptions, crushed icon', async () => {
  const r = await run('demo.ipa');
  assert.equal(r.platform, 'ios');
  assert.equal(r.identity.bundleId, 'com.example.demo');
  assert.equal(r.identity.appName, 'Example Demo');
  assert.equal(r.identity.versionName, '1.4.2');
  assert.equal(r.identity.versionCode, '42');
  assert.equal(r.identity.minimumOsVersion, '15.0');
  assert.deepEqual(r.identity.architectures, ['arm64']);
  const p = r.ios.provisioning;
  assert.equal(p.type, 'development');
  assert.equal(p.teamId, 'TEAM123456');
  assert.equal(p.teamName, 'Example Inc');
  assert.equal(p.deviceCount, 3);
  assert.equal(p.certificates[0].sha256, meta.certs['demo.ipa']);
  assert.equal(r.ios.entitlementsSource, 'code signature');
  assert.equal(r.ios.entitlements['com.apple.developer.healthkit'], true);
  assert.equal(r.ios.ats.allowsArbitraryLoads, true);
  assert.deepEqual(r.ios.urlSchemes, ['exampledemo', 'fb1234567890']);
  assert.equal(r.ios.usageDescriptions.NSCameraUsageDescription, '');
  assert.equal(r.ios.extensions[0].bundleId, 'com.example.demo.widget');
  assert.equal(r.icon.width, 180);
  assert.equal(r.icon.crushed, true);
  assert.equal(r.icon.converted, true);
  const info = pngInfo(r.iconBytes);
  assert.equal(info.crushed, false);
  await decodePng(r.iconBytes);
  assert.ok(has(r, 'high', /signing certificate .* expired/));
  assert.ok(has(r, 'medium', /provisioning profile expires/));
  assert.ok(has(r, 'medium', /NSCameraUsageDescription is present but empty/));
  assert.ok(has(r, 'medium', /NSLocationAlwaysAndWhenInUseUsageDescription/));
  assert.ok(has(r, 'medium', /NSBluetoothAlwaysUsageDescription/));
  assert.ok(has(r, 'medium', /HealthKit/));
  assert.ok(has(r, 'medium', /NSAllowsArbitraryLoads/));
  assert.ok(has(r, 'low', /development build/));
});

test('enterprise.ipa: enterprise profile, XML plist, Assets.car only icon', async () => {
  const r = await run('enterprise.ipa');
  assert.equal(r.ios.provisioning.type, 'enterprise');
  assert.equal(r.ios.entitlementsSource, 'provisioning profile');
  assert.equal(r.icon, null);
  assert.ok(r.notes.some((n) => /Assets\.car/.test(n)));
  assert.ok(r.notes.some((n) => /executable Field/.test(n)));
  assert.ok(has(r, 'medium', /NSLocalNetworkUsageDescription/));
});

test('a fixed clock moves expiry warnings', async () => {
  const r = await run('demo.apk', { now: new Date('2000-01-01T00:00:00Z') });
  assert.ok(!r.warnings.some((w) => /certificate/.test(w.message)));
});

test('rejects files that are not app builds', async () => {
  await assert.rejects(run('not-an-app.zip'), /not an \.ipa, \.apk or \.aab/);
  await assert.rejects(run('garbage.bin'), /not a ZIP/);
});

test('text, Markdown and JSON renderers', async () => {
  for (const name of ['demo.apk', 'legacy.apk', 'demo.aab', 'demo.ipa', 'enterprise.ipa']) {
    const r = await run(name);
    const text = renderText(r);
    const md = renderMarkdown(r);
    const json = JSON.parse(toJson(r));
    assert.match(text, /IDENTITY/);
    assert.match(text, /WARNINGS/);
    assert.match(md, /^# /);
    assert.match(md, /## Size/);
    assert.equal(json.iconBytes, undefined);
    assert.equal(json.file.name, name);
    for (const out of [text, md]) assert.doesNotMatch(out, /[\u2013\u2014]/, 'no en or em dashes in output');
  }
});

test('CLI: formats, icon output, exit codes', async () => {
  const { mkdir, rm } = await import('node:fs/promises');
  await mkdir(tmp, { recursive: true });
  const capture = () => {
    const io = { out: '', err: '' };
    io.stdout = { write: (s) => (io.out += s) };
    io.stderr = { write: (s) => (io.err += s) };
    return io;
  };
  let io = capture();
  assert.equal(await main([join(dir, 'demo.ipa'), '--json', '--icon', join(tmp, 'icon.png')], io), 0);
  assert.equal(JSON.parse(io.out).identity.bundleId, 'com.example.demo');
  const icon = new Uint8Array(await readFile(join(tmp, 'icon.png')));
  assert.equal(pngInfo(icon).width, 180);

  io = capture();
  assert.equal(await main([join(dir, 'demo.apk'), '--md', '--out', join(tmp, 'r.md')], io), 0);
  assert.match(await readFile(join(tmp, 'r.md'), 'utf8'), /# Example Demo/);

  io = capture();
  assert.equal(await main([join(dir, 'demo.apk'), '--fail-on', 'high'], io), 2);
  io = capture();
  assert.equal(await main([join(dir, 'demo.aab'), '--fail-on', 'high'], io), 0);
  io = capture();
  assert.equal(await main([join(dir, 'garbage.bin')], io), 65);
  io = capture();
  assert.equal(await main([join(dir, 'nope.apk')], io), 66);
  io = capture();
  assert.equal(await main(['--bogus'], io), 64);
  io = capture();
  assert.equal(await main(['--help'], io), 0);
  assert.match(io.out, /Usage/);
  await rm(tmp, { recursive: true, force: true });
});

test('the parsing core is runtime neutral (no Node built-ins)', async () => {
  const core = join(root, 'src', 'core');
  for (const f of await readdir(core)) {
    const src = await readFile(join(core, f), 'utf8');
    assert.doesNotMatch(src, /from ['"]node:|require\(|\bBuffer\b|\bprocess\./, `${f} must not use Node APIs`);
  }
  assert.ok((await stat(join(root, 'web', 'index.html'))).isFile());
});

test('blobSource (the browser path) gives the same report as a byte buffer', async () => {
  const { blobSource } = await import('../src/core/index.js');
  const u8 = new Uint8Array(await readFile(join(dir, 'demo.ipa')));
  const now = new Date();
  const a = await inspect(blobSource(new Blob([u8])), { fileName: 'demo.ipa', now });
  const b = await inspect(bytesSource(u8), { fileName: 'demo.ipa', now });
  assert.equal(toJson(a), toJson(b));
});
