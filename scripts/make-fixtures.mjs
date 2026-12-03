#!/usr/bin/env node
// Builds small synthetic app files into test/fixtures/. Every byte is generated here: no real builds,
// no real certificates, no real customer data. Dates are relative to now so expiry warnings stay stable.

import { mkdir, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { apkSigningBlock, arsc, axml, binaryPlist, certificate, machO, png, protoResourceTable, protoXml, signedData, xmlPlist, zip } from '../test/helpers/encoders.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const out = join(root, 'test', 'fixtures');
const DAY = 86400000;
const now = Date.now();
const days = (n) => new Date(now + n * DAY);

const MIPMAP = 1;
const STRING = 2;
const XML = 3;
const ic_launcher = 0x7f010000;
const ic_launcher_foreground = 0x7f010001;
const app_name = 0x7f020000;
const nsc = 0x7f030000;

const intentFilter = (action, ...categories) => ({ tag: 'intent-filter', attrs: {}, children: [{ tag: 'action', attrs: { name: action } }, ...categories.map((c) => ({ tag: 'category', attrs: { name: c } }))] });

/** com.example.demo: debuggable, cleartext, an open service, near-expiry v1+v2+v3 certificate. */
function demoApk() {
  const manifest = {
    tag: 'manifest',
    attrs: { versionCode: 42, versionName: '1.4.2', package: 'com.example.demo' },
    children: [
      { tag: 'uses-sdk', attrs: { minSdkVersion: 24, targetSdkVersion: 34 } },
      { tag: 'uses-permission', attrs: { name: 'android.permission.INTERNET' } },
      { tag: 'uses-permission', attrs: { name: 'android.permission.CAMERA' } },
      { tag: 'uses-permission', attrs: { name: 'android.permission.ACCESS_FINE_LOCATION' } },
      { tag: 'uses-permission', attrs: { name: 'android.permission.SYSTEM_ALERT_WINDOW' } },
      { tag: 'uses-permission', attrs: { name: 'android.permission.READ_EXTERNAL_STORAGE', maxSdkVersion: 32 } },
      {
        tag: 'application',
        attrs: { label: { ref: app_name }, icon: { ref: ic_launcher }, debuggable: true, usesCleartextTraffic: true },
        children: [
          { tag: 'activity', attrs: { name: '.MainActivity', exported: true }, children: [intentFilter('android.intent.action.MAIN', 'android.intent.category.LAUNCHER')] },
          { tag: 'activity', attrs: { name: '.DeepLinkActivity' }, children: [intentFilter('android.intent.action.VIEW', 'android.intent.category.BROWSABLE')] },
          { tag: 'activity', attrs: { name: '.SettingsActivity', exported: false } },
          { tag: 'service', attrs: { name: 'com.example.demo.SyncService', exported: true } },
          { tag: 'receiver', attrs: { name: '.BootReceiver', exported: true, permission: 'android.permission.RECEIVE_BOOT_COMPLETED' } },
          { tag: 'provider', attrs: { name: '.DataProvider', exported: false } },
        ],
      },
    ],
  };
  const resources = arsc([
    {
      id: MIPMAP,
      name: 'mipmap',
      entries: [
        {
          name: 'ic_launcher',
          values: [
            { density: 160, value: 'res/mipmap-mdpi-v4/ic_launcher.png' },
            { density: 640, value: 'res/mipmap-xxxhdpi-v4/ic_launcher.png' },
            { density: 0xfffe, value: 'res/mipmap-anydpi-v26/ic_launcher.xml' },
          ],
        },
      ],
    },
    { id: STRING, name: 'string', entries: [{ name: 'app_name', values: [{ value: 'Example Demo' }, { language: 'fr', value: 'Demo Exemple' }] }] },
  ]);
  const cert = certificate({ subject: { CN: 'Example Demo', O: 'Example Inc', C: 'US' }, notBefore: days(-365), notAfter: days(20) });
  const file = zip(
    [
      { name: 'AndroidManifest.xml', data: axml(manifest, { utf8: true }) },
      { name: 'classes.dex', data: Buffer.from('dex\n035\0' + 'x'.repeat(4000)) },
      { name: 'resources.arsc', data: resources, store: true },
      { name: 'res/mipmap-mdpi-v4/ic_launcher.png', data: png(48, 48), store: true },
      { name: 'res/mipmap-xxxhdpi-v4/ic_launcher.png', data: png(192, 192), store: true },
      { name: 'res/mipmap-anydpi-v26/ic_launcher.xml', data: axml({ tag: 'adaptive-icon', attrs: {}, children: [{ tag: 'background', attrs: { drawable: { ref: 0x7f040000 } } }] }) },
      { name: 'lib/arm64-v8a/libflutter.so', data: Buffer.alloc(30000, 1) },
      { name: 'lib/armeabi-v7a/libflutter.so', data: Buffer.alloc(20000, 2) },
      { name: 'assets/flutter_assets/AssetManifest.json', data: Buffer.from('{}') },
      { name: 'META-INF/MANIFEST.MF', data: Buffer.from('Manifest-Version: 1.0\r\n') },
      { name: 'META-INF/CERT.SF', data: Buffer.from('Signature-Version: 1.0\r\n') },
      { name: 'META-INF/CERT.RSA', data: signedData([cert.der]) },
    ],
    { beforeCentralDirectory: apkSigningBlock(cert.der, { schemes: ['v2', 'v3'] }) },
  );
  return { file, cert };
}

/** Obfuscated manifest names, debug certificate, v1 only, network security config, adaptive icon. */
function legacyApk() {
  const manifest = {
    tag: 'manifest',
    attrs: { versionCode: 7, versionName: '0.9', package: 'com.example.legacy' },
    children: [
      { tag: 'uses-sdk', attrs: { minSdkVersion: 21, targetSdkVersion: 30 } },
      { tag: 'uses-permission', attrs: { name: 'android.permission.READ_CONTACTS' } },
      {
        tag: 'application',
        attrs: { label: 'Legacy Demo', icon: { ref: ic_launcher }, allowBackup: false, networkSecurityConfig: { ref: nsc } },
        children: [{ tag: 'activity', attrs: { name: 'com.example.legacy.Main', exported: true }, children: [intentFilter('android.intent.action.MAIN', 'android.intent.category.LAUNCHER')] }],
      },
    ],
  };
  const resources = arsc([
    {
      id: MIPMAP,
      name: 'mipmap',
      entries: [
        { name: 'ic_launcher', values: [{ density: 0xfffe, value: 'res/a1.xml' }] },
        { name: 'ic_launcher_foreground', values: [{ density: 480, value: 'res/b2.png' }] },
      ],
    },
    { id: STRING, name: 'string', entries: [{ name: 'app_name', values: [{ value: 'unused' }] }] },
    { id: XML, name: 'xml', entries: [{ name: 'network_security_config', values: [{ value: 'res/c3.xml' }] }] },
  ]);
  const nscXml = {
    tag: 'network-security-config',
    attrs: {},
    children: [
      { tag: 'base-config', attrs: { cleartextTrafficPermitted: false } },
      { tag: 'domain-config', attrs: { cleartextTrafficPermitted: true }, children: [{ tag: 'domain', attrs: { includeSubdomains: true }, text: 'legacy.example.com' }] },
    ],
  };
  const cert = certificate({ subject: { CN: 'Android Debug', O: 'Android', C: 'US' }, notBefore: days(-30), notAfter: days(-1) });
  const file = zip([
    { name: 'AndroidManifest.xml', data: axml(manifest, { utf8: false, blankNames: true }) },
    { name: 'classes.dex', data: Buffer.from('dex\n035\0') },
    { name: 'resources.arsc', data: resources, store: true },
    { name: 'res/a1.xml', data: axml({ tag: 'adaptive-icon', attrs: {}, children: [{ tag: 'foreground', attrs: { drawable: { ref: ic_launcher_foreground } } }] }) },
    { name: 'res/b2.png', data: png(144, 144), store: true },
    { name: 'res/c3.xml', data: axml(nscXml) },
    { name: 'META-INF/CERT.RSA', data: signedData([cert.der]) },
  ]);
  return { file, cert };
}

/** Android App Bundle with a protocol buffer manifest and resources.pb. */
function demoAab() {
  const manifest = {
    tag: 'manifest',
    attrs: { versionCode: 43, versionName: '1.5.0', package: 'com.example.demo', compileSdkVersion: 35 },
    children: [
      { tag: 'uses-sdk', attrs: { minSdkVersion: 26, targetSdkVersion: 35 } },
      { tag: 'uses-permission', attrs: { name: 'android.permission.POST_NOTIFICATIONS' } },
      {
        tag: 'application',
        attrs: { label: { ref: app_name, name: 'string/app_name' }, icon: { ref: ic_launcher, name: 'mipmap/ic_launcher' }, allowBackup: false, usesCleartextTraffic: false },
        children: [
          { tag: 'activity', attrs: { name: '.MainActivity', exported: true }, children: [intentFilter('android.intent.action.MAIN', 'android.intent.category.LAUNCHER')] },
          { tag: 'receiver', attrs: { name: '.PushReceiver', exported: true } },
        ],
      },
    ],
  };
  const table = protoResourceTable([
    { id: MIPMAP, name: 'mipmap', entries: [{ name: 'ic_launcher', values: [{ density: 320, value: { file: 'res/mipmap-xhdpi-v4/ic_launcher.png' } }, { density: 480, value: { file: 'res/mipmap-xxhdpi-v4/ic_launcher.png' } }] }] },
    { id: STRING, name: 'string', entries: [{ name: 'app_name', values: [{ value: 'Example Demo' }, { language: 'de', value: 'Beispiel' }] }] },
  ]);
  const cert = certificate({ subject: { CN: 'Example Upload Key', O: 'Example Inc' }, notBefore: days(-10), notAfter: days(9000) });
  const file = zip([
    { name: 'BundleConfig.pb', data: Buffer.from([0x0a, 0x00]) },
    { name: 'base/manifest/AndroidManifest.xml', data: protoXml(manifest) },
    { name: 'base/resources.pb', data: table },
    { name: 'base/res/mipmap-xhdpi-v4/ic_launcher.png', data: png(96, 96), store: true },
    { name: 'base/res/mipmap-xxhdpi-v4/ic_launcher.png', data: png(144, 144), store: true },
    { name: 'base/dex/classes.dex', data: Buffer.from('dex\n035\0' + 'y'.repeat(9000)) },
    { name: 'base/lib/arm64-v8a/libreactnativejni.so', data: Buffer.alloc(12000, 3) },
    { name: 'base/lib/x86_64/libreactnativejni.so', data: Buffer.alloc(12000, 4) },
    { name: 'base/assets/index.android.bundle', data: Buffer.from('var x=1;') },
    { name: 'META-INF/UPLOAD.RSA', data: signedData([cert.der]) },
  ]);
  return { file, cert };
}

/** Development-signed iPhone app with a crushed icon, ATS off and a missing purpose string. */
function demoIpa() {
  const app = 'Payload/Demo.app/';
  const cert = certificate({ subject: { CN: 'Apple Development: Example Developer (ABCDE12345)', OU: 'TEAM123456', O: 'Example Inc' }, notBefore: days(-400), notAfter: days(-5) });
  const entitlements = {
    'application-identifier': 'TEAM123456.com.example.demo',
    'com.apple.developer.team-identifier': 'TEAM123456',
    'get-task-allow': true,
    'aps-environment': 'development',
    'com.apple.developer.healthkit': true,
    'keychain-access-groups': ['TEAM123456.*'],
  };
  const profile = {
    AppIDName: 'Example Demo',
    ApplicationIdentifierPrefix: ['TEAM123456'],
    CreationDate: days(-355),
    Platform: ['iOS'],
    DeveloperCertificates: [new Uint8Array(cert.der)],
    Entitlements: entitlements,
    ExpirationDate: days(10),
    Name: 'Example Demo Development',
    ProvisionedDevices: ['00008110-000A11112222801E', '00008120-000B33334444802E', '00008030-000C55556666803E'],
    TeamIdentifier: ['TEAM123456'],
    TeamName: 'Example Inc',
    TimeToLive: 365,
    UUID: '11111111-2222-3333-4444-555555555555',
    Version: 1,
  };
  const info = {
    CFBundleDisplayName: 'Example Demo',
    CFBundleName: 'Demo',
    CFBundleIdentifier: 'com.example.demo',
    CFBundleShortVersionString: '1.4.2',
    CFBundleVersion: '42',
    CFBundleExecutable: 'Demo',
    MinimumOSVersion: '15.0',
    UIDeviceFamily: [1, 2],
    DTSDKName: 'iphoneos18.0',
    DTXcode: '1600',
    CFBundleIcons: { CFBundlePrimaryIcon: { CFBundleIconFiles: ['AppIcon60x60'], CFBundleIconName: 'AppIcon' } },
    CFBundleURLTypes: [{ CFBundleURLName: 'com.example.demo', CFBundleURLSchemes: ['exampledemo', 'fb1234567890'] }],
    UIBackgroundModes: ['location', 'bluetooth-central', 'remote-notification'],
    NSLocationWhenInUseUsageDescription: 'Shows stores near you.',
    NSCameraUsageDescription: '',
    NSAppTransportSecurity: { NSAllowsArbitraryLoads: true, NSExceptionDomains: { 'legacy.example.com': { NSExceptionAllowsInsecureHTTPLoads: true, NSIncludesSubdomains: true } } },
  };
  const file = zip([
    { name: `${app}Info.plist`, data: binaryPlist(info) },
    { name: `${app}Demo`, data: machO(xmlPlist(entitlements)) },
    { name: `${app}embedded.mobileprovision`, data: signedData([cert.der], xmlPlist(profile)) },
    { name: `${app}AppIcon60x60@2x.png`, data: png(120, 120, undefined, { crushed: true }), store: true },
    { name: `${app}AppIcon60x60@3x.png`, data: png(180, 180, undefined, { crushed: true }), store: true },
    { name: `${app}Assets.car`, data: Buffer.alloc(50000, 5) },
    { name: `${app}_CodeSignature/CodeResources`, data: xmlPlist({ files: {} }) },
    { name: `${app}Frameworks/Flutter.framework/Flutter`, data: Buffer.alloc(80000, 6) },
    { name: `${app}Frameworks/Flutter.framework/Info.plist`, data: xmlPlist({ CFBundleIdentifier: 'io.flutter.flutter' }) },
    { name: `${app}PlugIns/Widget.appex/Info.plist`, data: binaryPlist({ CFBundleIdentifier: 'com.example.demo.widget', NSExtension: { NSExtensionPointIdentifier: 'com.apple.widgetkit-extension' } }) },
    { name: `${app}PlugIns/Widget.appex/Widget`, data: Buffer.alloc(9000, 7) },
  ]);
  return { file, cert, profile };
}

/** Enterprise profile, XML Info.plist, icon only in Assets.car, no executable. */
function enterpriseIpa() {
  const app = 'Payload/Field.app/';
  const cert = certificate({ subject: { CN: 'iPhone Distribution: Example Inc', OU: 'ENT9876543' }, notBefore: days(-10), notAfter: days(700) });
  const profile = {
    Name: 'Example Field In House',
    TeamName: 'Example Inc',
    TeamIdentifier: ['ENT9876543'],
    ProvisionsAllDevices: true,
    CreationDate: days(-10),
    ExpirationDate: days(355),
    DeveloperCertificates: [new Uint8Array(cert.der)],
    Entitlements: { 'application-identifier': 'ENT9876543.com.example.field', 'get-task-allow': false },
  };
  const info = {
    CFBundleName: 'Field',
    CFBundleIdentifier: 'com.example.field',
    CFBundleShortVersionString: '3.0',
    CFBundleVersion: '300',
    CFBundleExecutable: 'Field',
    MinimumOSVersion: '16.0',
    UIDeviceFamily: [1],
    CFBundleIcons: { CFBundlePrimaryIcon: { CFBundleIconName: 'AppIcon' } },
    NSBonjourServices: ['_example._tcp'],
  };
  return zip([
    { name: `${app}Info.plist`, data: xmlPlist(info) },
    { name: `${app}embedded.mobileprovision`, data: signedData([cert.der], xmlPlist(profile)) },
    { name: `${app}Assets.car`, data: Buffer.alloc(2000, 8) },
    { name: `${app}_CodeSignature/CodeResources`, data: xmlPlist({}) },
  ]);
}

export async function makeFixtures(dir = out) {
  await mkdir(dir, { recursive: true });
  const demo = demoApk();
  const legacy = legacyApk();
  const aab = demoAab();
  const ipa = demoIpa();
  const files = {
    'demo.apk': demo.file,
    'legacy.apk': legacy.file,
    'demo.aab': aab.file,
    'demo.ipa': ipa.file,
    'enterprise.ipa': enterpriseIpa(),
    'not-an-app.zip': zip([{ name: 'readme.txt', data: Buffer.from('hello') }]),
    'garbage.bin': Buffer.from('this is not a zip file at all'),
  };
  for (const [name, data] of Object.entries(files)) await writeFile(join(dir, name), data);
  const meta = { generatedAt: new Date(now).toISOString(), certs: { 'demo.apk': demo.cert.sha256, 'legacy.apk': legacy.cert.sha256, 'demo.aab': aab.cert.sha256, 'demo.ipa': ipa.cert.sha256 } };
  await writeFile(join(dir, 'fixtures.json'), JSON.stringify(meta, null, 2));
  return meta;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  await makeFixtures();
  console.log(`Fixtures written to ${out}`);
}
