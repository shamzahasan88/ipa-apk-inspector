# ipa-apk-inspector

Inspect a mobile build file (`.ipa`, `.apk` or `.aab`) fully offline and get a clear report: identity, icon,
permissions, signing, provisioning profile, entitlements, size breakdown and warnings.

- Runs as a command line tool (Node 22) or as a static web page where **your file never leaves your browser**.
- Zero dependencies. Pure JavaScript parsers for ZIP, Android binary XML, `resources.arsc`, the aapt2
  protocol buffer formats inside App Bundles, binary and XML property lists, PKCS#7 / CMS, X.509 and Mach-O.
- No Android SDK, no `aapt2`, no Xcode, no network access.

Want to share a build by install link or QR? See AppForShare (https://appforshare.io).

## Install

Requires Node.js 22 or newer.

```sh
# Run once, straight from GitHub
npx github:shamzahasan88/ipa-apk-inspector app-release.apk

# Or install the command globally
npm install -g github:shamzahasan88/ipa-apk-inspector
ipa-apk-inspector MyApp.ipa
```

From a clone:

```sh
git clone https://github.com/shamzahasan88/ipa-apk-inspector.git
cd ipa-apk-inspector
node bin/ipa-apk-inspector.js path/to/app.aab
```

## Usage

```
ipa-apk-inspector <file> [options]

  --json               Print the report as JSON
  --md                 Print the report as Markdown
  --icon <out.png>     Save the app icon (PNG; WebP or JPEG icons keep their own extension)
  --out <file>         Write the report to a file instead of standard output
  --fail-on <level>    Exit with code 2 when a warning of this level or higher exists (high, medium, low)
  -v, --version        Print the version
  -h, --help           Print this help
```

Examples:

```sh
ipa-apk-inspector app-release.apk                       # text report
ipa-apk-inspector MyApp.ipa --md --out report.md        # Markdown, for a pull request or a ticket
ipa-apk-inspector app.aab --json | jq .identity          # JSON, for scripts
ipa-apk-inspector MyApp.ipa --icon icon.png             # extract the icon
ipa-apk-inspector app-release.apk --fail-on high        # fail a CI step on serious problems
```

Exit codes: `0` success, `2` warnings at or above `--fail-on`, `64` bad arguments, `65` the file is not a
readable app build, `66` the file cannot be opened, `70` unexpected error.

## In the browser

The `web/` folder is a static page (one HTML file, one ES module, one stylesheet, no build step) that runs the
same parsing core as the CLI. Drop a build on it and the report appears, with buttons to download the JSON,
the Markdown and the icon.

Your file never leaves your browser. It is read in place with `Blob.slice`, and the page ships a Content
Security Policy with `connect-src 'none'`, so the browser itself blocks any attempt to send data anywhere.

To publish it on GitHub Pages: Settings, Pages, "Deploy from a branch", branch `main`, folder `/ (root)`.
The page is then served at `https://<user>.github.io/ipa-apk-inspector/web/`. The page imports `../src/core/`,
which is why the whole repository root is published rather than only `web/`. A `.nojekyll` file is
included so the files are served as they are.

To preview it locally (browsers do not load ES modules from `file://` URLs):

```sh
node scripts/serve.mjs 8080
# then open http://127.0.0.1:8080/web/
```

It needs a browser with `DecompressionStream` support for `deflate-raw`: current Chrome, Edge, Firefox and
Safari (16.4 or newer).

## Example output

A synthetic Android app, `com.example.demo` (from the test fixtures):

```
Example Demo  Android app (.apk)  demo.apk

IDENTITY
  App name    Example Demo
  Package     com.example.demo
  Version     1.4.2 (42)
  Min SDK     24
  Target SDK  34
  ABIs        arm64-v8a, armeabi-v7a
  Format      apk, 55.0 KB
  Frameworks  Flutter

ICON
  File   res/mipmap-xxxhdpi-v4/ic_launcher.png
  Image  png, 192x192, xxxhdpi

PERMISSIONS (5, 3 DANGEROUS)
  android.permission.ACCESS_FINE_LOCATION  [dangerous]
  android.permission.CAMERA  [dangerous]
  android.permission.READ_EXTERNAL_STORAGE  [dangerous]  (up to API 32)
  android.permission.SYSTEM_ALERT_WINDOW  [special access]
  android.permission.INTERNET

SECURITY FLAGS
  debuggable             yes
  allowBackup            yes (default)
  usesCleartextTraffic   yes
  networkSecurityConfig  none

EXPORTED COMPONENTS WITHOUT A PERMISSION (3)
  activity com.example.demo.MainActivity  (launcher, expected)
  activity com.example.demo.DeepLinkActivity  (exported by its intent filter)
  service com.example.demo.SyncService
  All components: 3 activity, 1 service, 1 receiver, 1 provider.

SIGNING
  Schemes  v1, v2, v3
  Subject  CN=Example Demo, O=Example Inc, C=US
  Issuer   self signed
  Valid    2025-12-03 to 2026-12-23
  SHA-256  2E:B0:B5:2F:B7:03:A3:EB:07:A3:B2:7E:77:31:7F:AB:87:0D:CA:93:9F:BF:FC:44:02:37:06:8C:E0:6C:B9:7E

SIZE
  File          55.0 KB
  Uncompressed  108 KB in 12 files

TOP FOLDERS
  Folder             Files  Uncompressed  Compressed
  res/                   3       50.2 KB     50.1 KB
  lib/                   2       48.8 KB        84 B
  (top level files)      3        8.0 KB      2.2 KB
  META-INF/              3         464 B       377 B
  assets/                1           2 B         4 B

LARGEST FILES
  ...

WARNINGS
  [high] The app is debuggable (android:debuggable = true). Release builds must not be; Google Play rejects them.
  [medium] The signing certificate expires on 2026-12-23 (in 19 days).
  [medium] Cleartext (plain HTTP) traffic is allowed for all hosts.
  [medium] 2 exported components with no permission: com.example.demo.DeepLinkActivity, com.example.demo.SyncService.
  [low] targetSdkVersion 34 is below 35, the minimum Google Play accepts for new apps and updates.
```

The iOS version of the same demo adds these sections:

```
PROVISIONING PROFILE
  Type         development
  Name         Example Demo Development
  Team         Example Inc (TEAM123456)
  App ID       com.example.demo
  Created      2025-12-13
  Expires      2026-12-13
  Devices      3
  Certificate  Apple Development: Example Developer (ABCDE12345), expires 2026-11-28

ENTITLEMENTS (FROM THE CODE SIGNATURE)
  application-identifier: TEAM123456.com.example.demo
  get-task-allow: true
  com.apple.developer.healthkit: true

APP TRANSPORT SECURITY
  NSAllowsArbitraryLoads: yes
  Exception legacy.example.com (and subdomains): plain HTTP allowed

URL SCHEMES
  exampledemo

WARNINGS
  [high] The signing certificate "Apple Development: Example Developer (ABCDE12345)" expired on 2026-11-28.
  [medium] The app uses HealthKit but Info.plist has no NSHealthShareUsageDescription or NSHealthUpdateUsageDescription.
  [medium] App Transport Security is off for all connections (NSAllowsArbitraryLoads = true).
  [medium] The provisioning profile expires on 2026-12-13 (in 9 days).
```

## What the report covers

**All builds**
- Identity: app name, bundle ID or package name, version name and code, minimum OS or SDK, target SDK.
- Icon: the best available icon, saved with `--icon`.
- Size: file size, uncompressed size, top folders and the largest files.
- Frameworks recognizable from file names (Flutter, React Native, Unity, .NET, Capacitor, Cordova and others).
- Warnings, sorted by level (high, medium, low), and notes about anything that could not be read.

**Android (.apk and .aab)**
- Permissions, with runtime ("dangerous") and special access permissions flagged.
- Exported activities, services, receivers and providers that have no permission, including those exported
  only through an intent filter. The launcher activity is listed but not warned about.
- `debuggable`, `allowBackup`, `usesCleartextTraffic` (explicit or the default for the target SDK) and the
  network security config: base cleartext setting, cleartext domains and trust of user installed CAs.
- ABIs from `lib/`, and the modules of an App Bundle.
- Signing schemes: v1 from `META-INF`, v2, v3 and v3.1 from the APK Signing Block. Certificate subject,
  issuer, validity and SHA-256 fingerprint. Debug certificates are flagged.

**iOS (.ipa)**
- Provisioning profile type (development, ad hoc, enterprise, app store), name, team, App ID, creation and
  expiry dates, provisioned device count and the signing certificates it allows.
- Entitlements, read from the executable's code signature when present, otherwise from the profile.
- App Transport Security settings and exception domains, URL schemes, usage description keys, background
  modes, app extensions, embedded frameworks and CPU architectures.
- Missing usage descriptions for requested capabilities: background location, background Bluetooth,
  HealthKit, HomeKit, Siri, NFC and local network (Bonjour). Empty purpose strings are flagged too.

## How it works

Every build format is a ZIP archive. The reader loads only the central directory, then reads and inflates
single entries on demand, so a 2 GB IPA is never loaded whole. Inflation uses the standard
`DecompressionStream`, available in Node 22 and in browsers.

- **APK**: `AndroidManifest.xml` is Android binary XML (a string pool plus element chunks). Values that are
  references, such as `@string/app_name` or `@mipmap/ic_launcher`, are resolved through `resources.arsc`,
  picking the default language and the densest bitmap. Attribute names stripped by obfuscators are
  recovered from the resource ID map.
- **AAB**: the manifest and other XML files are aapt2 `XmlNode` protocol buffers and the resource table is
  `resources.pb`. A small protocol buffer reader decodes just the fields the report uses.
- **Signing**: the APK Signing Block sits just before the ZIP central directory, marked by
  `APK Sig Block 42`. Its v2 and v3 entries hold the signer certificates. v1 signatures are PKCS#7 files in
  `META-INF`. Certificates are decoded by a minimal ASN.1 reader; fingerprints use WebCrypto.
- **IPA**: `Info.plist` may be binary (`bplist00`) or XML. `embedded.mobileprovision` is a CMS SignedData
  envelope whose content is an XML plist. Entitlements come from the code signature blob inside the
  Mach-O executable.
- **Icons**: Xcode stores PNGs in Apple's "CgBI" variant (BGRA, premultiplied alpha, no zlib header).
  These are converted back to standard PNG so any viewer can open them.

The parsing core in `src/core/` uses only `Uint8Array`, `DataView`, `TextDecoder`, `DecompressionStream`
and WebCrypto, so the same code runs in Node and in the browser. Node specific code (file access, the CLI)
lives in `src/node/`.

Signatures are not verified. The tool describes a build; it does not vouch for it. Use `apksigner verify`
or `codesign --verify` when you need cryptographic verification.

## Limits

- **Icons drawn as vectors are not rendered.** When an Android adaptive icon has a bitmap foreground, that
  layer is extracted without its background; when it is all vector drawables, no icon is extracted and the
  report says so.
- **iOS icons stored only in `Assets.car`** (the compiled asset catalog) are not extracted. Most apps also
  ship `AppIcon60x60@2x.png` style files next to `Info.plist`, which are used when present.
- WebP and JPEG Android icons are saved in their own format, not converted to PNG.
- Interlaced or 16-bit crushed PNGs are not converted (Xcode does not produce them in practice).
- `.apks`, `.xapk` and split APK sets are not read directly; inspect the base APK inside them.
- macOS apps, encrypted ZIP entries and ZIP compression methods other than stored and deflate are not supported.
- Usage description checks cover capabilities visible in `Info.plist` and the entitlements. A camera or
  photo library API called from code without a purpose string is not detected.
- The Google Play target SDK rule (`targetSdkVersion` 35 or higher) is the requirement in force since
  August 2025 and will need updating when Google raises it.

## Development

```sh
npm test            # builds the fixtures, then runs the tests
npm run fixtures    # only rebuild the fixtures into test/fixtures/
npm run serve       # local web preview
```

The test fixtures are generated by `scripts/make-fixtures.mjs`. Every file is built programmatically by the
encoders in `test/helpers/encoders.js`: tiny ZIPs, binary XML, resource tables, protocol buffers,
property lists, self signed throwaway certificates, a Mach-O stub and crushed PNGs. No real app builds are
committed or needed.

## License

MIT. See [LICENSE](LICENSE).
