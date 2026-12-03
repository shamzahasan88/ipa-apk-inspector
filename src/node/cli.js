// Command line interface. Only this file and file-source.js use Node APIs; the parsers live in src/core.

import { writeFile } from 'node:fs/promises';
import { basename, extname } from 'node:path';
import { InspectError, VERSION, inspect, renderMarkdown, renderText, toJson } from '../core/index.js';
import { fileSource } from './file-source.js';

const HELP = `app-inspector ${VERSION}
Inspect an .ipa, .apk or .aab offline and print a report.

Usage:
  app-inspector <file> [options]

Options:
  --json               Print the report as JSON
  --md                 Print the report as Markdown
  --icon <out.png>     Save the app icon (PNG; WebP or JPEG icons keep their own extension)
  --out <file>         Write the report to a file instead of standard output
  --fail-on <level>    Exit with code 2 when a warning of this level or higher exists (high, medium, low)
  -v, --version        Print the version
  -h, --help           Print this help
`;

const LEVELS = { high: 0, medium: 1, low: 2 };

export function parseArgs(argv) {
  const opts = { format: 'text', icon: null, out: null, failOn: null, file: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const value = () => {
      const v = argv[++i];
      if (v === undefined || v.startsWith('--')) throw new InspectError(`${a} needs a value.`);
      return v;
    };
    if (a === '--json') opts.format = 'json';
    else if (a === '--md' || a === '--markdown') opts.format = 'md';
    else if (a === '--icon') opts.icon = value();
    else if (a === '--out' || a === '-o') opts.out = value();
    else if (a === '--fail-on') {
      opts.failOn = value();
      if (!(opts.failOn in LEVELS)) throw new InspectError('--fail-on takes high, medium or low.');
    } else if (a === '-h' || a === '--help') opts.help = true;
    else if (a === '-v' || a === '--version') opts.version = true;
    else if (a.startsWith('-') && a !== '-') throw new InspectError(`Unknown option ${a}. Run app-inspector --help.`);
    else if (!opts.file) opts.file = a;
    else throw new InspectError('Give one file at a time.');
  }
  return opts;
}

export async function main(argv, io = { stdout: process.stdout, stderr: process.stderr }) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (e) {
    io.stderr.write(`${e.message}\n`);
    return 64;
  }
  if (opts.help) return io.stdout.write(HELP), 0;
  if (opts.version) return io.stdout.write(`${VERSION}\n`), 0;
  if (!opts.file) return io.stderr.write(HELP), 64;

  let source;
  try {
    source = await fileSource(opts.file);
  } catch (e) {
    io.stderr.write(`Cannot open ${opts.file}: ${e.code === 'ENOENT' ? 'no such file' : e.message}\n`);
    return 66;
  }
  let report;
  try {
    report = await inspect(source, { fileName: basename(opts.file), icon: !!opts.icon });
  } catch (e) {
    io.stderr.write(e instanceof InspectError ? `${e.message}\n` : `Unexpected error: ${e.stack ?? e}\n`);
    return e instanceof InspectError ? 65 : 70;
  } finally {
    await source.close();
  }

  if (opts.icon) {
    if (report.iconBytes) {
      let path = opts.icon;
      const fmt = report.icon?.format ?? 'png';
      if (fmt !== 'png' && fmt !== 'unknown') path = path.slice(0, path.length - extname(path).length) + (fmt === 'jpeg' ? '.jpg' : `.${fmt}`);
      await writeFile(path, report.iconBytes);
      report.icon.savedTo = path;
      io.stderr.write(`Icon saved to ${path}\n`);
    } else io.stderr.write('No icon was extracted (see Notes in the report).\n');
  }

  const text = opts.format === 'json' ? toJson(report) + '\n' : opts.format === 'md' ? renderMarkdown(report) : renderText(report);
  if (opts.out) await writeFile(opts.out, text);
  else io.stdout.write(text);

  if (opts.failOn && report.warnings.some((w) => LEVELS[w.level] <= LEVELS[opts.failOn])) return 2;
  return 0;
}
