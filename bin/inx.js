#!/usr/bin/env node
/**
 * INX CLI — install globally: npm install -g inx-crypto
 * Usage: inx encode -k <key> "secret message"
 */

const fs = require('fs');
const path = require('path');
const {
  secureInxEncodeString,
  secureInxDecodeString,
  secureInxEncodeJSON,
  secureInxDecodeJSON,
  generateSessionKey,
} = require('../lib/inx');

const VERSION = require('../package.json').version;

function usage() {
  console.log(`
INX v${VERSION} — layered encryption CLI (AES-256-GCM + Incape + Inlock)

Install globally:
  npm install -g .

Commands:
  inx keygen              Generate a random session key (save it securely)
  inx encode -k KEY TEXT  Encode plaintext → JSON payload + symbol string
  inx decode -k KEY FILE  Decode .inx.json payload → plaintext
  inx encode-json -k KEY '{"a":1}'   Encode JSON object
  inx decode-json -k KEY FILE        Decode to JSON

Options:
  -k, --key <sessionKey>   Secret passphrase (required)
  -o, --out <file>         Output file (default: stdout for text, <name>.inx.json)
  -f, --file <file>        Input file for decode
  --symbols-only           Print only the symbol string (human-facing ciphertext)
  -q, --quiet              Suppress info messages

Examples:
  inx keygen
  inx encode -k "$(inx keygen)" "Payroll export for March"
  inx encode -k mySecret -o payload.inx.json "Hello team"
  inx decode -k mySecret -f payload.inx.json

Security note:
  Real protection comes from AES-GCM + your secret key. Use a long random key from \`inx keygen\`.
  No system is "unhackable" — protect keys, rotate them, and use TLS for transport.
`);
}

function parseArgs(argv) {
  const args = [...argv];
  const cmd = args.shift() || 'help';
  const opts = { key: null, out: null, file: null, symbolsOnly: false, quiet: false };
  const positional = [];
  while (args.length) {
    const a = args[0];
    if (a === '-k' || a === '--key') { opts.key = args[1]; args.splice(0, 2); continue; }
    if (a === '-o' || a === '--out') { opts.out = args[1]; args.splice(0, 2); continue; }
    if (a === '-f' || a === '--file') { opts.file = args[1]; args.splice(0, 2); continue; }
    if (a === '--symbols-only') { opts.symbolsOnly = true; args.shift(); continue; }
    if (a === '-q' || a === '--quiet') { opts.quiet = true; args.shift(); continue; }
    if (a === '-h' || a === '--help') { opts.help = true; args.shift(); continue; }
    if (a.startsWith('-')) { console.error(`Unknown option: ${a}`); process.exit(2); }
    positional.push(args.shift());
  }
  return { cmd, opts, positional };
}

function readInputText(positional, file) {
  if (file) return fs.readFileSync(file, 'utf8');
  if (positional.length) return positional.join(' ');
  return fs.readFileSync(0, 'utf8');
}

async function main() {
  const { cmd, opts, positional } = parseArgs(process.argv.slice(2));

  if (opts.help || cmd === 'help' || cmd === '--help') {
    usage();
    process.exit(0);
  }

  if (cmd === 'keygen') {
    console.log(generateSessionKey());
    return;
  }

  if (!opts.key && cmd !== 'version') {
    console.error('Error: -k / --key is required');
    process.exit(2);
  }

  const encodeOpts = { sessionKey: opts.key, verbose: !opts.quiet };

  if (cmd === 'version' || cmd === '-v') {
    console.log(VERSION);
    return;
  }

  if (cmd === 'encode') {
    const text = readInputText(positional, opts.file);
    const payload = await secureInxEncodeString(text, encodeOpts);
    const symbolLine = payload.symbols.join('');
    const json = JSON.stringify(payload, null, 2);
    if (opts.symbolsOnly) {
      process.stdout.write(symbolLine + '\n');
      return;
    }
    const outPath = opts.out || (opts.file ? opts.file.replace(/\.[^.]+$/, '') + '.inx.json' : 'payload.inx.json');
    fs.writeFileSync(outPath, json, 'utf8');
    if (!opts.quiet) {
      console.error(`[INX] Wrote ${outPath} (${payload.symbols.length} symbols)`);
      console.error('[INX] Symbol preview (first 120 chars):');
      console.error(symbolLine.slice(0, 120) + (symbolLine.length > 120 ? '…' : ''));
    }
    return;
  }

  if (cmd === 'encode-json') {
    const raw = readInputText(positional, opts.file);
    const obj = JSON.parse(raw);
    const payload = await secureInxEncodeJSON(obj, encodeOpts);
    const outPath = opts.out || 'payload.inx.json';
    fs.writeFileSync(outPath, JSON.stringify(payload, null, 2), 'utf8');
    if (!opts.quiet) console.error(`[INX] Wrote ${outPath}`);
    return;
  }

  if (cmd === 'decode' || cmd === 'decode-json') {
    const inFile = opts.file || positional[0];
    if (!inFile) {
      console.error('Error: provide -f FILE or a file path');
      process.exit(2);
    }
    const payload = JSON.parse(fs.readFileSync(path.resolve(inFile), 'utf8'));
    if (cmd === 'decode-json') {
      const obj = await secureInxDecodeJSON(payload, encodeOpts);
      console.log(JSON.stringify(obj, null, 2));
    } else {
      const text = await secureInxDecodeString(payload, encodeOpts);
      if (opts.out) fs.writeFileSync(opts.out, text, 'utf8');
      else process.stdout.write(text + (text.endsWith('\n') ? '' : '\n'));
    }
    return;
  }

  console.error(`Unknown command: ${cmd}`);
  usage();
  process.exit(2);
}

main().catch(err => {
  console.error('INX error:', err.message);
  process.exit(1);
});
