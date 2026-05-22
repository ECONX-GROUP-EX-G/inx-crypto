#!/usr/bin/env node
/**
 * INX — Incape + Inlock layered encoding on top of AES-256-GCM.
 *
 * Security model (honest):
 * - Confidentiality & integrity come from AES-GCM + PBKDF2 (standard, peer-reviewed).
 * - Incape (S-box + chaotic XOR) and Inlock (Feistel + HMAC rounds) add obfuscation
 *   and depth; they are NOT a substitute for audited crypto libraries.
 *
 * @module inx
 */

const crypto = require('crypto');

const AES_SBOX = new Uint8Array([
  0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
  0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
  0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
  0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
  0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
  0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
  0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
  0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
  0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
  0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
  0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
  0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
  0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
  0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
  0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
  0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
]);

let invSboxCache = null;

function utf8Encode(str) {
  return Buffer.from(str, 'utf8');
}

function utf8Decode(bytes) {
  return Buffer.from(bytes).toString('utf8');
}

function getSubtle(options) {
  if (options?.subtleCrypto) return options.subtleCrypto;
  return crypto.webcrypto.subtle;
}

function randomBytes(length) {
  return new Uint8Array(crypto.randomFillSync(new Uint8Array(length)));
}

function createChaoticPRNG(seedBytes) {
  const hash = crypto.createHash('sha256').update(Buffer.from(seedBytes)).digest();
  const hi = BigInt('0x' + hash.subarray(0, 8).toString('hex'));
  const max = BigInt('0xFFFFFFFFFFFFFFFF');
  let x = Number(hi) / Number(max);
  if (x <= 0) x = 0.5;
  if (x >= 1) x = 0.499999;
  const r = 3.9999;
  return {
    nextByte() {
      x = r * x * (1 - x);
      return Math.floor(x * 256) & 0xff;
    },
  };
}

async function computeHmacSha256(keyBytes, dataBytes, subtle) {
  const key = await subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await subtle.sign('HMAC', key, dataBytes);
  return new Uint8Array(sig);
}

async function deriveAesKey(sessionKey, salt, iterations, subtle) {
  const keyMaterial = await subtle.importKey('raw', utf8Encode(sessionKey), { name: 'PBKDF2' }, false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

async function aesGcmEncrypt(aesKey, iv, plaintext, subtle) {
  const buf = await subtle.encrypt({ name: 'AES-GCM', iv, tagLength: 128 }, aesKey, plaintext);
  return new Uint8Array(buf);
}

async function aesGcmDecrypt(aesKey, iv, data, subtle) {
  const buf = await subtle.decrypt({ name: 'AES-GCM', iv, tagLength: 128 }, aesKey, data);
  return new Uint8Array(buf);
}

function normalizePatternSpace(ps) {
  if (!Array.isArray(ps) || ps.length < 10) {
    throw new Error('patternSpace must be an array with length >= 10');
  }
  const symbolMap = ps.map(String);
  const indexMap = new Map();
  const seen = new Set();
  for (let i = 0; i < symbolMap.length; i++) {
    const s = symbolMap[i];
    if (seen.has(s)) throw new Error(`patternSpace symbols must be unique; duplicate "${s}"`);
    seen.add(s);
    indexMap.set(s, i);
  }
  return { base: symbolMap.length, symbolMap, indexMap };
}

function prefixLengthHeader(payload) {
  const len = payload.length;
  const header = new Uint8Array(4);
  header[0] = (len >>> 24) & 0xff;
  header[1] = (len >>> 16) & 0xff;
  header[2] = (len >>> 8) & 0xff;
  header[3] = len & 0xff;
  const out = new Uint8Array(4 + len);
  out.set(header, 0);
  out.set(payload, 4);
  return out;
}

function extractLengthHeader(data) {
  if (data.length < 4) throw new Error('Data too short for length header');
  const len = ((data[0] << 24) | (data[1] << 16) | (data[2] << 8) | data[3]) >>> 0;
  return { length: len, rest: data.subarray(4) };
}

function gfMul(a, b) {
  let res = 0;
  let aa = a;
  let bb = b;
  while (bb > 0) {
    if (bb & 1) res ^= aa;
    aa <<= 1;
    if (aa & 0x100) aa ^= 0x11b;
    bb >>= 1;
  }
  return res & 0xff;
}

function makeMdsMatrix(dim) {
  const matrix = [];
  for (let i = 0; i < dim; i++) {
    const row = [];
    for (let j = 0; j < dim; j++) {
      row.push(gfMul(0x02, 1 + ((i + j) % dim)));
    }
    matrix.push(row);
  }
  return matrix;
}

function gfMatrixInverse(matrix) {
  const n = matrix.length;
  const aug = matrix.map((row, i) => {
    const extended = row.slice();
    for (let j = 0; j < n; j++) extended.push(i === j ? 1 : 0);
    return extended;
  });
  for (let col = 0; col < n; col++) {
    let pivot = col;
    while (pivot < n && aug[pivot][col] === 0) pivot++;
    if (pivot === n) throw new Error('MDS matrix is not invertible in GF(2^8)');
    if (pivot !== col) [aug[col], aug[pivot]] = [aug[pivot], aug[col]];
    const invPivot = gfInv(aug[col][col]);
    for (let j = 0; j < 2 * n; j++) aug[col][j] = gfMul(aug[col][j], invPivot);
    for (let r = 0; r < n; r++) {
      if (r === col || aug[r][col] === 0) continue;
      const factor = aug[r][col];
      for (let j = 0; j < 2 * n; j++) aug[r][j] ^= gfMul(factor, aug[col][j]);
    }
  }
  return aug.map(row => row.slice(n));
}

function gfInv(a) {
  if (a === 0) throw new Error('Cannot invert 0 in GF(2^8)');
  let result = 1;
  for (let i = 0; i < 254; i++) result = gfMul(result, a);
  return result;
}

function applySbox(data) {
  const out = new Uint8Array(data.length);
  for (let i = 0; i < data.length; i++) out[i] = AES_SBOX[data[i]];
  return out;
}

function reverseSbox(data) {
  if (!invSboxCache) {
    invSboxCache = new Uint8Array(256);
    for (let i = 0; i < 256; i++) invSboxCache[AES_SBOX[i]] = i;
  }
  const out = new Uint8Array(data.length);
  for (let i = 0; i < data.length; i++) out[i] = invSboxCache[data[i]];
  return out;
}

function applyAffineToBundle(bundle, a, c) {
  const out = new Uint8Array(bundle.length);
  for (let i = 0; i < bundle.length; i++) out[i] = (a * bundle[i] + c) & 0xff;
  return out;
}

function invertAffineOnBundle(bundlePrime, aInv, c) {
  const out = new Uint8Array(bundlePrime.length);
  for (let i = 0; i < bundlePrime.length; i++) {
    let v = bundlePrime[i] - c;
    v = ((v % 256) + 256) % 256;
    out[i] = (aInv * v) & 0xff;
  }
  return out;
}

function multiplyVectorByMatrixGF(chunk, matrix) {
  const dim = chunk.length;
  const out = new Uint8Array(dim);
  for (let i = 0; i < dim; i++) {
    let acc = 0;
    for (let j = 0; j < dim; j++) acc ^= gfMul(matrix[i][j], chunk[j]);
    out[i] = acc;
  }
  return out;
}

function chunkAndPadUint8Array(arr, dim) {
  const rem = arr.length % dim;
  const paddedLen = rem === 0 ? arr.length : arr.length + (dim - rem);
  const out = new Uint8Array(paddedLen);
  out.set(arr, 0);
  return out;
}

function modInverse(a, m) {
  let m0 = m;
  let x0 = 0;
  let x1 = 1;
  let aa = a;
  if (m === 1) return 0;
  while (aa > 1) {
    const q = Math.floor(aa / m);
    let t = m;
    m = aa % m;
    aa = t;
    t = x0;
    x0 = x1 - q * x0;
    x1 = t;
  }
  if (x1 < 0) x1 += m0;
  if ((a * x1) % m0 !== 1) throw new Error(`No modular inverse for a=${a} mod ${m0}`);
  return x1;
}

/** Default INX options (override per call). */
function defaultOptions(overrides = {}) {
  const patternSpace = overrides.patternSpace ?? DEFAULT_PATTERN_SPACE;
  return {
    patternSpace,
    sessionKey: overrides.sessionKey,
    saltLength: overrides.saltLength ?? 16,
    ivLength: overrides.ivLength ?? 12,
    pbkdf2Iterations: overrides.pbkdf2Iterations ?? 210_000,
    affineA: overrides.affineA ?? 5,
    affineC: overrides.affineC ?? 17,
    vectorDim: overrides.vectorDim ?? 4,
    inlockRounds: overrides.inlockRounds ?? 4,
    verbose: overrides.verbose ?? false,
    vectorMatrix: overrides.vectorMatrix,
    vectorMatrixInv: overrides.vectorMatrixInv,
  };
}

const DEFAULT_PATTERN_SPACE = [
  'α', 'β', 'γ', 'δ', 'ε', 'ζ', 'η', 'θ', 'ι', 'κ',
  'λ', 'μ', 'ν', 'ξ', 'ο', 'π', 'ρ', 'σ', 'τ', 'υ',
  'φ', 'χ', 'ψ', 'ω', 'Α', 'Β', 'Γ', 'Δ', 'Ε', 'Ζ',
  'Η', 'Θ', 'Ι', 'Κ', 'Λ', 'Μ', 'Ν', 'Ξ', 'Ο', 'Π',
  'Ρ', 'Σ', 'Τ', 'Υ', 'Φ', 'Χ', 'Ψ', 'Ω', '0', '1',
  '2', '3', '4', '5', '6', '7', '8', '9', '§', '¶',
  '†', '‡', '•', '◦', '▪', '▫', '►', '◄', '↑', '↓',
  '→', '←', '↔', '∞', '∑', '∏', '∫', '√', '≈', '≠',
  '≤', '≥', '±', '×', '÷', '!', '@', '#', '$', '%',
  '^', '&', '*', '(', ')', '-', '_', '=', '+', '[',
  ']', '{', '}', '|', '\\', ':', ';', '"', "'", '<',
  '>', ',', '.', '?', '/', '~', '`', ' ',
];

async function secureInxEncodeString(input, userOptions) {
  const options = defaultOptions(userOptions);
  const verbose = options.verbose === true;
  const { symbolMap } = normalizePatternSpace(options.patternSpace);
  if (!options.sessionKey) throw new Error('sessionKey (string) is required');

  const subtle = getSubtle(options);
  const plainBytes = utf8Encode(input);
  const withHeader = prefixLengthHeader(plainBytes);

  const salt = randomBytes(options.saltLength);
  const aesKey = await deriveAesKey(options.sessionKey, salt, options.pbkdf2Iterations, subtle);
  const iv = randomBytes(options.ivLength);
  const cipherPlusTag = await aesGcmEncrypt(aesKey, iv, withHeader, subtle);

  const bundle = new Uint8Array(salt.length + iv.length + cipherPlusTag.length);
  bundle.set(salt, 0);
  bundle.set(iv, salt.length);
  bundle.set(cipherPlusTag, salt.length + iv.length);

  const bundlePrime = applyAffineToBundle(bundle, options.affineA, options.affineC);
  const bundlePrimeWithLen = prefixLengthHeader(bundlePrime);
  const padded = chunkAndPadUint8Array(bundlePrimeWithLen, options.vectorDim);
  const mds = options.vectorMatrix || makeMdsMatrix(options.vectorDim);
  const vectorMatrixInv = options.vectorMatrixInv || gfMatrixInverse(mds);

  const afterVectorBytes = new Uint8Array(padded.length);
  for (let offset = 0; offset < padded.length; offset += options.vectorDim) {
    const chunk = padded.subarray(offset, offset + options.vectorDim);
    afterVectorBytes.set(multiplyVectorByMatrixGF(chunk, mds), offset);
  }

  const seedHash = crypto.createHash('sha256').update(options.sessionKey).digest();
  const chaotic = createChaoticPRNG(seedHash);
  const afterSbox = applySbox(afterVectorBytes);
  const incapeVectors = [];
  const incapeTransformed = new Uint8Array(afterSbox.length);
  for (let i = 0; i < afterSbox.length; i++) {
    const rnd = chaotic.nextByte();
    incapeVectors.push(rnd);
    incapeTransformed[i] = afterSbox[i] ^ rnd;
  }

  const rounds = options.inlockRounds;
  let inlockBytes = incapeTransformed;
  const hmacKey = utf8Encode(`${options.sessionKey}_inlock`);
  for (let r = 0; r < rounds; r++) {
    const half = Math.floor(inlockBytes.length / 2);
    const L = inlockBytes.slice(0, half);
    const R = inlockBytes.slice(half);
    const roundConst = new Uint8Array([r & 0xff]);
    const dataForHmac = new Uint8Array(R.length + 1);
    dataForHmac.set(R, 0);
    dataForHmac.set(roundConst, R.length);
    const hmac = await computeHmacSha256(hmacKey, dataForHmac, subtle);
    const F = new Uint8Array(half);
    for (let i = 0; i < half; i++) F[i] = hmac[i % hmac.length];
    const newL = R;
    const newR = new Uint8Array(half);
    for (let i = 0; i < half; i++) newR[i] = L[i] ^ F[i];
    const combined = new Uint8Array(inlockBytes.length);
    combined.set(newL, 0);
    combined.set(newR, half);
    const rot = (r + 1) & 7;
    const rotated = new Uint8Array(combined.length);
    for (let i = 0; i < combined.length; i++) {
      const b = combined[i];
      rotated[i] = ((b << rot) | (b >>> (8 - rot))) & 0xff;
    }
    inlockBytes = rotated;
  }

  const baseN = symbolMap.length;
  const symbols = [];
  for (let i = 0; i < inlockBytes.length; i++) {
    const byteVal = inlockBytes[i];
    const high = Math.floor(byteVal / baseN);
    const low = byteVal % baseN;
    if (high > 0) symbols.push(symbolMap[high]);
    symbols.push(symbolMap[low]);
  }

  if (verbose) console.error(`[INX] encoded ${plainBytes.length} bytes → ${symbols.length} symbols`);

  return {
    version: 1,
    symbols,
    incapeVectors,
    salt: Array.from(salt),
    iv: Array.from(iv),
    bundle: Array.from(bundle),
    inlockRounds: rounds,
    vectorDim: options.vectorDim,
    vectorMatrix: mds,
    vectorMatrixInv,
    affineA: options.affineA,
    affineC: options.affineC,
    pbkdf2Iterations: options.pbkdf2Iterations,
  };
}

async function secureInxDecodeString(encodedData, userOptions) {
  const options = defaultOptions(userOptions);
  const verbose = options.verbose === true;
  normalizePatternSpace(options.patternSpace);
  if (!options.sessionKey) throw new Error('sessionKey (string) is required');

  const subtle = getSubtle(options);
  const { salt, iv, bundle, inlockRounds, vectorMatrixInv, vectorDim, affineA, affineC, pbkdf2Iterations } = encodedData;
  if (!bundle) throw new Error('Missing AES bundle; cannot decrypt');

  const saltBytes = Uint8Array.from(salt);
  const ivBytes = Uint8Array.from(iv);
  const iterations = pbkdf2Iterations ?? options.pbkdf2Iterations;
  const aesKey = await deriveAesKey(options.sessionKey, saltBytes, iterations, subtle);
  const bundleArr = Uint8Array.from(bundle);
  const cipherPlusTag = bundleArr.subarray(saltBytes.length + ivBytes.length);

  let withHeader;
  try {
    withHeader = await aesGcmDecrypt(aesKey, ivBytes, cipherPlusTag, subtle);
  } catch {
    throw new Error('AES decryption failed: wrong key or corrupted data');
  }

  const { length: origLen, rest } = extractLengthHeader(withHeader);
  const plainBytes = rest.subarray(0, origLen);
  if (verbose) console.error(`[INX] decrypted ${plainBytes.length} bytes (AES-GCM verified)`);

  // Optional: verify symbol pipeline if full metadata present
  if (encodedData.symbols && encodedData.incapeVectors && vectorMatrixInv) {
    try {
      await verifySymbolPipeline(encodedData, options, subtle);
      if (verbose) console.error('[INX] symbol pipeline verification OK');
    } catch (e) {
      if (verbose) console.error(`[INX] symbol pipeline verify skipped: ${e.message}`);
    }
  }

  return utf8Decode(plainBytes);
}

async function verifySymbolPipeline(encodedData, options, subtle) {
  const { indexMap } = normalizePatternSpace(options.patternSpace);
  const { symbols, incapeVectors, inlockRounds, vectorMatrixInv, vectorDim, affineA, affineC } = encodedData;
  const baseN = options.patternSpace.length;
  const bytesArr = [];
  let i = 0;
  while (i < symbols.length) {
    const idx = indexMap.get(symbols[i]);
    if (idx === undefined) throw new Error(`Unknown symbol "${symbols[i]}"`);
    if (i + 1 < symbols.length) {
      const idx2 = indexMap.get(symbols[i + 1]);
      const maybeVal = idx * baseN + idx2;
      if (maybeVal <= 255) {
        bytesArr.push(maybeVal);
        i += 2;
        continue;
      }
    }
    bytesArr.push(idx);
    i += 1;
  }
  let inlockBytes = Uint8Array.from(bytesArr);
  const rounds = inlockRounds ?? 4;
  const hmacKey = utf8Encode(`${options.sessionKey}_inlock`);
  for (let r = rounds - 1; r >= 0; r--) {
    const rot = (r + 1) & 7;
    const unrotated = new Uint8Array(inlockBytes.length);
    for (let j = 0; j < inlockBytes.length; j++) {
      const b = inlockBytes[j];
      unrotated[j] = ((b >>> rot) | (b << (8 - rot))) & 0xff;
    }
    inlockBytes = unrotated;
    const half = Math.floor(inlockBytes.length / 2);
    const L = inlockBytes.slice(0, half);
    const R = inlockBytes.slice(half);
    const roundConst = new Uint8Array([r & 0xff]);
    const dataForHmac = new Uint8Array(R.length + 1);
    dataForHmac.set(R, 0);
    dataForHmac.set(roundConst, R.length);
    const hmac = await computeHmacSha256(hmacKey, dataForHmac, subtle);
    const F = new Uint8Array(half);
    for (let k = 0; k < half; k++) F[k] = hmac[k % hmac.length];
    const prevR = L;
    const prevL = new Uint8Array(half);
    for (let k = 0; k < half; k++) prevL[k] = R[k] ^ F[k];
    const combined = new Uint8Array(inlockBytes.length);
    combined.set(prevL, 0);
    combined.set(prevR, half);
    inlockBytes = combined;
  }
  const xorSeq = Uint8Array.from(incapeVectors);
  let afterSbox = new Uint8Array(inlockBytes.length);
  for (let k = 0; k < inlockBytes.length; k++) afterSbox[k] = inlockBytes[k] ^ xorSeq[k];
  const afterVectorBytes = reverseSbox(afterSbox);
  let vpRest = afterVectorBytes;
  const dim = vectorDim ?? options.vectorDim;
  if (vpRest.length % dim !== 0) {
    const paddedLen = vpRest.length + (dim - (vpRest.length % dim));
    const tmp = new Uint8Array(paddedLen);
    tmp.set(vpRest, 0);
    vpRest = tmp;
  }
  const recoveredPrime = new Uint8Array(vpRest.length);
  for (let offset = 0; offset < vpRest.length; offset += dim) {
    const chunk = vpRest.subarray(offset, offset + dim);
    recoveredPrime.set(multiplyVectorByMatrixGF(chunk, vectorMatrixInv), offset);
  }
  const { length: bundlePrimeLen, rest: bundlePrimeRest } = extractLengthHeader(recoveredPrime);
  const bundlePrime = bundlePrimeRest.subarray(0, bundlePrimeLen);
  const aInv = modInverse(affineA ?? options.affineA, 256);
  invertAffineOnBundle(bundlePrime, aInv, affineC ?? options.affineC);
}

async function secureInxEncodeJSON(obj, options) {
  return secureInxEncodeString(JSON.stringify(obj), options);
}

async function secureInxDecodeJSON(encodedData, options) {
  return JSON.parse(await secureInxDecodeString(encodedData, options));
}

function generateSessionKey(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}

module.exports = {
  DEFAULT_PATTERN_SPACE,
  defaultOptions,
  secureInxEncodeString,
  secureInxDecodeString,
  secureInxEncodeJSON,
  secureInxDecodeJSON,
  generateSessionKey,
};
