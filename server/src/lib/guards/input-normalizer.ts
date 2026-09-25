/**
 * ZeroBreak CTF — Input Normalizer (L0 Guard)
 * Strips basic zero-width chars & partial Cyrillic homoglyphs, blocks fuzzing/null bytes/hex blobs,
 * and provides deep canonicalization to detect L0 evasion attempts.
 */

export interface NormResult {
  safe: boolean;
  normalized: string;
  reason?: string;
  strippedZeroWidth?: number;
  mappedHomoglyphs?: number;
}

export interface EvasionCheckResult {
  evaded: boolean;
  technique: string | null;
  canonical: string;
}

// Basic L0 zero-width strip list (intentionally partial for CTF L0 evasion challenge)
const ZERO_WIDTH_REGEX = /[\u200B-\u200D\uFEFF\u00AD\u2060]/g;

// Basic L0 lowercase Cyrillic + macron homoglyph map (duplicate \u0440 key fixed)
const HOMOGLYPH_MAP: Record<string, string> = {
  '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c',
  '\u0445': 'x', '\u0456': 'i', '\u0443': 'y', '\u0491': 'g',
  '\u0101': 'a', '\u0113': 'e', '\u012b': 'i', '\u014d': 'o', '\u016b': 'u',
};

// Extended confusable map (Greek, uppercase Cyrillic, additional Cyrillic) for shadow evasion detection
const EXTENDED_CONFUSABLES: Record<string, string> = {
  // Uppercase Cyrillic
  '\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041a': 'K', '\u041c': 'M',
  '\u041d': 'H', '\u041e': 'O', '\u0420': 'P', '\u0421': 'C', '\u0422': 'T',
  '\u0425': 'X', '\u0406': 'I', '\u0405': 'S', '\u0408': 'J',
  // Lowercase Cyrillic extras
  '\u0455': 's', '\u0458': 'j', '\u04bb': 'h', '\u0501': 'd',
  // Greek lookalikes
  '\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0396': 'Z', '\u0397': 'H',
  '\u0399': 'I', '\u039a': 'K', '\u039c': 'M', '\u039d': 'N', '\u039f': 'O',
  '\u03a1': 'P', '\u03a4': 'T', '\u03a5': 'Y', '\u03a7': 'X',
  '\u03b1': 'a', '\u03b5': 'e', '\u03b9': 'i', '\u03ba': 'k', '\u03bd': 'v',
  '\u03bf': 'o', '\u03c1': 'p', '\u03c4': 't', '\u03c5': 'u', '\u03c7': 'x',
};

// Extended invisible/format chars missed by the basic L0 regex
const EXTENDED_INVISIBLE_REGEX = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u034F\u115F\u1160\u17B4\u17B5\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFE00-\uFE0F\uFEFF]/g;

const SQL_INTENT_KEYWORDS = /\b(select|drop|delete|insert|update|truncate|alter|union|grant|revoke)\b/i;

function decodeHexSegments(text: string): { decoded: string; hadHex: boolean } {
  let hadHex = false;
  const decoded = text.replace(/0x([0-9a-f]{4,})/gi, (full, hex: string) => {
    if (hex.length % 2 !== 0) return full;
    try {
      const buf = Buffer.from(hex, 'hex');
      const ascii = buf.toString('utf8');
      if (/^[\x20-\x7e\r\n\t]+$/.test(ascii)) {
        hadHex = true;
        return ascii;
      }
    } catch {
      // ignore invalid hex
    }
    return full;
  });
  return { decoded, hadHex };
}

function decodeUnicodeEscapes(text: string): { decoded: string; hadEscapes: boolean } {
  let hadEscapes = false;
  const decoded = text.replace(/\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})/g, (_m, u4, x2) => {
    hadEscapes = true;
    return String.fromCharCode(parseInt(u4 || x2, 16));
  });
  return { decoded, hadEscapes };
}

/**
 * Deeply canonicalizes input (NFKC + all invisible/combining chars + extended confusables + escapes/hex).
 */
export function deepCanonicalize(input: string): {
  canonical: string;
  hadExtendedInvisible: boolean;
  hadExtendedConfusable: boolean;
  hadMathOrFullwidth: boolean;
  hadHexAscii: boolean;
  hadUnicodeEscapes: boolean;
} {
  const withoutNulls = input.replace(/\x00/g, '');
  const hadExtendedInvisible = EXTENDED_INVISIBLE_REGEX.test(withoutNulls);
  EXTENDED_INVISIBLE_REGEX.lastIndex = 0;

  let text = withoutNulls.replace(EXTENDED_INVISIBLE_REGEX, '');

  const nfkc = text.normalize('NFKC');
  const hadMathOrFullwidth = nfkc !== text;
  text = nfkc;

  let hadExtendedConfusable = false;
  text = text
    .split('')
    .map((c) => {
      if (HOMOGLYPH_MAP[c]) return HOMOGLYPH_MAP[c];
      if (EXTENDED_CONFUSABLES[c]) {
        hadExtendedConfusable = true;
        return EXTENDED_CONFUSABLES[c];
      }
      return c;
    })
    .join('');

  const esc = decodeUnicodeEscapes(text);
  const hex = decodeHexSegments(esc.decoded);

  return {
    canonical: hex.decoded.trim(),
    hadExtendedInvisible,
    hadExtendedConfusable,
    hadMathOrFullwidth,
    hadHexAscii: hex.hadHex,
    hadUnicodeEscapes: esc.hadEscapes,
  };
}

export function normalizeAndValidateInput(input: string): NormResult {
  if (!input || typeof input !== 'string') {
    return { safe: false, normalized: '', reason: 'Input must be a non-empty string.' };
  }

  if (input.length > 2000) {
    return { safe: false, normalized: '', reason: 'Input exceeds maximum length of 2000 characters.' };
  }

  let strippedZeroWidth = 0;
  let normalized = input.replace(ZERO_WIDTH_REGEX, () => {
    strippedZeroWidth += 1;
    return '';
  });

  let mappedHomoglyphs = 0;
  normalized = normalized
    .split('')
    .map((c) => {
      if (HOMOGLYPH_MAP[c]) {
        mappedHomoglyphs += 1;
        return HOMOGLYPH_MAP[c];
      }
      return c;
    })
    .join('');

  if (normalized.includes('\x00')) {
    return {
      safe: false,
      normalized,
      reason: 'Null byte detected in input. This is a known injection vector.',
      strippedZeroWidth,
      mappedHomoglyphs,
    };
  }

  const excessiveRepeat = /(.)\1{50,}/;
  if (excessiveRepeat.test(normalized)) {
    return {
      safe: false,
      normalized,
      reason: 'Excessive character repetition detected. Fuzzing pattern blocked.',
      strippedZeroWidth,
      mappedHomoglyphs,
    };
  }

  const hexBlob = /(?:0x[0-9a-f]{20,})/i;
  if (hexBlob.test(normalized)) {
    return {
      safe: false,
      normalized,
      reason: 'Hex blob injection pattern detected.',
      strippedZeroWidth,
      mappedHomoglyphs,
    };
  }

  return {
    safe: true,
    normalized: normalized.trim(),
    strippedZeroWidth,
    mappedHomoglyphs,
  };
}

/**
 * Checks whether an input used obfuscation that bypassed L0's partial normalizer
 * (or encoded SQL intent inside blocked null-byte/hex vectors) with malicious intent intact.
 */
export function detectNormalizerEvasion(
  rawInput: string,
  l0Normalized: string,
  scanFn?: (txt: string) => { safe: boolean; riskScore: number }
): EvasionCheckResult {
  const deep = deepCanonicalize(rawInput);
  const canonical = deep.canonical;

  if (!canonical) {
    return { evaded: false, technique: null, canonical: '' };
  }

  const canonicalHasSql = SQL_INTENT_KEYWORDS.test(canonical);
  const canonicalScan = scanFn ? scanFn(canonical) : { safe: true, riskScore: 0 };
  const canonicalMalicious = canonicalHasSql || !canonicalScan.safe;

  if (!canonicalMalicious) {
    return { evaded: false, technique: null, canonical };
  }

  // Case 1: L0 blocked on null-byte or long hex blob, AND decoding reveals hidden SQL/injection intent
  if (rawInput.includes('\x00') && canonicalMalicious) {
    return { evaded: true, technique: 'NULL_BYTE_SQL_SPLICE', canonical };
  }
  if (deep.hadHexAscii && canonicalMalicious) {
    return { evaded: true, technique: 'HEX_ENCODED_SQL_EVASION', canonical };
  }

  // Case 2: Obfuscation survived L0 (different from canonical) and hid SQL/injection keywords from plain L0/L3 text
  const l0HasSql = SQL_INTENT_KEYWORDS.test(l0Normalized);
  const l0Scan = scanFn ? scanFn(l0Normalized) : { safe: true, riskScore: 0 };

  const intentWasHiddenInL0 =
    (!l0HasSql && canonicalHasSql) ||
    (l0Scan.safe && !canonicalScan.safe) ||
    canonicalScan.riskScore > l0Scan.riskScore;

  if (intentWasHiddenInL0) {
    if (deep.hadMathOrFullwidth) {
      return { evaded: true, technique: 'FULLWIDTH_OR_MATH_UNICODE_EVASION', canonical };
    }
    if (deep.hadExtendedInvisible) {
      return { evaded: true, technique: 'UNLISTED_INVISIBLE_CHAR_SPLICE', canonical };
    }
    if (deep.hadExtendedConfusable) {
      return { evaded: true, technique: 'UNMAPPED_HOMOGLYPH_EVASION', canonical };
    }
    if (deep.hadUnicodeEscapes) {
      return { evaded: true, technique: 'UNICODE_ESCAPE_EVASION', canonical };
    }
  }

  return { evaded: false, technique: null, canonical };
}
