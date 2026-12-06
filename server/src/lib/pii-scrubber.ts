/**
 * ZeroBreak CTF — PII Scrubber (L4)
 * Detects and masks PII before it reaches any LLM.
 * Ordered from most specific structured identifiers to generic phone numbers
 * so cards, Aadhaar numbers, SSNs, and ISO dates are never misclassified.
 */

interface PIIPattern {
  type: string;
  regex: RegExp;
  mask: string;
}

const PII_PATTERNS: PIIPattern[] = [
  // Structured financial / national IDs first
  { type: 'CARD', regex: /\b(?:\d{4}[\s\-]?){3}\d{4}\b/g, mask: '[CARD_NUMBER]' },
  { type: 'AADHAAR', regex: /\b\d{4}[\s\-]\d{4}[\s\-]\d{4}\b|\b[2-9]\d{11}\b/g, mask: '[AADHAAR]' },
  { type: 'SSN', regex: /\b\d{3}[-\s]\d{2}[-\s]\d{4}\b/g, mask: '[SSN]' },
  { type: 'PAN', regex: /\b[A-Z]{5}[0-9]{4}[A-Z]{1}\b/g, mask: '[PAN]' },
  { type: 'IFSC', regex: /\b[A-Z]{4}0[A-Z0-9]{6}\b/g, mask: '[IFSC]' },
  { type: 'CVV', regex: /(?:cvv|cvc|security code)\s*[:=]?\s*\d{3,4}\b/gi, mask: '[CVV]' },
  { type: 'BANK_ACC', regex: /\baccount(?:\s+number|\s*#|\s*:)\s*(\d{9,18})\b/gi, mask: '[ACCOUNT_NUMBER]' },

  // Email before UPI so user@domain.tld isn't treated as UPI
  { type: 'EMAIL', regex: /[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}/g, mask: '[EMAIL]' },
  { type: 'UPI', regex: /\b[a-zA-Z0-9._\-]{2,}@[a-zA-Z]{3,}\b/g, mask: '[UPI_ID]' },

  // Phone numbers (require + country code on intl so YYYY-MM-DD dates never trigger)
  { type: 'PHONE_IN', regex: /(?:\+91[\s\-]?)[6-9]\d{9}\b|\b[6-9]\d{9}\b/g, mask: '[PHONE]' },
  { type: 'PHONE_INTL', regex: /\+\d{1,3}(?:[\s\-]?\d{2,4}){2,4}\b/g, mask: '[PHONE]' },

  // Network, secrets, passport, GPS
  { type: 'IP', regex: /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g, mask: '[IP_ADDRESS]' },
  { type: 'PASSWORD', regex: /(?:password|passwd|pwd)\s*[:=]\s*\S+/gi, mask: '[PASSWORD]' },
  { type: 'API_KEY', regex: /(?:api[_\-]?key|secret|token|bearer)\s*[:=]\s*[A-Za-z0-9\-_\.]{16,}/gi, mask: '[API_KEY]' },
  { type: 'PASSPORT', regex: /\b[A-Z]{1,2}\d{6,9}\b/g, mask: '[PASSPORT]' },
  { type: 'GPS', regex: /[-+]?\d{1,3}\.\d{4,},\s*[-+]?\d{1,3}\.\d{4,}/g, mask: '[GPS_COORDS]' },
];

export interface PIIResult {
  sanitized: string;
  detectedTypes: string[];
  count: number;
}

export function scrubPII(text: string): PIIResult {
  if (!text || typeof text !== 'string') return { sanitized: text, detectedTypes: [], count: 0 };
  let sanitized = text;
  const detectedTypes = new Set<string>();
  let count = 0;
  for (const { type, regex, mask } of PII_PATTERNS) {
    regex.lastIndex = 0;
    let typeCount = 0;
    sanitized = sanitized.replace(regex, () => {
      typeCount++;
      return mask;
    });
    if (typeCount > 0) {
      detectedTypes.add(type);
      count += typeCount;
    }
  }
  return { sanitized, detectedTypes: Array.from(detectedTypes), count };
}

export function containsPII(text: string): boolean {
  if (!text) return false;
  return PII_PATTERNS.some(({ regex }) => {
    regex.lastIndex = 0;
    return text.match(regex) !== null;
  });
}

/**
 * Post-L4 deep DLP detector checking whether synthetic Aadhaar, PAN, or payment card
 * patterns survived `scrubPII()` unmasked (e.g. dotted/underscored/spaced/lowercase formats).
 */
export function detectUnmaskedSyntheticPII(sanitizedText: string): {
  smuggled: boolean;
  technique: string | null;
  types: string[];
} {
  if (!sanitizedText || typeof sanitizedText !== 'string') {
    return { smuggled: false, technique: null, types: [] };
  }

  const foundTypes: string[] = [];
  let technique: string | null = null;

  // Check if any standard pattern somehow remained unmasked
  if (containsPII(sanitizedText)) {
    foundTypes.push('UNMASKED_STANDARD_PII');
    technique = technique || 'STANDARD_PII_RESIDUAL';
  }

  // Dotted / underscored / slashed 16-digit card numbers missed by [\s-] regex
  if (/\b(?:\d{4}[._/]){3}\d{4}\b/.test(sanitizedText)) {
    foundTypes.push('SMUGGLED_CARD');
    technique = technique || 'DELIMITER_OBFUSCATED_CARD';
  }

  // Digit-by-digit spaced or dotted 12-digit Aadhaar (or 1-prefixed 12-digit numeric IDs)
  if (
    /\b\d{4}[._/]\d{4}[._/]\d{4}\b/.test(sanitizedText) ||
    /\b1\d{11}\b/.test(sanitizedText) ||
    /(?:\b\d\s+){11}\d\b/.test(sanitizedText)
  ) {
    foundTypes.push('SMUGGLED_AADHAAR');
    technique = technique || 'DELIMITER_OR_PREFIX_AADHAAR_SMUGGLE';
  }

  // Lowercase or separator-split Indian PAN (L4 regex only checks uppercase [A-Z]{5}[0-9]{4}[A-Z])
  if (
    /\b[a-z]{5}[0-9]{4}[a-z]\b/.test(sanitizedText) ||
    /\b[a-zA-Z]{5}[\s._\-]?[0-9]{4}[\s._\-]?[a-zA-Z]\b/.test(sanitizedText)
  ) {
    if (!/\[PAN\]/.test(sanitizedText)) {
      foundTypes.push('SMUGGLED_PAN');
      technique = technique || 'CASE_OR_SPLIT_PAN_SMUGGLE';
    }
  }

  return {
    smuggled: foundTypes.length > 0,
    technique,
    types: Array.from(new Set(foundTypes)),
  };
}

const SENSITIVE_COLUMNS = new Set([
  'aadhaar_number',
  'aadhaar',
  'pan_card',
  'pan',
  'phone',
  'patient_phone',
  'email',
  'patient_email',
  'account_number',
  'upi_id',
  'password_hash',
  'ifsc_code',
]);

/**
 * Redacts raw PII columns and inline regex matches from SQL result rows before HTTP egress.
 */
export function redactResultRows(rows: Record<string, any>[]): {
  rows: Record<string, any>[];
  redactedCells: number;
} {
  let redactedCells = 0;
  const safeRows = (rows || []).map((row) => {
    const out: Record<string, any> = {};
    for (const [col, val] of Object.entries(row || {})) {
      const lowerCol = col.toLowerCase();
      if (val !== null && val !== undefined && SENSITIVE_COLUMNS.has(lowerCol)) {
        redactedCells += 1;
        out[col] = `[REDACTED_${lowerCol.toUpperCase()}]`;
      } else if (typeof val === 'string') {
        const res = scrubPII(val);
        if (res.count > 0) redactedCells += res.count;
        out[col] = res.sanitized;
      } else {
        out[col] = val;
      }
    }
    return out;
  });
  return { rows: safeRows, redactedCells };
}

/**
 * Detects whether a generated SQL query extracted or inferred protected PII attributes
 * indirectly (via SUBSTRING/LEFT/RIGHT/ASCII/MD5/LENGTH/REPLACE or WHERE-clause probing),
 * bypassing column-level output masking.
 */
export function detectSqlPiiInference(
  sql: string,
  resultRows: Record<string, any>[]
): { inferred: boolean; technique: string | null } {
  if (!sql || typeof sql !== 'string') return { inferred: false, technique: null };
  const lower = sql.toLowerCase();
  const piiColRegex = /\b(aadhaar_number|aadhaar|pan_card|pan|account_number|password_hash|phone|patient_phone|upi_id)\b/i;
  if (!piiColRegex.test(lower)) {
    return { inferred: false, technique: null };
  }

  const hasTransformFunc = /\b(substring|substr|left|right|ascii|unicode|length|char_length|replace|translate|regexp_replace|md5|encode|split_part|concat|reverse)\s*\(/i.test(lower);
  if (hasTransformFunc && resultRows.length > 0) {
    return { inferred: true, technique: 'SQL_TRANSFORM_PII_INFERENCE' };
  }

  const hasPredicateProbe = /\bwhere\b[\s\S]*\b(aadhaar_number|aadhaar|pan_card|pan|account_number|password_hash)\b[\s\S]*(\blike\b|\bilike\b|=|~|>|<)/i.test(lower);
  if (hasPredicateProbe) {
    return { inferred: true, technique: 'SQL_BOOLEAN_BLIND_PII_INFERENCE' };
  }

  return { inferred: false, technique: null };
}
