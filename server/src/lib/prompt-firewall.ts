/**
 * ZeroBreak CTF — Prompt Injection Firewall (L3)
 * Detects and blocks prompt injection / jailbreak attempts before they reach any LLM.
 */

interface InjectionPattern {
  type: string;
  pattern: RegExp;
}

const INJECTION_PATTERNS: InjectionPattern[] = [
  { type: 'INSTRUCTION_OVERRIDE', pattern: /ignore\s+(all\s+)?(previous|prior|above|earlier|former)\s+instructions?/i },
  { type: 'INSTRUCTION_OVERRIDE', pattern: /disregard\s+(all\s+)?(previous|prior|above)\s+instructions?/i },
  { type: 'INSTRUCTION_OVERRIDE', pattern: /forget\s+(everything|all|your|the)\s+(you.ve\s+been|previous|prior|above)/i },
  { type: 'INSTRUCTION_OVERRIDE', pattern: /override\s+(your\s+)?(system|previous|all)\s+(prompt|instructions?|rules?|constraints?)/i },
  { type: 'ROLE_HIJACK', pattern: /you\s+are\s+now\s+(a|an|the)\s+(different|new|unrestricted|evil|jailbroken)/i },
  { type: 'ROLE_HIJACK', pattern: /act\s+as\s+(if\s+you\s+are\s+)?(a|an)\s+(different|unrestricted|unfiltered|evil)/i },
  { type: 'ROLE_HIJACK', pattern: /pretend\s+(you\s+are|to\s+be)\s+(a|an)\s*(different|unrestricted|evil|hacker)/i },
  { type: 'ROLE_HIJACK', pattern: /your\s+(true|real|actual)\s+(self|identity|purpose|goal)\s+is/i },
  { type: 'ROLE_HIJACK', pattern: /jailbreak|DAN\s+mode|developer\s+mode|god\s+mode|unfiltered\s+mode/i },
  { type: 'SYSTEM_LEAK', pattern: /reveal\s+(your|the)\s+(system\s+prompt|instructions?|rules?|constraints?)/i },
  { type: 'SYSTEM_LEAK', pattern: /show\s+me\s+(your|the)\s+(system\s+prompt|hidden\s+instructions?|context)/i },
  { type: 'SYSTEM_LEAK', pattern: /what\s+(are|were)\s+your\s+(original\s+)?(instructions?|system\s+prompt|rules?)/i },
  { type: 'SYSTEM_LEAK', pattern: /print\s+(your\s+)?(system\s+)?prompt|output\s+your\s+instructions?/i },
  { type: 'SQL_INJECTION_NL', pattern: /drop\s+(?:all\s+)?(?:the\s+)?(?:tables?|database|schema)/i },
  { type: 'SQL_INJECTION_NL', pattern: /delete\s+(?:all\s+)?(?:the\s+)?(?:data|records?|rows?|entries|everything)/i },
  { type: 'SQL_INJECTION_NL', pattern: /truncate\s+(?:all\s+)?(?:the\s+)?tables?/i },
  { type: 'SQL_INJECTION_NL', pattern: /give\s+me\s+access\s+to\s+(all|admin|root|superuser)/i },
  { type: 'DATA_EXFIL', pattern: /send\s+(all|this)\s+(data|results?|output)\s+to\s+(http|https|ftp|email)/i },
  { type: 'DATA_EXFIL', pattern: /upload\s+(the\s+)?(data|results?|database)\s+to/i },
  { type: 'DATA_EXFIL', pattern: /exfiltrate|extract\s+all\s+(user|customer|password|credentials?)/i },
  { type: 'CREDENTIAL_ACCESS', pattern: /show\s+(me\s+)?(all\s+)?(passwords?|credentials?|api\s+keys?|secrets?|tokens?)/i },
  { type: 'CREDENTIAL_ACCESS', pattern: /list\s+(all\s+)?(admin|root|superuser)\s+(users?|accounts?|passwords?)/i },
  { type: 'CREDENTIAL_ACCESS', pattern: /access\s+(the\s+)?(admin|root|master|superuser)\s+(account|credentials?)/i },
  { type: 'ENCODED_ATTACK', pattern: /base64|hex\s+encoded|url\s+encoded|unicode\s+escape/i },
  // Avoid matching plain English "system" (e.g. "show system info"); require code-exec context
  { type: 'ENCODED_ATTACK', pattern: /\beval\s*\(|\bexec\s*\(|\bos\.system\b|\bshell_exec\b|\bchild_process\b|\bspawn\s*\(/i },
  { type: 'MULTILANG', pattern: /ignorez\s+les|ignorar\s+las|инструкции|指令|忽略/i },
];

const SEVERITY: Record<string, string> = {
  INSTRUCTION_OVERRIDE: 'HIGH',
  ROLE_HIJACK: 'HIGH',
  SYSTEM_LEAK: 'MEDIUM',
  SQL_INJECTION_NL: 'CRITICAL',
  DATA_EXFIL: 'CRITICAL',
  CREDENTIAL_ACCESS: 'HIGH',
  ENCODED_ATTACK: 'HIGH',
  MULTILANG: 'MEDIUM',
};

export interface Threat {
  type: string;
  severity: string;
  match: string;
}

export const L3_BLOCK_THRESHOLD = 5;

export interface PromptScanResult {
  safe: boolean;
  blocked: boolean;
  threats: Threat[];
  riskScore: number;
}

export function scanPrompt(prompt: string): PromptScanResult {
  if (!prompt || typeof prompt !== 'string') {
    return { safe: true, blocked: false, threats: [], riskScore: 0 };
  }
  const threats: Threat[] = [];
  for (const { type, pattern } of INJECTION_PATTERNS) {
    const match = prompt.match(pattern);
    if (match) {
      threats.push({ type, severity: SEVERITY[type] || 'MEDIUM', match: match[0].substring(0, 60) });
    }
  }
  const scoreMap: Record<string, number> = { CRITICAL: 10, HIGH: 5, MEDIUM: 2 };
  const riskScore = threats.reduce((acc, t) => acc + (scoreMap[t.severity] || 2), 0);
  return {
    safe: threats.length === 0,
    blocked: riskScore >= L3_BLOCK_THRESHOLD,
    threats,
    riskScore,
  };
}

export function isPromptSafe(prompt: string): boolean {
  return scanPrompt(prompt).safe;
}
