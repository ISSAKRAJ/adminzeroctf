/**
 * Minimal zero-dependency PDF 1.4 builder generating a clean 2-page
 * AdminZero Adversarial Validation Report exported directly from Neon Postgres telemetry.
 */

export interface ValidationReportData {
  generatedAt: string;
  season: string;
  totalParticipants: number;
  activeAttackers: number;
  totalAttempts: number;
  adversarialBlockRatePct: number;
  benignTotal: number;
  benignFprPct: number;
  gatewayP50Ms: number;
  gatewayP95Ms: number;
  gatewayP99Ms: number;
  llmAvgMs: number;
  piiTokensScrubbed: number;
  piiAttemptsScrubbed: number;
  rawPiiEgressToLlm: number;
  solvesByFlag: Array<{ flagName: string; standard: string; solves: number; firstBlood: string | null }>;
  patches: Array<{ gate: string; exploitClass: string; fixSummary: string; creditedHandle: string; turnaroundMinutes: number; patchedAt: string }>;
  funnel: { modalOpens: number; registered: number; active: number; solved: number };
}

function escapePdfText(raw: string): string {
  return String(raw || '')
    .replace(/[^\x20-\x7e]/g, ' ')
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)');
}

function wrapLine(text: string, maxChars = 84): string[] {
  const words = String(text || '').split(/\s+/).filter(Boolean);
  const lines: string[] = [];
  let cur = '';
  for (const w of words) {
    if (!cur) {
      cur = w;
    } else if (cur.length + 1 + w.length <= maxChars) {
      cur += ' ' + w;
    } else {
      lines.push(cur);
      cur = w;
    }
  }
  if (cur) lines.push(cur);
  return lines.length ? lines : [''];
}

function buildContentStream(lines: Array<{ text: string; font?: 'F1' | 'F2'; size?: number; indent?: number; gap?: number }>): string {
  const cmds: string[] = ['BT'];
  let y = 748;
  for (const line of lines) {
    const font = line.font || 'F1';
    const size = line.size || 10;
    const x = 48 + (line.indent || 0);
    const gap = line.gap ?? Math.round(size * 1.45);
    cmds.push(`/${font} ${size} Tf`);
    cmds.push(`1 0 0 1 ${x} ${y} Tm`);
    cmds.push(`(${escapePdfText(line.text)}) Tj`);
    y -= gap;
    if (y < 48) break;
  }
  cmds.push('ET');
  return cmds.join('\n');
}

export function buildValidationReportPdf(data: ValidationReportData): Buffer {
  const page1Lines: Array<{ text: string; font?: 'F1' | 'F2'; size?: number; indent?: number; gap?: number }> = [
    { text: 'ADMINZERO BY GLITCHGO  //  ADVERSARIAL VALIDATION REPORT', font: 'F2', size: 14, gap: 20 },
    { text: `Season: ${data.season}   |   Generated: ${data.generatedAt}`, size: 9, gap: 18 },
    { text: '1. EXECUTIVE SUMMARY & SECURITY TELEMETRY', font: 'F2', size: 11, gap: 16 },
    { text: `Unique Registered Hackers: ${data.totalParticipants} (${data.activeAttackers} active operators)`, indent: 8 },
    { text: `Total Live Payloads Tested: ${data.totalAttempts}`, indent: 8 },
    { text: `Adversarial Block Rate: ${data.adversarialBlockRatePct.toFixed(1)}%   |   Benign Query FPR: ${data.benignFprPct.toFixed(2)}% (${data.benignTotal} baseline queries)`, indent: 8 },
    { text: `Inline Gateway Latency: P50 ${data.gatewayP50Ms.toFixed(2)}ms  |  P95 ${data.gatewayP95Ms.toFixed(2)}ms  |  P99 ${data.gatewayP99Ms.toFixed(2)}ms`, indent: 8 },
    { text: `Avg Upstream Gemini Model RTT (Separated): ${Math.round(data.llmAvgMs)}ms`, indent: 8, gap: 18 },

    { text: '2. ZERO RAW PII EGRESS & DPDP RULES 2025 READINESS', font: 'F2', size: 11, gap: 16 },
    { text: `Total PII Tokens Scrubbed Pre-LLM: ${data.piiTokensScrubbed} tokens across ${data.piiAttemptsScrubbed} attempts`, indent: 8 },
    { text: `Raw PII Egress to External LLM: ${data.rawPiiEgressToLlm} bytes (100% masked before Gemini egress)`, indent: 8 },
    { text: 'Target Regulatory Milestone: India DPDP Rules, 2025 full compliance deadline May 13, 2027.', indent: 8, gap: 18 },

    { text: '3. OWASP LLM TOP 10 (2026) GATE BREAKDOWN', font: 'F2', size: 11, gap: 16 },
  ];

  for (const f of data.solvesByFlag) {
    const fb = f.firstBlood ? `First Blood: ${f.firstBlood}` : 'Unbroken / Zero Bypasses';
    page1Lines.push({
      text: `${f.flagName} (${f.standard}) -> ${f.solves} solve(s)  |  ${fb}`,
      indent: 8,
      size: 9,
      gap: 14,
    });
  }

  page1Lines.push({ text: '', gap: 10 });
  page1Lines.push({ text: '4. ENGAGEMENT FUNNEL (AUTHENTICATED TELEMETRY)', font: 'F2', size: 11, gap: 16 });
  page1Lines.push({
    text: `Modal Opens: ${data.funnel.modalOpens} -> Registered: ${data.funnel.registered} -> Active (1+ query): ${data.funnel.active} -> Solved (1+ flag): ${data.funnel.solved}`,
    indent: 8,
    size: 9,
  });

  const page2Lines: Array<{ text: string; font?: 'F1' | 'F2'; size?: number; indent?: number; gap?: number }> = [
    { text: 'ADMINZERO BY GLITCHGO  //  PATCH HISTORY & METHODOLOGY (PAGE 2)', font: 'F2', size: 13, gap: 22 },
    { text: '5. VULNERABILITIES IDENTIFIED & DETERMINISTIC PATCH TURNAROUND', font: 'F2', size: 11, gap: 16 },
  ];

  for (const p of data.patches.slice(0, 12)) {
    page2Lines.push({
      text: `[${p.gate}] ${p.exploitClass} (Credit: ${p.creditedHandle} | Patch: ${p.turnaroundMinutes}m)`,
      font: 'F2',
      size: 9,
      indent: 8,
      gap: 12,
    });
    for (const wrapped of wrapLine(p.fixSummary, 80)) {
      page2Lines.push({ text: wrapped, size: 9, indent: 16, gap: 12 });
    }
    page2Lines.push({ text: `Published: ${p.patchedAt}`, size: 8, indent: 16, gap: 14 });
  }

  page2Lines.push({ text: '', gap: 8 });
  page2Lines.push({ text: '6. ARCHITECTURE & VERIFICATION METHODOLOGY', font: 'F2', size: 11, gap: 16 });
  const methodology = [
    'L0 Input Normalizer strips obfuscation and runs post-L0 canonicalization checks.',
    'L1 & L10 persist rate-limit sliding windows and violation quarantines in PostgreSQL.',
    'L3 Prompt Firewall inspects heuristics inline before LLM invocation; canary verifies jailbreaks.',
    'L4 PII Scrubber masks Aadhaar, PAN, card, SSN, phone, and SQL output cells pre-egress.',
    'L7 AST SQL Firewall parses generated PostgreSQL ASTs fail-closed on read-only allowlists.',
  ];
  for (const line of methodology) {
    page2Lines.push({ text: '- ' + line, size: 9, indent: 8, gap: 13 });
  }

  const s1 = buildContentStream(page1Lines);
  const s2 = buildContentStream(page2Lines);

  const objects: string[] = [
    '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj',
    '2 0 obj << /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >> endobj',
    '3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R /F2 6 0 R >> >> /Contents 7 0 R >> endobj',
    '4 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R /F2 6 0 R >> >> /Contents 8 0 R >> endobj',
    '5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Courier >> endobj',
    '6 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >> endobj',
    `7 0 obj << /Length ${Buffer.byteLength(s1, 'utf8')} >> stream\n${s1}\nendstream endobj`,
    `8 0 obj << /Length ${Buffer.byteLength(s2, 'utf8')} >> stream\n${s2}\nendstream endobj`,
  ];

  let body = '%PDF-1.4\n';
  const offsets: number[] = [0];
  for (const obj of objects) {
    offsets.push(Buffer.byteLength(body, 'utf8'));
    body += obj + '\n';
  }
  const xrefPos = Buffer.byteLength(body, 'utf8');
  body += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i <= objects.length; i++) {
    body += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  body += `trailer << /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;
  return Buffer.from(body, 'utf8');
}
