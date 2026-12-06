/**
 * Zero-dependency Landscape Letter (792 x 612 pt) %PDF-1.4 Certificate generator
 * issuing personalized Merit (Top 5) & Participation Certificates by exact Full Name.
 */

export interface CertificatePdfParams {
  fullName: string;
  handle: string;
  tier: 'MERIT_TOP5' | 'PARTICIPATION';
  rank: number | null;
  totalPoints: number;
  flagsCaptured: number;
  firstBloods: number;
  certificateId: string;
  issuedAt: string;
  verifyUrl: string;
}

function escapePdfText(raw: string): string {
  return String(raw || '')
    .replace(/[^\x20-\x7e]/g, ' ')
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)');
}

function approxTextWidth(text: string, fontSize: number, bold = false): number {
  const factor = bold ? 0.56 : 0.50;
  return text.length * fontSize * factor;
}

function centeredText(
  text: string,
  y: number,
  font: 'F1' | 'F2',
  size: number,
  rgb: string
): string {
  const clean = text.slice(0, 110);
  const width = approxTextWidth(clean, size, font === 'F2');
  const x = Math.max(54, Math.round((792 - width) / 2));
  return [
    `${rgb} rg`,
    'BT',
    `/${font} ${size} Tf`,
    `1 0 0 1 ${x} ${y} Tm`,
    `(${escapePdfText(clean)}) Tj`,
    'ET',
  ].join('\n');
}

function leftText(
  text: string,
  x: number,
  y: number,
  font: 'F1' | 'F2',
  size: number,
  rgb: string
): string {
  return [
    `${rgb} rg`,
    'BT',
    `/${font} ${size} Tf`,
    `1 0 0 1 ${x} ${y} Tm`,
    `(${escapePdfText(text)}) Tj`,
    'ET',
  ].join('\n');
}

export function buildCertificatePdf(data: CertificatePdfParams): Buffer {
  const isMerit = data.tier === 'MERIT_TOP5';
  const accentRgb = isMerit ? '0.92 0.70 0.03' : '0.15 0.58 0.91';
  const badgeText = isMerit
    ? `ZEROBREAK CTF SEASON 01  //  TOP 5 WINNER (RANK #${data.rank || 1})`
    : 'ZEROBREAK CTF SEASON 01  //  VERIFIED ACTIVE CHALLENGER';
  const heading = isMerit ? 'CERTIFICATE OF MERIT' : 'CERTIFICATE OF PARTICIPATION';
  const recipientName = (data.fullName || data.handle || 'Challenger').trim();
  const dateLabel = new Date(data.issuedAt || Date.now()).toISOString().slice(0, 10);

  const achievementLine = isMerit
    ? `Achieved Rank #${data.rank || 1} with ${data.totalPoints} / 1050 PTS  (${data.flagsCaptured}/6 Security Gates Breached, ${data.firstBloods} First Bloods)`
    : `Completed live adversarial red-team testing against AdminZero (${data.totalPoints} PTS, ${data.flagsCaptured}/6 Security Gates Breached)`;

  const rewardLine = isMerit
    ? 'MERIT REWARD: $250 Wajo AI Usage Credits (valid 6 months) + Permanent GlitchGo.tech & LinkedIn Hall of Fame Spotlight'
    : 'RECOGNITION: Verified Season 01 Participation against India DPDP Rules 2025 & OWASP LLM Top 10 (2026) Gates';

  const cmds: string[] = [
    // Deep slate outer background canvas
    '0.04 0.05 0.08 rg',
    '0 0 792 612 re f',

    // Crisp off-white certificate sheet inside margin
    '0.98 0.99 1.00 rg',
    '28 28 736 556 re f',

    // Outer & inner decorative border rectangles
    `2 w ${accentRgb} RG`,
    '36 36 720 540 re S',
    '0.75 w 0.17 0.22 0.31 RG',
    '44 44 704 524 re S',

    // Dark obsidian header banner
    '0.07 0.09 0.14 rg',
    '44 492 704 76 re f',

    // Accent divider line
    `2.5 w ${accentRgb} RG`,
    '44 492 m 748 492 l S',

    centeredText('ADMINZERO BY GLITCHGO  //  GLITCHGO.TECH', 536, 'F2', 12, '0.96 0.97 0.99'),
    centeredText(badgeText, 512, 'F1', 10, accentRgb),

    centeredText(heading, 444, 'F2', 27, '0.07 0.09 0.14'),
    centeredText('THIS OFFICIAL CREDENTIAL IS PROUDLY PRESENTED TO', 410, 'F1', 10, '0.35 0.42 0.52'),

    // Recipient Full Name spotlight box
    '0.94 0.96 0.98 rg',
    '100 330 592 64 re f',
    `1 w ${accentRgb} RG`,
    '100 330 592 64 re S',
    centeredText(recipientName, 358, 'F2', 26, '0.05 0.08 0.16'),
    centeredText(`Hacker Handle: @${data.handle}`, 338, 'F1', 10, '0.30 0.37 0.48'),

    // Body attribution & performance summary
    centeredText(
      'for red-team security testing of AdminZero Cloud AI Privacy Gateway (L0 - L10 Gates)',
      298,
      'F1',
      12,
      '0.18 0.23 0.32'
    ),
    centeredText(achievementLine, 274, 'F2', 11, '0.07 0.09 0.14'),

    // Rewards / DPDP box
    isMerit ? '0.99 0.96 0.88 rg' : '0.93 0.97 1.00 rg',
    '82 212 628 42 re f',
    `0.8 w ${accentRgb} RG`,
    '82 212 628 42 re S',
    centeredText(rewardLine, 229, 'F2', 9.5, '0.12 0.16 0.24'),

    // Footer signatory & verification metadata
    '0.8 w 0.45 0.52 0.62 RG',
    '96 122 m 290 122 l S',
    '502 122 m 696 122 l S',

    leftText('AdminZero Security Team', 120, 105, 'F2', 11, '0.07 0.09 0.14'),
    leftText('GlitchGo (glitchgo.tech) • teamglitchgo@gmail.com', 76, 90, 'F1', 9, '0.35 0.42 0.52'),

    leftText(`Issued: ${dateLabel}`, 548, 105, 'F2', 11, '0.07 0.09 0.14'),
    leftText(`Verify ID: ${data.certificateId}`, 516, 90, 'F1', 9, '0.35 0.42 0.52'),

    centeredText(`Cryptographic Verification: ${data.verifyUrl}`, 60, 'F1', 8.5, '0.42 0.49 0.58'),
  ];

  const streamContent = cmds.join('\n');
  const objects: string[] = [
    '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
    '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
    '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 792 612] /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>\nendobj\n',
    '4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n',
    '5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n',
    `6 0 obj\n<< /Length ${Buffer.byteLength(streamContent, 'utf8')} >>\nstream\n${streamContent}\nendstream\nendobj\n`,
  ];

  let body = '%PDF-1.4\n';
  const offsets: number[] = [0];
  for (const obj of objects) {
    offsets.push(Buffer.byteLength(body, 'utf8'));
    body += obj;
  }

  const xrefOffset = Buffer.byteLength(body, 'utf8');
  body += `xref\n0 ${objects.length + 1}\n`;
  body += '0000000000 65535 f \n';
  for (let i = 1; i <= objects.length; i++) {
    body += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  body += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;

  return Buffer.from(body, 'utf8');
}
