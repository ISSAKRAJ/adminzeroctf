/**
 * Zero-dependency Landscape Letter (792 x 612 pt) %PDF-1.4 Certificate generator
 * styled for GlitchGo (MSME Registered Startup • UDYAM-AP-17-0080333)
 * with Deep Forest Green, Warm Ivory parchment, Metallic Gold borders,
 * right-side layered diagonal green & gold ribbons, and Founder Issak Raj's signature.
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

function textAt(
  text: string,
  x: number,
  y: number,
  font: 'F1' | 'F2' | 'F3' | 'F4' | 'F5',
  size: number,
  rgb: string,
  charSpacing = 0
): string {
  const lines = [`${rgb} rg`, 'BT', `/${font} ${size} Tf`];
  if (charSpacing > 0) lines.push(`${charSpacing} Tc`);
  lines.push(`1 0 0 1 ${x} ${y} Tm`);
  lines.push(`(${escapePdfText(text)}) Tj`);
  if (charSpacing > 0) lines.push('0 Tc');
  lines.push('ET');
  return lines.join('\n');
}

function wrapSerifLines(text: string, maxChars = 66): string[] {
  const words = String(text || '').split(/\s+/).filter(Boolean);
  const out: string[] = [];
  let cur = '';
  for (const w of words) {
    if (!cur) cur = w;
    else if (cur.length + 1 + w.length <= maxChars) cur += ' ' + w;
    else {
      out.push(cur);
      cur = w;
    }
  }
  if (cur) out.push(cur);
  return out;
}

function formatConferredDate(iso: string): string {
  const parsed = new Date(iso || Date.now());
  const d = Number.isNaN(parsed.getTime()) ? new Date() : parsed;
  const day = d.getUTCDate();
  const mod100 = day % 100;
  const suffix =
    mod100 >= 11 && mod100 <= 13
      ? 'th'
      : day % 10 === 1
      ? 'st'
      : day % 10 === 2
      ? 'nd'
      : day % 10 === 3
      ? 'rd'
      : 'th';
  const months = [
    'January', 'February', 'March', 'April', 'May', 'June',
    'July', 'August', 'September', 'October', 'November', 'December',
  ];
  return `Conferred this ${day}${suffix} day of ${months[d.getUTCMonth()]}, ${d.getUTCFullYear()}.`;
}

export function buildCertificatePdf(data: CertificatePdfParams): Buffer {
  const isMerit = data.tier === 'MERIT_TOP5';
  const recipientName = (data.fullName || data.handle || 'Challenger').trim().slice(0, 60);
  const nameSize = recipientName.length > 26 ? 26 : recipientName.length > 18 ? 31 : 36;
  const conferredLine = formatConferredDate(data.issuedAt);

  const kickerText = 'GLITCHGO  |  GOVT. OF INDIA MSME STARTUP (UDYAM-AP-17-0080333)';
  const mainTitle = 'CERTIFICATE';
  const subTitle = isMerit
    ? `OF MERIT  -  TOP 5 WINNER (RANK #${data.rank || 1})`
    : 'OF PARTICIPATION';

  const bodyText = isMerit
    ? `has earned Rank #${data.rank || 1} in the ZeroBreak CTF Season 01 AI Security Challenge hosted by GlitchGo (AdminZero Cloud AI Privacy Gateway), scoring ${data.totalPoints} / 1050 PTS with ${data.flagsCaptured}/6 security gates breached and ${data.firstBloods} First Bloods. This Certificate of Merit recognizes elite red-team excellence alongside Original GlitchGo Hall of Fame & Wajo AI Rewards.`
    : `has successfully competed in the ZeroBreak CTF Season 01 AI Security Challenge hosted by GlitchGo (AdminZero Cloud AI Privacy Gateway), executing live adversarial testing against OWASP LLM Top 10 (2026) and India DPDP Rules (2025) defenses with ${data.totalPoints} / 1050 PTS and ${data.flagsCaptured}/6 security gates breached.`;

  const bodyLines = wrapSerifLines(bodyText, 66);

  // Palette matching classic Forest Green, Warm Ivory & Metallic Gold diagonal ribbon design
  const forestDeep = '0.024 0.212 0.110';   // #06361C
  const emeraldMid = '0.047 0.341 0.176';   // #0C572D
  const emeraldBright = '0.067 0.435 0.220'; // #116F38
  const pineDark = '0.016 0.149 0.075';     // #042613
  const creamFill = '0.992 0.984 0.949';    // #FDFBF2
  const goldRich = '0.804 0.643 0.255';     // #CDA441
  const goldBright = '0.886 0.745 0.357';   // #E2BE5B
  const goldShadow = '0.675 0.510 0.165';   // #AC822A
  const inkDark = '0.110 0.145 0.125';      // #1C2520
  const inkMuted = '0.320 0.365 0.340';     // #525D57

  const cmds: string[] = [
    // 1. Deep Forest Green outer canvas (0..792 x 0..612)
    `${forestDeep} rg`,
    '0 0 792 612 re f',

    // 2. Outer Gold Border Backing + Warm Cream Sheet (inset inside Forest margin)
    `${goldBright} rg`,
    '26 26 740 560 re f',
    `${creamFill} rg`,
    '33 33 726 546 re f',

    // 3. Thin Gold inner border frame (right side tucks cleanly behind overlapping diagonal sashes)
    `1.1 w ${goldRich} RG`,
    '43 43 706 526 re S',

    // 4. Right-Side Layered Diagonal Sashes (drawn flush to page edges with parallel slopes)
    // 4A. Upper-right diagonal sash entering cleanly from top edge (588, 612) -> right edge (792, 233)
    `${goldBright} rg`,
    '588 612 m 595 612 l 792 246 l 792 233 l h f',
    `${pineDark} rg`,
    '595 612 m 792 246 l 792 612 l h f',
    `${emeraldMid} rg`,
    '634 612 m 700 612 l 792 441 l 792 318 l h f',
    `${emeraldBright} rg`,
    '714 612 m 762 612 l 792 556 l 792 467 l h f',

    // 4B. Lower-right overlapping sash entering from bottom edge (570, 0) -> right edge (792, 411)
    //     Crosses cleanly in front of 4A at (744, 322), forming a crisp chevron point
    `${goldBright} rg`,
    '570 0 m 578 0 l 792 396 l 792 411 l h f',
    `${pineDark} rg`,
    '578 0 m 792 0 l 792 396 l h f',
    `${emeraldMid} rg`,
    '618 0 m 660 0 l 792 244 l 792 322 l h f',
    `${forestDeep} rg`,
    '660 0 m 694 0 l 792 181 l 792 244 l h f',

    // Metallic Gold corner ribbon sweeps along bottom-right sash
    `${goldRich} rg`,
    '694 0 m 792 0 l 792 181 l h f',
    `${goldBright} rg`,
    '716 0 m 772 0 l 792 37 l 792 141 l h f',
    `${goldShadow} rg`,
    '772 0 m 792 0 l 792 37 l h f',

    // 5. Left-Aligned Classical Editorial Typography (safe x = 78..565)
    // Header kicker & bold deep-green CERTIFICATE title
    textAt(kickerText, 78, 520, 'F1', 10.5, inkDark, 1.4),
    textAt(mainTitle, 76, 476, 'F2', 35, forestDeep, 1.0),
    textAt(subTitle, 78, 451, 'F2', 11.5, isMerit ? goldShadow : emeraldMid, 1.2),

    // "This certifies that" italic line
    textAt('This certifies that', 78, 412, 'F3', 14, inkDark),

    // Large calligraphic deep forest green Recipient Name + Handle
    textAt(recipientName, 78, 360, 'F4', nameSize, forestDeep),
    textAt(`Hacker Handle: @${data.handle}   |   glitchgo.tech`, 80, 336, 'F3', 10.5, inkMuted),

    // Subtle gold accent underline beneath name block
    `1.2 w ${goldRich} RG`,
    '78 326 m 430 326 l S',
  ];

  // Editorial recognition paragraph
  let bodyY = 300;
  for (const line of bodyLines) {
    cmds.push(textAt(line, 78, bodyY, 'F1', 11.2, inkDark));
    bodyY -= 16;
  }
  cmds.push(textAt(conferredLine, 78, bodyY - 4, 'F3', 11.2, inkDark));

  // Signature block (Founder ISSAK RAJ — GlitchGo MSME Startup)
  cmds.push(
    `0.9 w ${goldRich} RG`,
    '78 134 m 270 134 l S',
    textAt('ISSAK RAJ', 78, 114, 'F2', 14, forestDeep, 0.8),
    textAt('Founder, GlitchGo (Govt. of India MSME Startup)', 78, 97, 'F3', 10.5, inkDark),
    textAt('Udyam No: UDYAM-AP-17-0080333  |  teamglitchgo@gmail.com  |  https://www.glitchgo.tech/', 78, 80, 'F1', 8.5, inkMuted),

    // Cryptographic Verification ID tucked cleanly in bottom-left inside ivory border
    textAt(`Credential ID: ${data.certificateId}   |   Verify: ${data.verifyUrl}`, 78, 53, 'F1', 8.2, inkMuted)
  );

  const streamContent = cmds.join('\n');
  const objects: string[] = [
    '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
    '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
    '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 792 612] /Resources << /Font << /F1 4 0 R /F2 5 0 R /F3 6 0 R /F4 7 0 R /F5 8 0 R >> >> /Contents 9 0 R >>\nendobj\n',
    '4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Times-Roman >>\nendobj\n',
    '5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Times-Bold >>\nendobj\n',
    '6 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Times-Italic >>\nendobj\n',
    '7 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Times-BoldItalic >>\nendobj\n',
    '8 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n',
    `9 0 obj\n<< /Length ${Buffer.byteLength(streamContent, 'utf8')} >>\nstream\n${streamContent}\nendstream\nendobj\n`,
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
