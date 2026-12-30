import crypto from 'node:crypto';
import path from 'node:path';

const HIGH_RISK_EXTENSIONS = new Set([
  '.exe', '.dll', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.jse', '.hta', '.msi', '.com', '.pif', '.jar', '.sh', '.elf',
]);

const SUSPICIOUS_EXTENSIONS = new Set([
  '.docm', '.xlsm', '.pptm', '.zip', '.rar', '.7z', '.iso', '.img', '.lnk', '.reg', '.apk', '.py', '.php', '.html', '.svg',
]);

const SAFE_DOC_EXTENSIONS = new Set([
  '.txt', '.csv', '.pdf', '.png', '.jpg', '.jpeg', '.gif', '.webp', '.json', '.md', '.docx', '.xlsx', '.pptx', '.log',
]);

function detectMagicType(buffer: Buffer): { type: string; isExecutableMagic: boolean } {
  if (buffer.length >= 2 && buffer[0] === 0x4d && buffer[1] === 0x5a) {
    return { type: 'Windows PE Executable (MZ)', isExecutableMagic: true };
  }
  if (buffer.length >= 4 && buffer[0] === 0x7f && buffer[1] === 0x45 && buffer[2] === 0x4c && buffer[3] === 0x46) {
    return { type: 'Linux ELF Binary', isExecutableMagic: true };
  }
  if (buffer.length >= 4 && buffer[0] === 0x25 && buffer[1] === 0x50 && buffer[2] === 0x44 && buffer[3] === 0x46) {
    return { type: 'PDF Document', isExecutableMagic: false };
  }
  if (buffer.length >= 4 && buffer[0] === 0x50 && buffer[1] === 0x4b && buffer[2] === 0x03 && buffer[3] === 0x04) {
    return { type: 'ZIP Archive / Office Open XML', isExecutableMagic: false };
  }
  if (buffer.length >= 8 && buffer[0] === 0x89 && buffer[1] === 0x50 && buffer[2] === 0x4e && buffer[3] === 0x47) {
    return { type: 'PNG Image', isExecutableMagic: false };
  }
  if (buffer.length >= 3 && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return { type: 'JPEG Image', isExecutableMagic: false };
  }
  if (buffer.length >= 6 && buffer.subarray(0, 6).toString('ascii').startsWith('GIF8')) {
    return { type: 'GIF Image', isExecutableMagic: false };
  }
  const head = buffer.subarray(0, Math.min(256, buffer.length)).toString('utf8');
  if (head.startsWith('#!')) {
    return { type: 'Shell / Script Executable', isExecutableMagic: true };
  }
  if (/^\s*<!doctype html|<html/i.test(head)) {
    return { type: 'HTML Document', isExecutableMagic: false };
  }
  if (/^\s*[{\[]/.test(head)) {
    return { type: 'JSON Data', isExecutableMagic: false };
  }
  const nonPrintable = [...buffer.subarray(0, Math.min(512, buffer.length))].filter((b) => b < 9 || (b > 13 && b < 32)).length;
  if (buffer.length > 0 && nonPrintable / Math.min(512, buffer.length) > 0.25) {
    return { type: 'Unknown Binary Data', isExecutableMagic: false };
  }
  return { type: 'Plain Text / Source File', isExecutableMagic: false };
}

function byteEntropy(buffer: Buffer): number {
  if (buffer.length === 0) return 0;
  const counts = new Uint32Array(256);
  const sample = buffer.subarray(0, Math.min(buffer.length, 65536));
  for (let i = 0; i < sample.length; i++) counts[sample[i]]++;
  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / sample.length;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

const SUSPICIOUS_STRING_RULES: Array<{ re: RegExp; label: string; weight: number }> = [
  { re: /powershell\s+(-enc|-encodedcommand|-nop|-w\s+hidden)/i, label: 'Obfuscated PowerShell execution flag', weight: 28 },
  { re: /WScript\.Shell|CreateObject\(|Shell\.Application/i, label: 'Windows scripting host automation API', weight: 24 },
  { re: /cmd\.exe\s*\/c/i, label: 'Command shell invocation pattern', weight: 18 },
  { re: /eval\s*\(|Function\s*\(|fromCharCode/i, label: 'Dynamic code evaluation/obfuscation pattern', weight: 20 },
  { re: /base64_decode|atob\s*\(/i, label: 'Encoded payload decoding routine', weight: 16 },
  { re: /curl\s+http|wget\s+http|Invoke-WebRequest|DownloadString/i, label: 'Remote payload download command', weight: 24 },
  { re: /\/bin\/(sh|bash)\s+-i|nc\s+-e|reverse.?shell/i, label: 'Potential reverse-shell command pattern', weight: 30 },
  { re: /HKEY_LOCAL_MACHINE\\.*\\Run|schtasks\s+\/create/i, label: 'Persistence registry or scheduled task reference', weight: 24 },
  { re: /VirtualAlloc|WriteProcessMemory|CreateRemoteThread/i, label: 'Process injection Windows API indicator', weight: 28 },
  { re: /\/JavaScript|\/Launch|\/OpenAction/i, label: 'PDF embedded active action/script dictionary', weight: 22 },
];

export function analyzeFileBuffer(input: { originalName: string; buffer: Buffer; mimeType?: string }) {
  const safeName = path.basename(input.originalName || 'uploaded_file').replace(/[^\w.\- ()]/g, '_').slice(0, 180);
  const ext = path.extname(safeName).toLowerCase() || '(none)';
  const size = input.buffer.length;
  const sha256 = crypto.createHash('sha256').update(input.buffer).digest('hex');
  const entropy = byteEntropy(input.buffer);
  const magic = detectMagicType(input.buffer);

  const indicators: string[] = [];
  let riskScore = 0;

  // Double extension check (e.g., invoice.pdf.exe)
  const parts = safeName.toLowerCase().split('.');
  if (parts.length >= 3) {
    const prevExt = `.${parts[parts.length - 2]}`;
    const lastExt = `.${parts[parts.length - 1]}`;
    if (SAFE_DOC_EXTENSIONS.has(prevExt) && (HIGH_RISK_EXTENSIONS.has(lastExt) || SUSPICIOUS_EXTENSIONS.has(lastExt))) {
      indicators.push(`Double-extension masquerading detected (${prevExt}${lastExt})`);
      riskScore += 38;
    }
  }

  if (HIGH_RISK_EXTENSIONS.has(ext)) {
    indicators.push(`High-risk executable or script extension (${ext})`);
    riskScore += 34;
  } else if (SUSPICIOUS_EXTENSIONS.has(ext)) {
    indicators.push(`Macro-enabled, archive, or active content extension (${ext})`);
    riskScore += 18;
  }

  if (magic.isExecutableMagic) {
    indicators.push(`Executable binary signature detected: ${magic.type}`);
    riskScore += 32;
    if (SAFE_DOC_EXTENSIONS.has(ext)) {
      indicators.push(`File content mismatch: disguised as ${ext} but header matches ${magic.type}`);
      riskScore += 35;
    }
  }

  if (/(invoice|urgent|payroll|password|crack|keygen|patch|update|installer|salary|resume).*\.(exe|bat|ps1|js|vbs|zip|scr)/i.test(safeName)) {
    indicators.push('Suspicious social-engineering filename pattern');
    riskScore += 16;
  }

  if (entropy >= 7.2 && size > 1024) {
    indicators.push(`High Shannon byte entropy (${entropy} bits/byte) indicates possible packing or encryption`);
    riskScore += 20;
  } else if (entropy >= 6.6 && HIGH_RISK_EXTENSIONS.has(ext)) {
    indicators.push(`Elevated entropy (${entropy} bits/byte) on executable file`);
    riskScore += 14;
  }

  if (size === 0) {
    indicators.push('Empty zero-byte file');
    riskScore += 6;
  } else if (size > 8 * 1024 * 1024 && (HIGH_RISK_EXTENSIONS.has(ext) || SUSPICIOUS_EXTENSIONS.has(ext))) {
    indicators.push(`Large suspicious/executable payload (${(size / (1024 * 1024)).toFixed(2)} MB)`);
    riskScore += 10;
  }

  // Static printable string inspection (first 256 KB only, never executed)
  const textSample = input.buffer.subarray(0, Math.min(size, 262144)).toString('latin1');
  let stringHits = 0;
  for (const rule of SUSPICIOUS_STRING_RULES) {
    if (rule.re.test(textSample)) {
      indicators.push(rule.label);
      riskScore += rule.weight;
      stringHits++;
    }
  }

  riskScore = Math.min(100, riskScore);
  let verdict: 'Safe' | 'Suspicious' | 'High Risk' = 'Safe';
  if (riskScore >= 60) verdict = 'High Risk';
  else if (riskScore >= 28) verdict = 'Suspicious';

  const explanation =
    verdict === 'High Risk'
      ? `Static binary and metadata inspection identified ${indicators.length} severe risk indicator(s) (score ${riskScore}/100). The file was analyzed purely in memory and was never executed.`
      : verdict === 'Suspicious'
      ? `File exhibits ${indicators.length} cautionary static characteristic(s) (score ${riskScore}/100). Quarantine and verify origin before opening on an endpoint.`
      : `Static signature, extension, entropy (${entropy} bits/byte), and string checks did not uncover significant malicious indicators.`;

  return {
    filename: safeName,
    extension: ext,
    detectedType: magic.type,
    fileSize: size,
    sha256Hash: sha256,
    entropy,
    verdict,
    riskScore,
    indicators,
    metadata: {
      declaredMimeType: input.mimeType || 'application/octet-stream',
      magicSignature: magic.type,
      entropyBitsPerByte: entropy,
      suspiciousStringHits: stringHits,
      executionSafety: 'Static memory-only inspection (never executed)',
    },
    explanation,
    analyzedAt: new Date().toISOString(),
  };
}
