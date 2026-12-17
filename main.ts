import fs from 'node:fs';

// Fastest Log Secret Redactor: mask API keys, emails and card numbers,
// in the exact order the brief specifies, leaving every other byte untouched.
function redact(text: string): string {
  let out = text.replace(/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g, '[KEY]');
  out = out.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[EMAIL]');
  out = out.replace(/\b(?:\d{4}[- ]?){3}\d{4}\b/g, '[CARD]');
  return out;
}

// latin1 keeps a 1:1 byte mapping, so non-sensitive bytes round-trip exactly.
const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
let names: string[] = [];
try {
  names = fs.readdirSync(inDir).filter((n) => n.endsWith('.in'));
} catch {}
if (names.length) {
  fs.mkdirSync(outDir, { recursive: true });
  for (const name of names) {
    const text = fs.readFileSync(inDir + '/' + name, 'latin1');
    fs.writeFileSync(outDir + '/' + name.replace(/\.in$/, '.out'), redact(text), 'latin1');
  }
} else {
  process.stdout.write(redact(fs.readFileSync(0, 'latin1')));
}
