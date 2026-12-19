// Log secret redactor: masks API keys, e-mail addresses and 16-digit card
// numbers, in that exact order, leaving every other byte untouched.
//
// The text is handled as latin1 so that each byte maps to exactly one
// character: bytes outside the ASCII patterns below (UTF-8 sequences,
// stray high bytes, CRLF, NULs) round-trip unchanged, which keeps the
// output byte-for-byte identical apart from the three redactions.

import { readFileSync, writeFileSync, readdirSync, mkdirSync } from 'node:fs';

const KEY_RE = /(?:sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g;
const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const CARD_RE = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;

// Every character an e-mail match can contain: the local-part class,
// the '@', and the domain class. A match therefore lies wholly inside
// one maximal run of these characters, and runs are separated by
// characters no match can cross.
const EMAIL_RUN = new Uint8Array(256);
for (const ch of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._%+-@') {
  EMAIL_RUN[ch.charCodeAt(0)] = 1;
}

// E-mail stage. Running EMAIL_RE over a whole log is the slow path: the
// pattern can start at almost any word character, so the engine retries
// it at nearly every position. Instead, hop from '@' to '@' with
// indexOf (a fast literal search), widen each hit to its maximal
// EMAIL_RUN run, and run the very same pattern on that short run alone.
// Matches cannot span runs, and inside a run the pattern sees exactly
// the characters it would see in the full text, so the result is
// identical to one global replace -- at a fraction of the cost when
// addresses are sparse, which in logs they are.
function redactEmails(text) {
  let at = text.indexOf('@');
  if (at < 0) return text;
  const parts = [];
  const n = text.length;
  let last = 0; // start of the not-yet-copied span
  let changed = false;
  while (at >= 0) {
    let a = at;
    while (a > last && EMAIL_RUN[text.charCodeAt(a - 1)]) a--;
    let b = at + 1;
    while (b < n && EMAIL_RUN[text.charCodeAt(b)]) b++;
    const run = text.slice(a, b);
    const masked = run.replace(EMAIL_RE, '[EMAIL]');
    if (masked !== run) changed = true;
    parts.push(text.slice(last, a), masked);
    last = b;
    at = text.indexOf('@', b);
  }
  if (!changed) return text;
  parts.push(text.slice(last));
  return parts.join('');
}

function redact(text) {
  // The three stages run in the order the brief fixes: keys, then
  // e-mails, then cards. Each stage sees the previous stage's output,
  // so overlaps resolve exactly as specified.
  // The '_' guard is a cheap literal scan that skips the key pattern
  // entirely on logs with no underscore in them.
  if (text.includes('_')) text = text.replace(KEY_RE, '[KEY]');
  text = redactEmails(text);
  return text.replace(CARD_RE, '[CARD]');
}

const inputDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outputDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';

let names = null;
try {
  names = readdirSync(inputDir).filter((name) => name.endsWith('.in'));
} catch {
  names = null;
}

if (names !== null && names.length > 0) {
  for (const name of names) {
    const raw = readFileSync(`${inputDir}/${name}`, 'latin1');
    const out = redact(raw);
    const target = `${outputDir}/${name.slice(0, -3)}.out`;
    try {
      writeFileSync(target, out, 'latin1');
    } catch (err) {
      if (err.code !== 'ENOENT') throw err;
      mkdirSync(outputDir, { recursive: true });
      writeFileSync(target, out, 'latin1');
    }
  }
} else {
  const raw = readFileSync(0, 'latin1');
  process.stdout.write(Buffer.from(redact(raw), 'latin1'));
}
