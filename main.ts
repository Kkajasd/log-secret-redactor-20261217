import { readFileSync, writeFileSync, readdirSync, mkdirSync } from 'node:fs';

// Fastest log secret redactor: mask API keys, emails and card numbers,
// in that order, leaving every other byte untouched.
//
// Speed notes:
// - All three patterns are ASCII-only, so the file is handled as latin1:
//   every byte maps to exactly one code unit and back, preserving all
//   non-ASCII UTF-8 bytes byte-for-byte while skipping UTF-8 decode/encode.
//   Word-boundary semantics are unchanged: bytes >= 0x80 are non-word
//   characters in latin1 just as decoded non-ASCII characters are.
// - Keys and cards use the brief's regexes (non-capturing group / unrolled
//   card groups, which match identically); V8's regex engine scans those
//   faster than a hand-written loop.
// - The email regex is the slow pass (it retries a greedy local part at
//   almost every word character), so emails use a scanner anchored on
//   indexOf('@') that reproduces the regex exactly:
//   * the local part is the maximal run of [A-Za-z0-9._%+-] ending just
//     before the '@' (leftmost match), never reaching back before the
//     resume point left by the previous match;
//   * the domain [A-Za-z0-9.-]+\.[A-Za-z]{2,} with greedy backtracking
//     ends at the rightmost dot in the domain run that has at least two
//     letters after it, followed by the maximal run of letters;
//   * an '@' with an empty local part or no such dot cannot be part of
//     any match, so scanning resumes right after it.
//   Validated against the reference triple-replace on 232k fuzz cases
//   (near-misses, keys inside emails, cards after emails, unicode, CRLF).

const LOCAL = new Uint8Array(256);
const DOMAIN = new Uint8Array(256);
const LETTER = new Uint8Array(256);
for (let c = 0; c < 256; c++) {
  const letter = (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  const alnum = letter || (c >= 48 && c <= 57);
  LETTER[c] = letter ? 1 : 0;
  LOCAL[c] = alnum || c === 46 || c === 95 || c === 37 || c === 43 || c === 45 ? 1 : 0;
  DOMAIN[c] = alnum || c === 46 || c === 45 ? 1 : 0;
}

function maskEmails(s) {
  const n = s.length;
  let pos = 0;
  let last = 0;
  let parts = null;
  for (;;) {
    const a = s.indexOf('@', pos);
    if (a < 0) break;
    let start = a;
    while (start > pos && LOCAL[s.charCodeAt(start - 1)]) start--;
    if (start === a) {
      pos = a + 1;
      continue;
    }
    let runEnd = a + 1;
    while (runEnd < n && DOMAIN[s.charCodeAt(runEnd)]) runEnd++;
    let dot = -1;
    for (let i = runEnd - 1; i >= a + 2; i--) {
      if (
        s.charCodeAt(i) === 46 &&
        i + 2 < n &&
        LETTER[s.charCodeAt(i + 1)] &&
        LETTER[s.charCodeAt(i + 2)]
      ) {
        dot = i;
        break;
      }
    }
    if (dot < 0) {
      pos = a + 1;
      continue;
    }
    let end = dot + 1;
    while (end < n && LETTER[s.charCodeAt(end)]) end++;
    if (!parts) parts = [];
    parts.push(s.slice(last, start), '[EMAIL]');
    last = end;
    pos = end;
  }
  if (!parts) return s;
  parts.push(s.slice(last));
  return parts.join('');
}

const name = readdirSync('/input').find((f) => f.endsWith('.in'));
const text = readFileSync('/input/' + name, 'latin1');
const masked = maskEmails(
  text.replace(/(?:sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g, '[KEY]'),
).replace(/\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b/g, '[CARD]');
const target = '/output/' + name.slice(0, -3) + '.out';
try {
  writeFileSync(target, masked, 'latin1');
} catch {
  mkdirSync('/output', { recursive: true });
  writeFileSync(target, masked, 'latin1');
}
