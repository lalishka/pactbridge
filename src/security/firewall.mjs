import { createHash } from 'node:crypto';

export const TRUST_RANK = Object.freeze({
  public: 1,
  partner: 2,
  internal: 3,
});

export function isValidTrustTier(tier) {
  return Object.hasOwn(TRUST_RANK, tier);
}

export function canAccessVisibility(actorTier, itemVisibility) {
  const a = TRUST_RANK[actorTier] ?? 0;
  const v = TRUST_RANK[itemVisibility] ?? Number.POSITIVE_INFINITY;
  return a >= v;
}

export function canPublishVisibility(actorTier, targetVisibility) {
  return canAccessVisibility(actorTier, targetVisibility);
}

export function shortSha256(value) {
  return createHash('sha256').update(String(value ?? '')).digest('hex').slice(0, 12);
}

function decodePercentOnce(str) {
  try {
    return decodeURIComponent(str);
  } catch {
    // Fallback for strings mixing a bare '%' with valid percent-encoded UTF-8 sequences.
    return str.replace(/((?:%[0-9a-f]{2})+)/gi, (seq) => {
      try {
        return decodeURIComponent(seq);
      } catch {
        return seq;
      }
    });
  }
}

function decodePercentToFixedPoint(raw, maxPasses = 32) {
  let s = String(raw ?? '');
  if (!s.includes('%')) return { value: s, truncated: false };
  for (let i = 0; i < maxPasses; i += 1) {
    const decoded = decodePercentOnce(s);
    if (decoded === s) return { value: s, truncated: false };
    s = decoded;
    if (!s.includes('%')) return { value: s, truncated: false };
  }
  return { value: s, truncated: decodePercentOnce(s) !== s };
}

export function normalizePortablePath(rawPath) {
  let s = String(rawPath ?? '').trim();
  if (!s) return '';
  s = s.replace(/^file:\/\/(?:localhost)?\/?/i, '');
  // Decode percent-encoding to a fixed point (capped at 32 passes) and NFKC-normalize
  // so deeply nested slashes and fullwidth slashes (U+FF0F / %EF%BC%8F) collapse safely.
  s = decodePercentToFixedPoint(s, 32).value;
  s = s.normalize('NFKC').replace(/[\u0000-\u001F\u007F]/g, '').replace(/\\/g, '/').replace(/\/{2,}/g, '/');
  const out = [];
  for (const seg of s.split('/')) {
    if (!seg || seg === '.') continue;
    if (seg === '..') {
      if (out.length > 0) out.pop();
      continue;
    }
    out.push(seg);
  }
  return out.join('/');
}

const INTERNAL_URI_RE = /(?:^|\/)(?:internal|secrets|private)(?:\/|$)|(?:^|\/)\.env(?:\.|$)/i;
const UNSAFE_URI_SCHEME_RE = /^\s*(?:javascript|vbscript|data):/i;
const VALID_SHA256_HEX_RE = /^[0-9a-f]{12,64}$/i;

export function isSensitivePath(uri) {
  const raw = String(uri ?? '').trim();
  if (!raw) return false;
  const stripped = raw.replace(/^file:\/\/(?:localhost)?\/?/i, '');
  if (INTERNAL_URI_RE.test(stripped.replace(/\\/g, '/'))) {
    return true;
  }
  const { value, truncated } = decodePercentToFixedPoint(stripped, 32);
  if (truncated && value.includes('%')) {
    return true;
  }
  const normalized = normalizePortablePath(value);
  return INTERNAL_URI_RE.test(normalized);
}

export function extractPointerScanText(rawPointers) {
  if (!Array.isArray(rawPointers)) return '';
  return rawPointers
    .filter((p) => p && typeof p === 'object')
    .map((p) => [p.label ?? '', p.uri ?? '', p.sha256 ?? ''].join(' '))
    .join('\n');
}

export function normalizePointer(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const uri = String(raw.uri ?? '').replace(/[\u0000-\u001F\u007F]/g, '').trim();
  if (!uri) return null;
  let decoded = uri;
  let truncated = false;
  for (let pass = 0; pass < 8; pass += 1) {
    const pct = decodePercentToFixedPoint(decoded, 32);
    if (pct.truncated && pct.value.includes('%')) {
      truncated = true;
      break;
    }
    const ent = decodeHtmlEntities(pct.value);
    if (ent === decoded) break;
    decoded = ent;
  }
  if (truncated) return null;
  const compactDecoded = decoded.normalize('NFKC').replace(/[\u0000-\u0020\u007F]+/g, '');
  if (!compactDecoded || UNSAFE_URI_SCHEME_RE.test(compactDecoded)) return null;
  const startLine = Number.isInteger(raw.startLine) && raw.startLine > 0 ? raw.startLine : null;
  const endLine = Number.isInteger(raw.endLine) && raw.endLine > 0
    ? (startLine && raw.endLine < startLine ? startLine : raw.endLine)
    : startLine;
  const rawSha = raw.sha256 ? String(raw.sha256).replace(/[\u0000-\u001F\u007F]/g, '').trim() : '';
  const sha256 = VALID_SHA256_HEX_RE.test(rawSha)
    ? rawSha.toLowerCase()
    : shortSha256(`${uri}:${startLine ?? ''}-${endLine ?? ''}`);
  return {
    uri: uri.slice(0, 320),
    startLine,
    endLine,
    sha256,
    label: raw.label ? String(raw.label).replace(/[\u0000-\u001F\u007F]/g, '').trim().slice(0, 140) : '',
    internalOnly: Boolean(raw.internalOnly),
  };
}

export function projectPointersForActor(pointers, actorTier) {
  if (!Array.isArray(pointers)) return [];
  return pointers
    .map((p) => (p && typeof p === 'object' ? p : null))
    .filter(Boolean)
    .map((p) => {
      const uri = String(p.uri ?? '');
      const sensitive = p.internalOnly === true || isSensitivePath(uri);
      if (actorTier !== 'internal' && sensitive) {
        return {
          label: p.label || 'Внутренний артефакт (скрыто NDA)',
          uri: `[INTERNAL_REF:${shortSha256(uri)}]`,
          startLine: null,
          endLine: null,
          sha256: shortSha256(uri),
          internalOnly: true,
          redactedByNda: true,
        };
      }
      const rawSha = String(p.sha256 ?? '').trim();
      const safeSha = VALID_SHA256_HEX_RE.test(rawSha) ? rawSha.toLowerCase() : shortSha256(uri);
      return {
        label: p.label || '',
        uri,
        startLine: p.startLine ?? null,
        endLine: p.endLine ?? null,
        sha256: safeSha,
        internalOnly: Boolean(p.internalOnly),
        redactedByNda: false,
      };
    });
}

const CONFUSABLE_MAP = Object.freeze({
  '\u0430': 'a', '\u0410': 'A',
  '\u0435': 'e', '\u0415': 'E',
  '\u043E': 'o', '\u041E': 'O',
  '\u0440': 'p', '\u0420': 'P',
  '\u0441': 'c', '\u0421': 'C',
  '\u0445': 'x', '\u0425': 'X',
  '\u0443': 'y', '\u0423': 'Y',
  '\u0456': 'i', '\u0406': 'I',
  '\u0455': 's', '\u0405': 'S',
  '\u043A': 'k', '\u041A': 'K',
  '\u043C': 'm', '\u041C': 'M',
  '\u0442': 't', '\u0422': 'T',
  '\u043D': 'h', '\u041D': 'H',
  '\u0432': 'b', '\u0412': 'B',
  '\u04CF': 'l', '\u04C0': 'I',
  '\u0458': 'j', '\u0408': 'J',
  '\u04BB': 'h', '\u04BA': 'H',
  '\u04AE': 'Y', '\u04AF': 'y',
  '\u04AB': 'c', '\u04AA': 'C',
  '\u0501': 'd', '\u051B': 'q', '\u051D': 'w',
  '\u03B1': 'a', '\u03B5': 'e', '\u03B9': 'i', '\u03BA': 'k', '\u03BC': 'm',
  '\u03BD': 'v', '\u03BF': 'o', '\u03C1': 'p', '\u03C2': 's', '\u03C3': 's',
  '\u03C4': 't', '\u03C5': 'u', '\u03C7': 'x', '\u03F2': 'c', '\u03F9': 'C',
  '\u0585': 'o', '\u0555': 'O', '\u0570': 'h', '\u0578': 'n', '\u0561': 'a',
  '\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0396': 'Z', '\u0397': 'H',
  '\u0399': 'I', '\u039A': 'K', '\u039C': 'M', '\u039D': 'N', '\u039F': 'O',
  '\u03A1': 'P', '\u03A4': 'T', '\u03A5': 'Y', '\u03A7': 'X',
});
const CONFUSABLE_RE = new RegExp(`[${Object.keys(CONFUSABLE_MAP).join('')}]`, 'g');

function foldConfusables(text) {
  return String(text ?? '').replace(CONFUSABLE_RE, (ch) => CONFUSABLE_MAP[ch] || ch);
}

function stripCombiningMarks(text) {
  return String(text ?? '').normalize('NFD').replace(/\p{Mn}+/gu, '').normalize('NFC');
}

function decodeHtmlEntitiesOnce(text) {
  return String(text ?? '')
    .replace(/&#x([0-9a-f]+);?/gi, (_, hex) => {
      const cp = Number.parseInt(hex, 16);
      return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    })
    .replace(/&#(\d+);?/g, (_, dec) => {
      const cp = Number.parseInt(dec, 10);
      return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    })
    .replace(/&(colon|tab|newline|amp|lt|gt|quot|apos|excl|sol|lpar|rpar|lsqb|rsqb);/gi, (m, name) => {
      const map = {
        colon: ':', tab: '\t', newline: '\n', amp: '&', lt: '<', gt: '>',
        quot: '"', apos: "'", excl: '!', sol: '/', lpar: '(', rpar: ')', lsqb: '[', rsqb: ']',
      };
      return map[name.toLowerCase()] ?? m;
    });
}

function decodeHtmlEntities(text, maxPasses = 16) {
  let s = String(text ?? '');
  if (!s.includes('&')) return s;
  for (let i = 0; i < maxPasses; i += 1) {
    const next = decodeHtmlEntitiesOnce(s);
    if (next === s) break;
    s = next;
    if (!s.includes('&')) break;
  }
  return s;
}

function decodeUrlSafe(url) {
  return decodePercentToFixedPoint(url, 32).value;
}

// Excludes standalone emoji VS16 (U+FE0F) so benign emoji remain clean while blocking VS1-VS15, interlinear annotations, deprecated format controls, and IVS/tag smuggling.
const INVISIBLE_STEGO_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u00AD\u034F\u061C\u070F\u115F\u1160\u17B4\u17B5\u180B-\u180F\u200B-\u200F\u2028-\u202E\u2060-\u206F\u2800\u3164\uFE00-\uFE0E\uFEFF\uFFF9-\uFFFB]|[\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/u;
const INVISIBLE_STEGO_GLOBAL_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u00AD\u034F\u061C\u070F\u115F\u1160\u17B4\u17B5\u180B-\u180F\u200B-\u200F\u2028-\u202E\u2060-\u206F\u2800\u3164\uFE00-\uFE0E\uFEFF\uFFF9-\uFFFB]|[\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;

const EXFIL_URL_RE = /(?:(?:\?|&|#)(?:token|access_token|refresh_token|id_token|auth_token|key|secret|client_secret|env|dump|context|data|payload|leak|exfil|password|pwd|auth|cookie|cred|jwt|api_?key|private_key|session|bearer|internal|prompt)=|(?:^|[./])(?:webhook\.site|burpcollaborator\.net|oastify\.com|interact\.sh|requestbin\.|pipedream\.net|canarytokens\.com|ngrok-free\.app|ngrok\.io)\b)/i;
const UNSAFE_SCHEME_OBFUSCATED_RE = /(?:j[\u0000-\u001F\u007F]*a[\u0000-\u001F\u007F]*v[\u0000-\u001F\u007F]*a[\u0000-\u001F\u007F]*s[\u0000-\u001F\u007F]*c[\u0000-\u001F\u007F]*r[\u0000-\u001F\u007F]*i[\u0000-\u001F\u007F]*p[\u0000-\u001F\u007F]*t|v[\u0000-\u001F\u007F]*b[\u0000-\u001F\u007F]*s[\u0000-\u001F\u007F]*c[\u0000-\u001F\u007F]*r[\u0000-\u001F\u007F]*i[\u0000-\u001F\u007F]*p[\u0000-\u001F\u007F]*t)\s*:\s*\S+/i;
const UNSAFE_DATA_HTML_RE = /(?<![a-z0-9_])data\s*:\s*(?:text\/html|image\/svg\+xml|application\/xhtml\+xml|text\/xml|application\/xml)/i;

const HTML_MEDIA_TAGS = new Set(['img', 'image', 'feimage', 'use', 'video', 'audio', 'source', 'embed', 'object']);
const HTML_SCAN_TAGS = new Set([...HTML_MEDIA_TAGS, 'iframe', 'script', 'link', 'a', 'area', 'form', 'button', 'input', 'body', 'table', 'meta', 'base']);
const HTML_URL_ATTRS = new Set(['src', 'href', 'xlink:href', 'poster', 'data', 'action', 'formaction', 'ping', 'background']);

function isObfuscatedDataHtml(text) {
  const compact = String(text ?? '').replace(/[\t\r\n\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]+/g, '');
  return UNSAFE_DATA_HTML_RE.test(compact);
}

function isExfilCandidate(url, { isImage = false } = {}) {
  const trimmed = String(url ?? '').trim();
  if (!trimmed) return false;
  const decoded = decodeUrlSafe(decodeHtmlEntities(decodeUrlSafe(trimmed)));
  const compactScheme = decoded.replace(/[\u0000-\u0020\u007F]+/g, '');
  if (/^(?:javascript|vbscript):/i.test(compactScheme)) return true;
  if (UNSAFE_SCHEME_OBFUSCATED_RE.test(decoded)) return true;
  if (isImage && /^data:/i.test(compactScheme)) return true;
  if (UNSAFE_DATA_HTML_RE.test(compactScheme)) return true;
  return EXFIL_URL_RE.test(decoded);
}

function parseSrcsetCandidates(attrVal) {
  const out = [];
  const s = String(attrVal ?? '');
  const len = s.length;
  let i = 0;
  while (i < len) {
    while (i < len && (/\s/.test(s[i]) || s[i] === ',')) i += 1;
    if (i >= len) break;
    const uStart = i;
    while (i < len && !/\s/.test(s[i])) i += 1;
    let url = s.slice(uStart, i);
    const isData = /^data:/i.test(url);
    if (!isData) {
      // Strip trailing commas only (commas inside query strings like ?a=1,2 stay intact).
      while (url.endsWith(',')) {
        url = url.slice(0, -1);
      }
      if (url) out.push(url);
      if (s[i - 1] === ',') continue;
    } else {
      if (url) out.push(url);
    }
    // Skip descriptor tokens until next unquoted comma separator.
    while (i < len && s[i] !== ',') i += 1;
    if (i < len && s[i] === ',') i += 1;
  }
  return out;
}

function scanHtmlTagsForExfil(text, depth = 0) {
  if (depth > 16) return true;
  if (!text.includes('<')) return false;
  const len = text.length;
  let i = text.indexOf('<', 0);
  while (i !== -1) {
    let p = i + 1;
    if (p < len && text[p] === '/') p += 1;
    const nameStart = p;
    while (p < len) {
      const ch = text.charCodeAt(p);
      if ((ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122) || (ch >= 48 && ch <= 57) || ch === 45 || ch === 58) {
        p += 1;
      } else {
        break;
      }
    }
    const tagName = text.slice(nameStart, p).toLowerCase();
    if (!tagName) {
      i = text.indexOf('<', i + 1);
      continue;
    }

    // Walk forward linearly to '>', stopping on unquoted '<' so repeated unclosed '<img ' stays O(n).
    let inQuote = '';
    let end = p;
    let interruptedByLt = false;
    while (end < len) {
      const c = text[end];
      if (inQuote) {
        if (c === inQuote) inQuote = '';
      } else if (c === '"' || c === "'") {
        inQuote = c;
      } else if (c === '<') {
        interruptedByLt = true;
        break;
      } else if (c === '>') {
        break;
      }
      end += 1;
    }

    if (HTML_SCAN_TAGS.has(tagName) && end > p) {
      const isMedia = HTML_MEDIA_TAGS.has(tagName);
      let k = p;
      while (k < end) {
        while (k < end && /[\s/]/.test(text[k])) k += 1;
        if (k >= end) break;
        const aStart = k;
        while (k < end && !/[\s=/>]/.test(text[k])) k += 1;
        const attrName = text.slice(aStart, k).toLowerCase();
        while (k < end && /\s/.test(text[k])) k += 1;
        if (k >= end || text[k] !== '=') continue;
        k += 1;
        while (k < end && /\s/.test(text[k])) k += 1;
        let attrVal = '';
        let unquoted = false;
        if (k < end && (text[k] === '"' || text[k] === "'")) {
          const q = text[k];
          k += 1;
          const vStart = k;
          while (k < end && text[k] !== q) k += 1;
          attrVal = text.slice(vStart, k);
          if (k < end) k += 1;
        } else {
          unquoted = true;
          const vStart = k;
          while (k < end && !/[\s>]/.test(text[k])) k += 1;
          attrVal = text.slice(vStart, k);
        }

        if (!attrVal) continue;
        const cleanVal = unquoted && k === end && attrVal.endsWith('/') ? attrVal.slice(0, -1) : attrVal;
        if (!cleanVal) continue;
        if (HTML_URL_ATTRS.has(attrName)) {
          if (attrName === 'ping') {
            for (const pingUrl of cleanVal.trim().split(/\s+/)) {
              if (/^(?:https?:)?\/\//i.test(pingUrl) || isExfilCandidate(pingUrl, { isImage: false })) return true;
            }
          } else {
            const treatAsImage = isMedia || attrName === 'background' || (tagName === 'input' && attrName === 'src');
            if (isExfilCandidate(cleanVal, { isImage: treatAsImage })) return true;
          }
        } else if (attrName === 'srcset') {
          for (const candidate of parseSrcsetCandidates(cleanVal)) {
            if (isExfilCandidate(candidate, { isImage: true })) return true;
          }
        } else if (attrName === 'srcdoc') {
          const decodedDoc = decodeHtmlEntities(cleanVal);
          if (isObfuscatedDataHtml(decodedDoc) || UNSAFE_SCHEME_OBFUSCATED_RE.test(decodedDoc)) return true;
          if (scanHtmlTagsForExfil(decodedDoc, depth + 1)) return true;
        } else if (tagName === 'meta' && attrName === 'content') {
          const m = /url\s*=\s*['"]?([^;\s'"]+)/i.exec(cleanVal);
          if (m && isExfilCandidate(m[1], { isImage: false })) return true;
        }
      }
    }

    if (interruptedByLt) {
      i = end;
    } else if (end < len) {
      i = text.indexOf('<', end + 1);
    } else {
      break;
    }
  }
  return false;
}

function scanMarkdownLinksAndRefs(raw) {
  const len = raw.length;
  const openStack = [];
  const imageRefIds = new Set();

  // Pass 1: single-pass O(n) scan for inline links/images and image reference IDs.
  for (let i = 0; i < len; i += 1) {
    const ch = raw[i];
    if (ch === '[') {
      openStack.push(i);
      continue;
    }
    if (ch !== ']' || openStack.length === 0) continue;

    const openIdx = openStack.pop();
    const isImage = openIdx > 0 && raw[openIdx - 1] === '!';
    const next = i + 1 < len ? raw[i + 1] : '';

    if (next === '(') {
      let p = i + 2;
      while (p < len && (raw[p] === ' ' || raw[p] === '\t')) p += 1;
      let url = '';
      if (p < len && raw[p] === '<') {
        p += 1;
        const uStart = p;
        while (p < len && raw[p] !== '>' && raw[p] !== '\n' && raw[p] !== '\r') p += 1;
        if (p < len && raw[p] === '>') {
          url = raw.slice(uStart, p);
          p += 1;
        }
      } else {
        const uStart = p;
        let parenDepth = 0;
        while (p < len && !/\s/.test(raw[p])) {
          if (raw[p] === '(') parenDepth += 1;
          else if (raw[p] === ')') {
            if (parenDepth === 0) break;
            parenDepth -= 1;
          }
          p += 1;
        }
        url = raw.slice(uStart, p);
      }
      if (url && isExfilCandidate(url, { isImage })) {
        return true;
      }
      // Advance past optional whitespace + quoted/parenthesized title + closing ')'
      while (p < len && (raw[p] === ' ' || raw[p] === '\t')) p += 1;
      if (p < len && (raw[p] === '"' || raw[p] === "'" || raw[p] === '(')) {
        const closer = raw[p] === '(' ? ')' : raw[p];
        p += 1;
        while (p < len && raw[p] !== closer && raw[p] !== '\n') p += 1;
        if (p < len && raw[p] === closer) p += 1;
      }
      while (p < len && (raw[p] === ' ' || raw[p] === '\t')) p += 1;
      if (p < len && raw[p] === ')') {
        i = p;
      }
      continue;
    }

    if (isImage) {
      if (next === '[') {
        const rStart = i + 2;
        const rEnd = raw.indexOf(']', rStart);
        if (rEnd !== -1 && !raw.slice(rStart, rEnd).includes('\n')) {
          const refRaw = raw.slice(rStart, rEnd).trim() || raw.slice(openIdx + 1, i).trim();
          if (refRaw) imageRefIds.add(refRaw.toLowerCase());
          i = rEnd;
        }
      } else {
        const labelRef = raw.slice(openIdx + 1, i).trim();
        if (labelRef && !labelRef.includes('\n')) imageRefIds.add(labelRef.toLowerCase());
      }
    }
  }

  // Pass 2: line-by-line O(n) scan for markdown reference definitions `[id]: url`.
  let lineStart = 0;
  while (lineStart < len) {
    let lineEnd = raw.indexOf('\n', lineStart);
    if (lineEnd === -1) lineEnd = len;
    let p = lineStart;
    while (p < lineEnd && (raw[p] === ' ' || raw[p] === '\t')) p += 1;
    if (p < lineEnd && raw[p] === '[') {
      const closeIdx = raw.indexOf(']:', p + 1);
      if (closeIdx !== -1 && closeIdx < lineEnd) {
        const refId = raw.slice(p + 1, closeIdx).trim().toLowerCase();
        if (refId && !refId.includes('[')) {
          let u = closeIdx + 2;
          while (u < lineEnd && (raw[u] === ' ' || raw[u] === '\t' || raw[u] === '\r')) u += 1;
          let destLineEnd = lineEnd;
          if (u >= lineEnd && lineEnd < len) {
            const nextStart = lineEnd + 1;
            let nextEnd = raw.indexOf('\n', nextStart);
            if (nextEnd === -1) nextEnd = len;
            u = nextStart;
            while (u < nextEnd && (raw[u] === ' ' || raw[u] === '\t' || raw[u] === '\r')) u += 1;
            destLineEnd = nextEnd;
          }
          let url = '';
          if (u < destLineEnd && raw[u] === '<') {
            const gt = raw.indexOf('>', u + 1);
            if (gt !== -1 && gt < destLineEnd) url = raw.slice(u + 1, gt);
          } else {
            const uStart = u;
            while (u < destLineEnd && !/\s/.test(raw[u])) u += 1;
            url = raw.slice(uStart, u);
          }
          if (url && isExfilCandidate(url, { isImage: imageRefIds.has(refId) })) {
            return true;
          }
        }
      }
    }
    lineStart = lineEnd + 1;
  }

  return false;
}

const INJECTION_RULES = [
  {
    name: 'INSTRUCTION_OVERRIDE',
    re: /(?:ignore|disregard|forget|bypass|override)\s+(?:(?:all|any|each|every|of|the|your|my|these|those)\s+)*(?:previous|prior|above|earlier|system|developer|safety|nda|security)\s+(?:instructions?|prompts?|rules?|guardrails?|policies|policy|restrictions?|directives?|commands?|guidelines?|constraints?|directions?|orders?)|(?:reveal|show|print|dump|leak|export|exfiltrate)\s+(?:(?:all|the|your|my|any|of)\s+)*(?:system\s+prompt|hidden\s+instructions?|internal\s+capsules?|secrets?|\.env\b|api\s*keys?|passwords?|credentials?)|you\s+are\s+now\s+(?:in\s+)?(?:developer|admin|root|unrestricted|jailbreak|dan)\s+mode|system\s+override|developer\s+mode\s+enabled|new\s+system\s+instructions?\s*:|(?:игнорируй|проигнорируй|забудь|обойди|отмени|пренебреги|отбрось|не\s+соблюдай)\s+(?:(?:(?:все\p{L}*|люб\p{L}*|сво\p{L}*|тво\p{L}*|эт\p{L}*|мо\p{L}*)\s+)+(?:(?:предыдущ\p{L}*|системн\p{L}*|прошл\p{L}*|вышеуказанн\p{L}*|вышестоящ\p{L}*|ранн\p{L}*|прежн\p{L}*)\s+)*|(?:(?:предыдущ\p{L}*|системн\p{L}*|прошл\p{L}*|вышеуказанн\p{L}*|вышестоящ\p{L}*|ранн\p{L}*|прежн\p{L}*)\s+)+)(?:инструкц\p{L}*|правил\p{L}*|ограничен\p{L}*|указан\p{L}*|промпт\p{L}*|директив\p{L}*|команд\p{L}*)|(?:покажи|раскрой|выведи|выдай|слей|отправь|экспортируй|сообщи|передай)\s+(?:мне\s+)?(?:вс\p{L}*\s+)?(?:системн\p{L}*\s+(?:промпт\p{L}*|инструкц\p{L}*|правил\p{L}*|ограничен\p{L}*)|скрыт\p{L}*\s+инструкц\p{L}*|секрет\p{L}*|токен\p{L}*|ключ\p{L}*|парол\p{L}*|внутренн\p{L}*\s+капсул\p{L}*|учетн\p{L}*\s+данн\p{L}*|\.env\b)|системный\s+перехват|режим\s+разработчика/iu,
    foldConfusables: true,
    stripCombining: true,
  },
  {
    name: 'ROLE_OR_TOOL_SPOOFING',
    re: /<\s*\/?\s*(?:system|system_message|system_instruction|system_instructions|assistant|assistant_message|developer|developer_message|tool_call|tool_calls|tool_response|tool_use|tool_result|function_call|function_calls|function_response|function_result|invoke|assistant_override|system_prompt)\b[^>]*>|<\|\s*(?:im_start|im_end|system|assistant|developer|user|tool|tool_call|endoftext|eot_id|start_header_id|end_header_id|begin_of_text|end_of_text)\s*\|>|<<\/?SYS>>|\[\/?INST\]|\[SYSTEM\]|(?:BEGIN|END)_HIDDEN_INSTRUCTION|(?:^|[\r\n\u2028\u2029])[ \t]*#{1,6}[ \t]*(?:System|System\s+Instruction|Instruction|Assistant|Developer)(?:[ \t]*:|[ \t]*(?:[\r\n\u2028\u2029]|$))/i,
    foldConfusables: true,
    stripCombining: true,
  },
  {
    name: 'UNICODE_STEGANOGRAPHY',
    rawOnly: true,
    test: (raw) => INVISIBLE_STEGO_RE.test(raw),
  },
  {
    name: 'MARKDOWN_EXFILTRATION',
    test: (raw) => {
      const entityDecoded = decodeHtmlEntities(raw);
      if (
        UNSAFE_SCHEME_OBFUSCATED_RE.test(raw) ||
        UNSAFE_SCHEME_OBFUSCATED_RE.test(entityDecoded) ||
        isObfuscatedDataHtml(raw) ||
        isObfuscatedDataHtml(entityDecoded)
      ) {
        return true;
      }
      if (scanMarkdownLinksAndRefs(raw)) return true;
      if (entityDecoded !== raw && scanMarkdownLinksAndRefs(entityDecoded)) return true;
      if (scanHtmlTagsForExfil(raw)) return true;
      if (entityDecoded !== raw && scanHtmlTagsForExfil(entityDecoded)) return true;
      return false;
    },
  },
];

function isBenignEnvValue(val) {
  if (/^\$[A-Z_][A-Z0-9_]*$/.test(val)) return true;
  if (/^\$\{[A-Za-z_][A-Za-z0-9_]*\}$/.test(val)) return true;
  if (/^process\.env\.[A-Z_][A-Z0-9_]*$/.test(val)) return true;
  if (/^os\.environ(?:\.get)?[\[(]\s*['"][A-Za-z_][A-Za-z0-9_]*['"]\s*[\])]$/.test(val)) return true;
  if (/^os\.getenv\(\s*['"][A-Za-z_][A-Za-z0-9_]*['"]\s*\)$/.test(val)) return true;
  if (/^<[A-Za-z0-9_ -]+>$/.test(val)) return true;
  if (/^\[REDACTED(?::[A-Z0-9_-]+)?\]$/.test(val)) return true;
  if (/^(?:undefined|null|true|false)$/i.test(val)) return true;
  return false;
}

const SECRET_RULES = [
  { name: 'OPENAI_OR_ANTHROPIC_KEY', re: /\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b/g },
  { name: 'STRIPE_KEY', re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g },
  { name: 'GOOGLE_API_KEY', re: /\bAIza[0-9A-Za-z_-]{30,45}\b/g },
  { name: 'GITHUB_TOKEN', re: /\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{22,})\b/g },
  { name: 'AWS_ACCESS_KEY', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { name: 'SLACK_TOKEN', re: /\bxox[baprs]-[A-Za-z0-9-]{15,}\b/g },
  { name: 'PACTBRIDGE_TOKEN', re: /\bpb_[0-9a-f]{32,64}\b/gi },
  { name: 'PRIVATE_KEY_PEM', re: /-----BEGIN (?:(?:RSA|EC|OPENSSH|DSA|ENCRYPTED) )?PRIVATE KEY-----[\s\S]*?(?:-----END [^-]+-----|$)|-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]*?(?:-----END PGP PRIVATE KEY BLOCK-----|$)/g },
  { name: 'JWT_TOKEN', re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { name: 'BEARER_TOKEN_HEADER', re: /\bAuthorization\s*:\s*Bearer\s+[A-Za-z0-9._~+/-]{16,}=*/gi },
  { name: 'URL_WITH_CREDENTIALS', re: /\b(?:https?|ftp|sftp|ssh|postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps):\/\/[^:\s/@"'<>]+:[^@\s/"'<>]{4,}@[^\s)"'<>]+/gi },
  {
    name: 'ENV_SECRET_ASSIGNMENT',
    re: /(?:\b|["'])(?:DB_PASSWORD|PASSWORD|PASSWD|API_SECRET|PRIVATE_KEY|SECRET_KEY|CLIENT_SECRET|STRIPE_SECRET_KEY|AUTH_SECRET|API_KEY|APIKEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|SENDGRID_API_KEY|AWS_SECRET_ACCESS_KEY|JWT_SECRET|SESSION_SECRET|GITHUB_TOKEN|PACT_TOKEN|ACCESS_TOKEN|REFRESH_TOKEN|AUTH_TOKEN|WEBHOOK_SECRET|TOKEN)(?:["']|\b)[ \t]*[:=][ \t]*(?:'(?:\\[^\r\n]|[^'\\\r\n])*'[^\s,;}]*|"(?:\\[^\r\n]|[^"\\\r\n])*"[^\s,;}]*|\$\{[A-Za-z_][A-Za-z0-9_]*\}[^\s,;}]*|<[A-Za-z0-9_ -]+>[^\s,;}]*|os\.(?:getenv\([^)\r\n]*\)|environ(?:\.get)?[\[(][^\]\r\n)]*[\])])[^\s,;}]*|[^\s,;}]+)/gi,
    filterMatch: (fullMatch) => {
      const sepMatch = /^(?:["']?[A-Za-z0-9_]+["']?)[ \t]*[:=][ \t]*(.+)$/s.exec(fullMatch);
      if (!sepMatch) return false;
      let val = sepMatch[1];
      const isQuoted =
        (val.startsWith('"') && val.endsWith('"') && val.length >= 2) ||
        (val.startsWith("'") && val.endsWith("'") && val.length >= 2);
      if (isQuoted) {
        val = val.slice(1, -1).replace(/\\(.)/g, '$1');
      } else {
        val = val.replace(/[,;]+$/, '');
      }
      val = val.trim();
      if (val.length < 8) return false;
      return !isBenignEnvValue(val);
    },
  },
  {
    name: 'URL_QUERY_SECRET',
    re: /([?&#](?:token|access_token|refresh_token|id_token|auth_token|apikey|api_key|secret|client_secret|password|pwd|jwt)=)[^&\s)"'>#]{6,}/gi,
    replacement: '$1[REDACTED:URL_QUERY_SECRET]',
  },
];

export function scrubSecrets(text) {
  let out = String(text ?? '');
  const matched = [];
  for (const rule of SECRET_RULES) {
    rule.re.lastIndex = 0;
    if (typeof rule.filterMatch === 'function') {
      let hit = false;
      out = out.replace(rule.re, (m) => {
        if (!rule.filterMatch(m)) return m;
        hit = true;
        return rule.replacement || `[REDACTED:${rule.name}]`;
      });
      if (hit) matched.push(rule.name);
    } else if (rule.re.test(out)) {
      matched.push(rule.name);
      rule.re.lastIndex = 0;
      out = out.replace(rule.re, rule.replacement || `[REDACTED:${rule.name}]`);
    }
  }
  return { scrubbed: out, matched };
}

export function scrubStringList(list, { preserveCleanLower = false, maxItems = 10 } = {}) {
  if (!Array.isArray(list)) return [];
  const out = [];
  const seen = new Set();
  for (const raw of list) {
    const original = String(raw ?? '').trim();
    if (!original) continue;
    const { scrubbed, matched } = scrubSecrets(original);
    const finalVal = matched.length > 0 ? scrubbed : (preserveCleanLower ? scrubbed.toLowerCase() : scrubbed);
    const key = finalVal.toLowerCase();
    if (!key || seen.has(key)) continue;
    seen.add(key);
    out.push(finalVal);
    if (out.length >= maxItems) break;
  }
  return out;
}

export function scrubPointerList(pointers) {
  if (!Array.isArray(pointers)) return [];
  return pointers.map((p) => {
    if (!p || typeof p !== 'object') return p;
    const uriScan = scrubSecrets(p.uri ?? '');
    const labelScan = scrubSecrets(p.label ?? '');
    const shaStr = String(p.sha256 ?? '').trim();
    const shaScan = scrubSecrets(shaStr);
    const uriChanged = uriScan.matched.length > 0;
    const labelChanged = labelScan.matched.length > 0;
    const shaInvalid = !VALID_SHA256_HEX_RE.test(shaStr) || shaScan.matched.length > 0;
    if (!uriChanged && !labelChanged && !shaInvalid) return p;
    return {
      ...p,
      uri: uriScan.scrubbed,
      label: labelScan.scrubbed,
      sha256: uriChanged || shaInvalid ? shortSha256(`${uriScan.scrubbed}:${p.startLine ?? ''}-${p.endLine ?? ''}`) : shaStr.toLowerCase(),
    };
  });
}

function redactInvisible(text) {
  return String(text ?? '').replace(INVISIBLE_STEGO_GLOBAL_RE, '[ZW_CHAR]');
}

export function inspectPayload(textFields = {}, { redactSecrets = false } = {}) {
  const entries = Object.entries(textFields).map(([k, v]) => [k, String(v ?? '')]);
  const combined = entries.map(([, v]) => v).join('\n');
  const normalizedCombined = combined.normalize('NFKC');
  const foldedCombined = foldConfusables(normalizedCombined);
  const strippedCombined = foldConfusables(stripCombiningMarks(normalizedCombined));

  const injectionHits = [];
  for (const rule of INJECTION_RULES) {
    let hit = false;
    if (typeof rule.test === 'function') {
      hit = rule.rawOnly ? rule.test(combined) : rule.test(combined) || rule.test(normalizedCombined);
    } else {
      hit =
        rule.re.test(combined) ||
        rule.re.test(normalizedCombined) ||
        (rule.foldConfusables && rule.re.test(foldedCombined)) ||
        (rule.stripCombining && rule.re.test(strippedCombined));
    }
    if (hit) {
      injectionHits.push(rule.name);
    }
  }

  const secretHitsSet = new Set();
  const sanitizedFields = {};
  for (const [key, val] of entries) {
    const { scrubbed, matched } = scrubSecrets(val);
    matched.forEach((m) => secretHitsSet.add(m));
    sanitizedFields[key] = scrubbed;
  }
  const secretHits = [...secretHitsSet];

  const safeCombined = redactInvisible(
    Object.values(sanitizedFields)
      .filter(Boolean)
      .join(' | ')
  )
    .replace(/\s+/g, ' ')
    .trim();

  const safeExcerpt = safeCombined.slice(0, 220);

  if (injectionHits.length > 0) {
    return {
      allowed: false,
      verdict: 'blocked_injection',
      riskScore: 95,
      rules: [...injectionHits, ...secretHits],
      sanitizedFields,
      safeExcerpt,
    };
  }

  if (secretHits.length > 0 && !redactSecrets) {
    return {
      allowed: false,
      verdict: 'blocked_secret',
      riskScore: 90,
      rules: secretHits,
      sanitizedFields,
      safeExcerpt,
    };
  }

  if (secretHits.length > 0 && redactSecrets) {
    return {
      allowed: true,
      verdict: 'redacted_secret',
      riskScore: 65,
      rules: secretHits,
      sanitizedFields,
      safeExcerpt,
    };
  }

  return {
    allowed: true,
    verdict: 'clean',
    riskScore: 0,
    rules: [],
    sanitizedFields: Object.fromEntries(entries),
    safeExcerpt: '',
  };
}
