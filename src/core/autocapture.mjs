import { isSensitivePath, normalizePointer, normalizePortablePath } from '../security/firewall.mjs';

const SENSITIVE_NAME_RE = /(?:^|\/)(?:[^/]*margin[^/]*|[^/]*psp-rates[^/]*)/i;

function isAutoCaptureSensitive(uri) {
  return isSensitivePath(uri) || SENSITIVE_NAME_RE.test(normalizePortablePath(uri));
}

const C_ESCAPE_BYTES = Object.freeze({
  a: 0x07,
  b: 0x08,
  f: 0x0c,
  n: 0x0a,
  r: 0x0d,
  t: 0x09,
  v: 0x0b,
  '\\': 0x5c,
  '"': 0x22,
});

function unquoteGitPath(rawPath) {
  const s = String(rawPath ?? '').trim();
  if (!(s.startsWith('"') && s.endsWith('"') && s.length >= 2)) {
    return s;
  }
  const inner = s.slice(1, -1);
  const bytes = [];
  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i];
    if (ch !== '\\' || i + 1 >= inner.length) {
      for (const b of Buffer.from(ch, 'utf8')) bytes.push(b);
      continue;
    }
    const next = inner[i + 1];
    if (next >= '0' && next <= '7') {
      let oct = next;
      let j = i + 2;
      while (j < inner.length && oct.length < 3 && inner[j] >= '0' && inner[j] <= '7') {
        oct += inner[j];
        j += 1;
      }
      bytes.push(Number.parseInt(oct, 8) & 0xff);
      i = j - 1;
    } else if (Object.hasOwn(C_ESCAPE_BYTES, next)) {
      bytes.push(C_ESCAPE_BYTES[next]);
      i += 1;
    } else {
      for (const b of Buffer.from(next, 'utf8')) bytes.push(b);
      i += 1;
    }
  }
  return Buffer.from(bytes).toString('utf8');
}

const MARKER_PATTERNS = [
  {
    kind: 'dead_end',
    re: /^(?:[-*]\s*)?(?:\[dead[_ -]?end\]|dead[- ]?end|do[- ]?not[- ]?retry|tried[- ]?and[- ]?failed|тупик|не\s+повторять)\s*[:—-]\s*(.+)$/i,
  },
  {
    kind: 'decision',
    re: /^(?:[-*]\s*)?(?:\[decision\]|decision|adr|chosen|решение)\s*[:—-]\s*(.+)$/i,
  },
  {
    kind: 'contract',
    re: /^(?:[-*]\s*)?(?:\[contract\]|contract|api[- ]?contract|контракт)\s*[:—-]\s*(.+)$/i,
  },
  {
    kind: 'constraint',
    re: /^(?:[-*]\s*)?(?:\[constraint\]|constraint|budget|limit|ограничение)\s*[:—-]\s*(.+)$/i,
  },
];

const CONVENTIONAL_RE = /^(feat|fix|refactor|perf|arch)(?:\(([^)]+)\))?(!)?:\s*(.+)$/i;

function parseDiffGitBPath(line) {
  const prefix = 'diff --git ';
  if (!line.startsWith(prefix)) return null;
  const body = line.slice(prefix.length);

  // Both sides quoted: "a/..." "b/..."
  const bothQuoted = /^"a\/(?:\\.|[^"\\])+" "b\/((?:\\.|[^"\\])+)"$/.exec(body);
  if (bothQuoted) return unquoteGitPath(`"${bothQuoted[1]}"`);

  // Only b side quoted
  const bQuoted = /^a\/.+ "b\/((?:\\.|[^"\\])+)"$/.exec(body);
  if (bQuoted) return unquoteGitPath(`"${bQuoted[1]}"`);

  // Only a side quoted
  const aQuoted = /^"a\/(?:\\.|[^"\\])+" b\/(.+)$/.exec(body);
  if (aQuoted) return aQuoted[1];

  // Unquoted: common case `a/<path> b/<path>` (handles paths containing " b/")
  if (body.startsWith('a/') && (body.length - 1) % 2 === 0) {
    const sideLen = (body.length - 1) / 2;
    if (body[sideLen] === ' ' && body.slice(sideLen + 1, sideLen + 3) === 'b/') {
      const aPath = body.slice(2, sideLen);
      const bPath = body.slice(sideLen + 3);
      if (aPath === bPath) return bPath;
    }
  }

  // Fallback for unquoted renames: take segment after the last " b/"
  const idx = body.lastIndexOf(' b/');
  if (idx >= 2 && body.startsWith('a/')) {
    return body.slice(idx + 3);
  }
  return null;
}

export function extractDiffHeaderLines(diffText = '') {
  return String(diffText ?? '')
    .split(/\r?\n/)
    .filter((line) => /^(?:diff --git |\+\+\+ |--- |rename from |rename to |copy from |copy to )/.test(line));
}

export function parseUnifiedDiffPointers(diffText = '') {
  const lines = String(diffText ?? '').split(/\r?\n/);
  const pointers = [];
  const seen = new Set();
  let currentFile = '';

  for (const line of lines) {
    const bPath = parseDiffGitBPath(line);
    if (bPath !== null) {
      currentFile = bPath;
      continue;
    }
    const plusMatch = /^\+\+\+ ("(?:\\.|[^"\\])+"|b\/.+?|\/dev\/null)$/.exec(line);
    if (plusMatch) {
      const candidate = unquoteGitPath(plusMatch[1]);
      if (candidate !== '/dev/null') currentFile = candidate.replace(/^b\//, '');
      continue;
    }
    const hunkMatch = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/.exec(line);
    if (hunkMatch && currentFile) {
      const startLine = Math.max(1, Number.parseInt(hunkMatch[1], 10));
      const count = hunkMatch[2] === undefined ? 1 : Number.parseInt(hunkMatch[2], 10);
      const endLine = count <= 1 ? startLine : startLine + count - 1;
      const key = `${currentFile}:${startLine}-${endLine}`;
      if (!seen.has(key)) {
        seen.add(key);
        const norm = normalizePointer({
          uri: currentFile,
          startLine,
          endLine,
          label: 'Git diff hunk',
          internalOnly: isAutoCaptureSensitive(currentFile),
        });
        if (norm) pointers.push(norm);
      }
    }
  }

  return pointers.slice(0, 10);
}

function buildChangedFilePointers(changedFiles = []) {
  const out = [];
  const seen = new Set();
  for (const raw of Array.isArray(changedFiles) ? changedFiles : []) {
    const uri = String(raw ?? '').trim().replace(/^\.\//, '');
    if (!uri || seen.has(uri)) continue;
    seen.add(uri);
    const norm = normalizePointer({
      uri,
      label: 'Changed file',
      internalOnly: isAutoCaptureSensitive(uri),
    });
    if (norm) out.push(norm);
  }
  return out.slice(0, 10);
}

function inferTags(text, pointers, extraTags = []) {
  const tags = new Set(extraTags.map((t) => String(t).trim().toLowerCase()).filter(Boolean));
  tags.add('autocapture');
  for (const p of pointers) {
    const seg = p.uri.split('/')[0]?.toLowerCase().replace(/[^a-z0-9_-]/g, '');
    if (seg && seg.length >= 2 && seg.length <= 20) tags.add(seg);
  }
  const low = String(text ?? '').toLowerCase();
  if (/\b3ds2?|safari|stripe|adyen|webhook|payment/.test(low)) tags.add('payments');
  if (/\bgdpr|eu|legal|consent/.test(low)) tags.add('compliance');
  if (/\blcp|perf|latency|polling|sse/.test(low)) tags.add('performance');
  return [...tags].slice(0, 10);
}

function splitTitleAndSummary(body, kindLabel) {
  const clean = String(body ?? '').trim();
  const sepMatch = /^(.{3,110}?)\s+(?:—|–|--)\s+(.+)$/.exec(clean) || /^([^:]{3,90}):\s+(.+)$/.exec(clean);
  if (sepMatch) {
    const title = sepMatch[1].trim().slice(0, 160);
    const summary = sepMatch[2].trim().slice(0, 1200);
    if (title.length >= 3 && summary.length >= 5) {
      return { title, summary };
    }
  }
  const title = clean.length <= 78 ? clean : `${clean.slice(0, 75).trim()}...`;
  const summary = clean.length >= 5 ? clean.slice(0, 1200) : `${kindLabel}: ${clean}`;
  return {
    title: title.slice(0, 160),
    summary: summary.length >= 5 ? summary : `${summary} (captured)`,
  };
}

export function extractCapsuleDrafts({
  text = '',
  diffText = '',
  changedFiles = [],
  defaultVisibility = 'partner',
} = {}) {
  const normalizedText = String(text ?? '').replace(/\\n/g, '\n');
  const lines = normalizedText.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);

  const diffPointers = parseUnifiedDiffPointers(diffText);
  const filePointers = buildChangedFilePointers(changedFiles);
  const seenUris = new Set(diffPointers.map((p) => normalizePortablePath(p.uri).toLowerCase()));
  const extraFiles = filePointers.filter((p) => !seenUris.has(normalizePortablePath(p.uri).toLowerCase()));
  const pointers = [...diffPointers, ...extraFiles].slice(0, 10);

  const drafts = [];
  for (const line of lines) {
    for (const marker of MARKER_PATTERNS) {
      const m = marker.re.exec(line);
      if (m) {
        const body = m[1].trim();
        if (body.length < 3) break;
        const { title, summary } = splitTitleAndSummary(body, marker.kind);
        drafts.push({
          kind: marker.kind,
          visibility: defaultVisibility,
          title,
          summary,
          rationale: 'Автоматически извлечено PactBridge Auto-Capture из коммита / PR / заметки сессии.',
          tags: inferTags(body, pointers),
          pointers,
        });
        break;
      }
    }
  }

  // Fallback for Conventional Commits when no explicit marker prefix is used
  if (drafts.length === 0 && lines.length > 0) {
    const conv = CONVENTIONAL_RE.exec(lines[0]);
    if (conv) {
      const type = conv[1].toLowerCase();
      const scope = conv[2] ? conv[2].trim().toLowerCase() : '';
      const breaking = Boolean(conv[3]);
      const subject = conv[4].trim();
      if (breaking || ['feat', 'arch', 'refactor', 'perf'].includes(type)) {
        const bodySummary = lines.slice(1).join(' ').trim() || subject;
        const title = `${type}${scope ? `(${scope})` : ''}: ${subject}`.slice(0, 160);
        const summary = (bodySummary.length >= 5 ? bodySummary : `${subject} (auto-captured commit)`).slice(0, 1200);
        drafts.push({
          kind: 'decision',
          visibility: defaultVisibility,
          title,
          summary,
          rationale: 'Автоматически извлечено из Conventional Commit.',
          tags: inferTags(normalizedText, pointers, scope ? [scope] : []),
          pointers,
        });
      }
    }
  }

  return { drafts, pointers };
}
