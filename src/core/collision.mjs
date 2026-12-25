export class InvalidScopeError extends Error {
  constructor(message) {
    super(message);
    this.name = 'InvalidScopeError';
    this.code = 'INVALID_SCOPE';
    this.status = 400;
  }
}

function tokenizeGlobPattern(patternPath) {
  const collapsed = patternPath
    .toLowerCase()
    .replace(/\*{3,}/g, '**')
    .replace(/(\*\*\/){2,}/g, '**/');
  const tokens = [];
  for (let i = 0; i < collapsed.length; ) {
    if (collapsed[i] === '*' && collapsed[i + 1] === '*') {
      const atSegmentBoundary = i === 0 || collapsed[i - 1] === '/';
      if (atSegmentBoundary && collapsed[i + 2] === '/') {
        tokens.push({ kind: 'globstar_dir' });
        i += 3;
      } else {
        tokens.push({ kind: 'globstar' });
        i += 2;
      }
    } else if (collapsed[i] === '*') {
      tokens.push({ kind: 'star' });
      i += 1;
    } else if (collapsed[i] === '?') {
      tokens.push({ kind: 'qmark' });
      i += 1;
    } else {
      tokens.push({ kind: 'char', ch: collapsed[i] });
      i += 1;
    }
  }
  return tokens;
}

function matchGlobPath(patternPath, targetPath) {
  const tokens = tokenizeGlobPattern(patternPath);
  const target = targetPath.toLowerCase();
  const n = target.length;
  // Non-backtracking O(P * T) DP matcher: handles inline `foo**bar`, `**/`, `*`, and `?` in bounded linear memory.
  let dp = new Uint8Array(n + 1);
  dp[0] = 1;

  for (const tok of tokens) {
    const next = new Uint8Array(n + 1);
    if (tok.kind === 'globstar') {
      let seen = 0;
      for (let j = 0; j <= n; j += 1) {
        if (dp[j]) seen = 1;
        next[j] = seen;
      }
    } else if (tok.kind === 'globstar_dir') {
      // Matches empty (zero directories) OR any prefix ending at '/'.
      let seenBeforeSlash = 0;
      for (let j = 0; j <= n; j += 1) {
        if (dp[j]) {
          next[j] = 1;
          seenBeforeSlash = 1;
        }
        if (j > 0 && target[j - 1] === '/' && seenBeforeSlash) {
          next[j] = 1;
        }
      }
    } else if (tok.kind === 'star') {
      for (let j = 0; j <= n; j += 1) {
        if (dp[j]) next[j] = 1;
        else if (j > 0 && target[j - 1] !== '/' && next[j - 1]) next[j] = 1;
      }
    } else if (tok.kind === 'qmark') {
      for (let j = 1; j <= n; j += 1) {
        if (dp[j - 1] && target[j - 1] !== '/') next[j] = 1;
      }
    } else {
      for (let j = 1; j <= n; j += 1) {
        if (dp[j - 1] && target[j - 1] === tok.ch) next[j] = 1;
      }
    }
    dp = next;
  }

  return dp[n] === 1;
}

function decodePercentOnceStrict(str) {
  try {
    return decodeURIComponent(str);
  } catch {
    throw new InvalidScopeError('Некорректная URL-кодировка в scope.');
  }
}

function extractLiteralExtension(pattern) {
  const m = /(\.[a-z0-9]+)$/i.exec(pattern);
  return m ? m[1].toLowerCase() : null;
}

export function parseScope(rawScope) {
  let raw = String(rawScope ?? '').trim();
  if (!raw) {
    throw new InvalidScopeError('Scope не может быть пустым.');
  }
  if (/[\u0000-\u001F\u007F]/.test(raw)) {
    throw new InvalidScopeError('Недопустимые управляющие символы в scope.');
  }
  raw = raw.replace(/^file:\/\/(?:localhost)?\/?/i, '');
  // Iteratively percent-decode to a fixed point (capped at 32 passes, fail-closed beyond cap).
  let truncated = false;
  for (let i = 0; i < 32; i += 1) {
    if (!raw.includes('%')) break;
    const decoded = decodePercentOnceStrict(raw);
    if (decoded === raw) break;
    raw = decoded;
    if (i === 31 && raw.includes('%') && decodePercentOnceStrict(raw) !== raw) {
      truncated = true;
    }
  }
  if (truncated) {
    throw new InvalidScopeError('Слишком глубокая вложенность URL-кодировки в scope.');
  }
  raw = raw.normalize('NFKC');
  if (/[\u0000-\u001F\u007F]/.test(raw)) {
    throw new InvalidScopeError('Недопустимые управляющие символы в scope.');
  }
  raw = raw.replace(/\\/g, '/').replace(/\/{2,}/g, '/');

  if (raw.toLowerCase().startsWith('domain:')) {
    const body = raw.slice('domain:'.length).trim().toLowerCase().replace(/\/+$/, '');
    if (!body || body.length > 120) {
      throw new InvalidScopeError('Некорректное имя domain:<scope>.');
    }
    const isWildcard = body.endsWith('*');
    const prefix = isWildcard ? body.slice(0, -1) : body;
    return {
      kind: 'domain',
      raw: `domain:${body}`,
      path: body,
      prefix,
      isWildcard,
      globRe: null,
      ext: null,
      startLine: null,
      endLine: null,
    };
  }

  const hashIdx = raw.indexOf('#');
  let pathPart = (hashIdx >= 0 ? raw.slice(0, hashIdx) : raw).replace(/\/+$/, '');
  const fragment = hashIdx >= 0 ? raw.slice(hashIdx + 1) : '';

  const segments = pathPart.split('/');
  if (!pathPart || segments.some((seg) => seg === '..')) {
    throw new InvalidScopeError('Некорректный путь в scope.');
  }
  pathPart = segments.filter((seg) => seg && seg !== '.').join('/');
  if (!pathPart) {
    throw new InvalidScopeError('Некорректный путь в scope.');
  }

  if (pathPart === '*' || pathPart === '**') {
    return {
      kind: 'glob',
      raw: '*',
      path: '*',
      prefix: '',
      isWildcard: true,
      globRe: null,
      ext: null,
      startLine: null,
      endLine: null,
    };
  }

  if (pathPart.endsWith('/**') || pathPart.endsWith('/*')) {
    const base = pathPart.replace(/\/\*\*?$/, '');
    const prefix = base ? `${base}/` : '';
    return {
      kind: 'glob',
      raw: prefix ? `${prefix}*` : '*',
      path: pathPart,
      prefix: prefix.toLowerCase(),
      isWildcard: true,
      globRe: null,
      ext: null,
      startLine: null,
      endLine: null,
    };
  }

  if (pathPart.includes('*') || pathPart.includes('?')) {
    const wildcardIdx = pathPart.search(/[*?]/);
    const prefix = pathPart.slice(0, wildcardIdx).toLowerCase();
    return {
      kind: 'glob',
      raw: pathPart,
      path: pathPart.toLowerCase(),
      prefix,
      isWildcard: true,
      hasInnerGlob: true,
      ext: extractLiteralExtension(pathPart),
      startLine: null,
      endLine: null,
    };
  }

  let startLine = null;
  let endLine = null;
  if (fragment) {
    const m = /^L(\d+)(?:-L?(\d+))?$/i.exec(fragment.trim());
    if (!m) {
      throw new InvalidScopeError(`Некорректный диапазон строк "${fragment}". Используйте #L40-L120 или #L40.`);
    }
    startLine = Number.parseInt(m[1], 10);
    endLine = m[2] ? Number.parseInt(m[2], 10) : startLine;
    if (startLine <= 0 || endLine <= 0 || startLine > endLine) {
      throw new InvalidScopeError('Начальная строка диапазона должна быть положительной и <= конечной.');
    }
  }

  return {
    kind: 'file',
    raw: startLine ? `${pathPart}#L${startLine}-L${endLine}` : pathPart,
    path: pathPart.toLowerCase(),
    prefix: pathPart.toLowerCase(),
    isWildcard: false,
    globRe: null,
    ext: null,
    startLine,
    endLine,
  };
}

export function scopesOverlap(scopeA, scopeB) {
  const a = typeof scopeA === 'string' ? parseScope(scopeA) : scopeA;
  const b = typeof scopeB === 'string' ? parseScope(scopeB) : scopeB;

  if (a.kind === 'domain' && b.kind === 'domain') {
    if (a.path === b.path) return true;
    if (a.isWildcard && b.path.startsWith(a.prefix)) return true;
    if (b.isWildcard && a.path.startsWith(b.prefix)) return true;
    return false;
  }

  if (a.kind === 'domain' || b.kind === 'domain') {
    return false;
  }

  if (a.kind === 'glob' && b.kind === 'glob') {
    const prefixOverlap = a.prefix.startsWith(b.prefix) || b.prefix.startsWith(a.prefix);
    if (!prefixOverlap) return false;
    if (a.ext && b.ext && a.ext !== b.ext) return false;
    return true;
  }

  if (a.kind === 'glob' && b.kind === 'file') {
    if (a.hasInnerGlob) return matchGlobPath(a.path, b.path);
    if (!a.prefix) return true;
    return b.path.startsWith(a.prefix) || `${b.path}/` === a.prefix;
  }

  if (a.kind === 'file' && b.kind === 'glob') {
    if (b.hasInnerGlob) return matchGlobPath(b.path, a.path);
    if (!b.prefix) return true;
    return a.path.startsWith(b.prefix) || `${a.path}/` === b.prefix;
  }

  if (a.path !== b.path) return false;
  if (a.startLine === null || b.startLine === null) return true;
  return a.startLine <= b.endLine && b.startLine <= a.endLine;
}
