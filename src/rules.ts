import type { HeaderFinding } from './types.js';

type RawHeaders = Record<string, string>;

function getHeader(headers: RawHeaders, name: string): string | undefined {
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) return v;
  }
  return undefined;
}

/**
 * CSP directive names used to recover policies when fetch()/Headers coalesces
 * multiple Content-Security-Policy header lines into one comma-joined string
 * (see https://github.com/HailBytes/security-headers/issues/117).
 */
const CSP_DIRECTIVE_NAMES = new Set([
  'base-uri',
  'block-all-mixed-content',
  'child-src',
  'connect-src',
  'default-src',
  'font-src',
  'form-action',
  'frame-ancestors',
  'frame-src',
  'img-src',
  'manifest-src',
  'media-src',
  'navigate-to',
  'object-src',
  'plugin-types',
  'prefetch-src',
  'report-to',
  'report-uri',
  'require-trusted-types-for',
  'sandbox',
  'script-src',
  'script-src-attr',
  'script-src-elem',
  'style-src',
  'style-src-attr',
  'style-src-elem',
  'trusted-types',
  'upgrade-insecure-requests',
  'worker-src',
]);

/**
 * Split a CSP header value into individual policies.
 * Supports `\n`-joined values (Set-Cookie-style) and fetch() comma-coalescing
 * between policies (`report-to …, default-src …`).
 */
function splitCspPolicies(raw: string): string[] {
  const chunks = raw.split(/\n+/).map(s => s.trim()).filter(Boolean);
  const policies: string[] = [];
  for (const chunk of chunks.length > 0 ? chunks : [raw.trim()]) {
    if (!chunk) continue;
    policies.push(...splitCoalescedCspPolicies(chunk));
  }
  return policies.length > 0 ? policies : [];
}

/**
 * Undici/fetch joins duplicate CSP headers with ", ". CSP source lists are
 * space-separated, so a comma before a known directive name is treated as a
 * policy boundary — not a source-list separator.
 */
function splitCoalescedCspPolicies(segment: string): string[] {
  const parts: string[] = [];
  let start = 0;
  const re = /,\s+([a-zA-Z][a-zA-Z0-9-]*)/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(segment)) !== null) {
    if (!CSP_DIRECTIVE_NAMES.has(match[1].toLowerCase())) continue;
    const head = segment.slice(start, match.index).trim();
    if (head) parts.push(head);
    // Next policy begins at the directive name (not the comma).
    start = match.index + match[0].length - match[1].length;
  }
  const tail = segment.slice(start).trim();
  if (tail) parts.push(tail);
  return parts.length > 0 ? parts : [segment];
}

function extractCspDirectiveFromPolicy(policy: string, directive: string): string[] | undefined {
  const lower = directive.toLowerCase();
  for (const part of policy.split(';')) {
    const tokens = part.trim().split(/\s+/);
    if (tokens.length && tokens[0].toLowerCase() === lower) {
      return tokens.slice(1);
    }
  }
  return undefined;
}

/**
 * Returns the source tokens of a CSP directive, or undefined if the directive
 * is absent from every policy. When multiple policies define the directive,
 * returns the first policy's tokens (presence checks). Permissive-source
 * checks use {@link cspDirectiveHasPermissiveSource} across all policies.
 * e.g. extractCspDirective("default-src 'self'; frame-ancestors 'none'", 'frame-ancestors')
 * => ["'none'"].
 */
function extractCspDirective(csp: string, directive: string): string[] | undefined {
  for (const policy of splitCspPolicies(csp)) {
    const sources = extractCspDirectiveFromPolicy(policy, directive);
    if (sources !== undefined) return sources;
  }
  return undefined;
}

/** True if any individual CSP policy defines `directive` with a permissive source. */
function cspDirectiveHasPermissiveSource(csp: string, directive: string): boolean {
  for (const policy of splitCspPolicies(csp)) {
    const sources = extractCspDirectiveFromPolicy(policy, directive);
    if (sources !== undefined && sources.some(isPermissiveSource)) return true;
  }
  return false;
}

/**
 * A source token offers no host restriction if it is a bare wildcard (`*`) or a
 * scheme-only source (`https:`, `http:`, `data:`, etc.) that matches any host.
 */
function isPermissiveSource(token: string): boolean {
  return token === '*' || /^[a-z][a-z0-9+.-]*:$/i.test(token);
}

export function checkHSTS(headers: RawHeaders): HeaderFinding {
  const raw = getHeader(headers, 'strict-transport-security');
  if (!raw) return {
    header: 'Strict-Transport-Security', score: 0, maxScore: 20, status: 'missing',
    findings: ['Header not present — HTTPS not enforced by the browser'],
    recommendations: ['Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'],
  };

  let score = 10;
  const findings: string[] = [];
  const recommendations: string[] = [];

  const m = raw.match(/max-age=(\d+)/i);
  const maxAge = m ? parseInt(m[1], 10) : 0;
  if (maxAge >= 31536000) {
    score += 5;
  } else if (maxAge > 0) {
    findings.push(`max-age=${maxAge} is below recommended 31536000 (1 year)`);
    recommendations.push('Set max-age=31536000');
    score += 2;
  } else {
    // max-age=0 (or absent) explicitly revokes HSTS — the browser purges the
    // host from its HSTS cache and stops enforcing HTTPS.
    findings.push('max-age=0 revokes HSTS — HTTPS enforcement is disabled');
    recommendations.push('Set max-age=31536000 to enforce HTTPS');
  }
  // includeSubDomains / preload only add protection when HSTS is actually
  // enforced; awarding their bonuses under max-age=0 would mask a revocation.
  if (maxAge > 0) {
    const hasIncludeSubDomains = /includesubdomains/i.test(raw);
    if (hasIncludeSubDomains) { score += 3; }
    else { findings.push('includeSubDomains not set'); recommendations.push('Add includeSubDomains directive'); }
    // hstspreload.org requires both includeSubDomains and max-age >= 63072000
    // (2 years) to accept a submission — award the bonus only when the config
    // actually qualifies; otherwise the preload token is inert.
    if (/preload/i.test(raw)) {
      const HSTS_PRELOAD_MIN_MAX_AGE = 63072000;
      if (hasIncludeSubDomains && maxAge >= HSTS_PRELOAD_MIN_MAX_AGE) {
        score += 2;
      } else if (!hasIncludeSubDomains) {
        findings.push('preload requires includeSubDomains — this config is not eligible for the HSTS preload list');
        recommendations.push('Add includeSubDomains alongside preload to qualify for the HSTS preload list');
      } else {
        findings.push(`preload is set but max-age=${maxAge} is below the ${HSTS_PRELOAD_MIN_MAX_AGE} (2 year) minimum required by hstspreload.org`);
        recommendations.push(`Set max-age=${HSTS_PRELOAD_MIN_MAX_AGE} to meet the HSTS preload minimum`);
      }
    }
  }

  return { header: 'Strict-Transport-Security', score, maxScore: 20, status: score >= 15 ? 'good' : 'warning', raw, findings, recommendations };
}

export function checkCSP(headers: RawHeaders): HeaderFinding {
  const raw = getHeader(headers, 'content-security-policy');
  if (!raw) {
    // A report-only policy is the standard incremental-rollout pattern. It does
    // not enforce anything, so it can't earn full credit, but it is materially
    // different from having no CSP at all and deserves targeted feedback.
    const reportOnly = getHeader(headers, 'content-security-policy-report-only');
    if (reportOnly) return {
      header: 'Content-Security-Policy', score: 10, maxScore: 30, status: 'warning', raw: reportOnly,
      findings: ['CSP is report-only — violations are reported but not enforced, so it does not mitigate XSS'],
      recommendations: ['Promote the policy to an enforcing Content-Security-Policy header once validated'],
    };
    return {
      header: 'Content-Security-Policy', score: 0, maxScore: 30, status: 'missing',
      findings: ['CSP header not present — XSS attacks are not mitigated'],
      recommendations: ["Add a Content-Security-Policy header. Start with: default-src 'self'"],
    };
  }

  let score = 20;
  const findings: string[] = [];
  const recommendations: string[] = [];

  // Per CSP2, a nonce or hash source in the policy causes 'unsafe-inline' to be
  // ignored by all modern browsers — it becomes a harmless backwards-compat
  // fallback for CSP1-only browsers. Don't penalize it in that case.
  const hasNonceOrHash = /'nonce-[^']+'/i.test(raw) || /'sha(?:256|384|512)-[^']+'/i.test(raw);
  if (/'unsafe-inline'/i.test(raw) && !hasNonceOrHash) {
    score -= 5;
    findings.push("'unsafe-inline' weakens XSS protection");
    recommendations.push("Remove 'unsafe-inline'; use nonces or hashes instead");
  }
  if (/'unsafe-eval'/i.test(raw)) {
    score -= 5;
    findings.push("'unsafe-eval' allows eval() — potential code injection");
    recommendations.push("Remove 'unsafe-eval'");
  }
  // Check a wildcard (*) source anywhere in the source list of any sensitive
  // fetch/navigation directive — not just as the first token of default-src/
  // script-src. img-src/style-src/font-src/media-src are intentionally omitted
  // as a wildcard there is low-risk and commonly legitimate.
  const wildcardDirectives = ['default-src', 'script-src', 'connect-src', 'form-action', 'frame-src', 'worker-src', 'object-src', 'base-uri'];
  // Check every policy: a wildcard in any policy that defines the directive is
  // a real misconfiguration (and fetch() may have comma-joined multiple CSPs).
  const wildcarded = wildcardDirectives.filter(d => cspDirectiveHasPermissiveSource(raw, d));
  if (wildcarded.length > 0) {
    score -= 5;
    findings.push(`Wildcard or bare-scheme source in ${wildcarded.join(', ')} allows any origin`);
    recommendations.push('Replace wildcards and bare schemes (e.g. https:) with specific trusted domains');
  }
  // form-action does NOT inherit from default-src, so its absence leaves form
  // submissions unrestricted even under a strict default-src 'self'.
  if (extractCspDirective(raw, 'form-action') === undefined) {
    score -= 3;
    findings.push('No form-action directive — form submissions are unrestricted (form-action does not inherit from default-src)');
    recommendations.push("Add form-action 'self' (or 'none') to restrict where forms can submit");
  }
  // base-uri does NOT inherit from default-src. Without it an attacker who can
  // inject a <base> element can redirect relative URLs — including relative-URL
  // nonce sources — to an attacker-controlled host (base-uri injection attack).
  if (extractCspDirective(raw, 'base-uri') === undefined) {
    score -= 2;
    findings.push("No base-uri directive — <base> injection can redirect relative nonce sources (base-uri does not inherit from default-src)");
    recommendations.push("Add base-uri 'self' or base-uri 'none' to prevent <base> injection");
  }
  // object-src DOES inherit from default-src, but only when default-src is
  // actually set. If neither is present, <object>/<embed> plugin content is
  // completely unrestricted — a legacy but still-audited XSS vector — and every
  // other fetch directive not explicitly listed (img-src, media-src, connect-src,
  // etc.) also silently defaults to allow-all with no default-src to fall back to.
  if (extractCspDirective(raw, 'default-src') === undefined && extractCspDirective(raw, 'object-src') === undefined) {
    score -= 2;
    findings.push('No default-src or object-src directive — plugin content (<object>/<embed>) is unrestricted, and any other fetch directive not explicitly listed defaults to allow-all');
    recommendations.push("Add object-src 'none' (or set default-src as a fallback that covers it)");
  }
  score = Math.max(5, score); // at least 5 for having any CSP

  return { header: 'Content-Security-Policy', score, maxScore: 30, status: findings.length === 0 ? 'good' : 'warning', raw, findings, recommendations };
}

export function checkXFrameOptions(headers: RawHeaders): HeaderFinding {
  const raw = getHeader(headers, 'x-frame-options');
  const csp = getHeader(headers, 'content-security-policy');
  const frameAncestors = csp ? extractCspDirective(csp, 'frame-ancestors') : undefined;
  const hasFrameAncestors = frameAncestors !== undefined;
  // A frame-ancestors directive only protects if it actually restricts origins.
  // `frame-ancestors *` / `frame-ancestors https:` allow embedding by any origin.
  // Across multiple CSP policies (incl. fetch()-coalesced headers), treat as
  // protective only when some policy restricts and none define a permissive list.
  const frameAncestorsProtective = !!csp && (() => {
    let sawRestrictive = false;
    let sawPermissive = false;
    for (const policy of splitCspPolicies(csp)) {
      const sources = extractCspDirectiveFromPolicy(policy, 'frame-ancestors');
      if (sources === undefined) continue;
      if (sources.length === 0 || sources.some(isPermissiveSource)) sawPermissive = true;
      else sawRestrictive = true;
    }
    return sawRestrictive && !sawPermissive;
  })();

  if (!raw && !hasFrameAncestors) return {
    header: 'X-Frame-Options', score: 0, maxScore: 15, status: 'missing',
    findings: ['Site may be embeddable in iframes — clickjacking risk'],
    recommendations: ['Add X-Frame-Options: DENY or SAMEORIGIN, or use CSP frame-ancestors'],
  };
  if (frameAncestorsProtective) {
    return { header: 'X-Frame-Options', score: 15, maxScore: 15, status: 'good', raw: raw ?? '(set via CSP frame-ancestors)', findings: [], recommendations: [] };
  }
  // frame-ancestors present but permissive (e.g. `*`). Per CSP spec it takes
  // precedence over X-Frame-Options, so it cannot be relied on for protection.
  if (hasFrameAncestors && !frameAncestorsProtective) {
    return {
      header: 'X-Frame-Options', score: 8, maxScore: 15, status: 'warning',
      raw: raw ?? `(CSP frame-ancestors ${frameAncestors!.join(' ') || '<empty>'})`,
      findings: ['CSP frame-ancestors allows embedding by any origin — no clickjacking protection'],
      recommendations: ["Restrict frame-ancestors to 'none', 'self', or specific trusted origins"],
    };
  }
  const val = (raw ?? '').toUpperCase().trim();
  if (val === 'DENY' || val === 'SAMEORIGIN') {
    return { header: 'X-Frame-Options', score: 15, maxScore: 15, status: 'good', raw, findings: [], recommendations: [] };
  }
  // ALLOW-FROM was dropped by every current browser engine (Chrome, Firefox,
  // Safari, Edge) years ago — it is silently ignored, not honored, so it
  // provides zero real clickjacking protection despite looking like a valid directive.
  if (val.startsWith('ALLOW-FROM')) {
    return {
      header: 'X-Frame-Options', score: 0, maxScore: 15, status: 'warning', raw,
      findings: ['ALLOW-FROM is non-standard and ignored by all current browsers — provides no clickjacking protection'],
      recommendations: ["Use DENY or SAMEORIGIN, or CSP frame-ancestors to allowlist specific origins"],
    };
  }
  return { header: 'X-Frame-Options', score: 8, maxScore: 15, status: 'warning', raw,
    findings: [`X-Frame-Options value '${raw}' is not DENY or SAMEORIGIN`],
    recommendations: ['Use DENY or SAMEORIGIN'] };
}

export function checkXContentTypeOptions(headers: RawHeaders): HeaderFinding {
  const raw = getHeader(headers, 'x-content-type-options');
  if (!raw) return {
    header: 'X-Content-Type-Options', score: 0, maxScore: 10, status: 'missing',
    findings: ['MIME-type sniffing not disabled — potential content injection'],
    recommendations: ['Add X-Content-Type-Options: nosniff'],
  };
  const score = raw.toLowerCase().trim() === 'nosniff' ? 10 : 5;
  return { header: 'X-Content-Type-Options', score, maxScore: 10, status: score === 10 ? 'good' : 'warning', raw,
    findings: score < 10 ? ['Value should be exactly "nosniff"'] : [],
    recommendations: score < 10 ? ['Set value to nosniff'] : [] };
}

export function checkReferrerPolicy(headers: RawHeaders): HeaderFinding {
  const raw = getHeader(headers, 'referrer-policy');
  if (!raw) return {
    header: 'Referrer-Policy', score: 0, maxScore: 10, status: 'missing',
    findings: ['Referrer-Policy not set — browser default may leak URLs in Referer header'],
    recommendations: ['Add Referrer-Policy: strict-origin-when-cross-origin'],
  };
  // no-referrer-when-downgrade is intentionally excluded: it sends the full URL
  // (path + query) to every cross-origin HTTPS destination. It was the historical
  // browser default precisely because it was the least restrictive option.
  const strongValues = ['no-referrer', 'strict-origin', 'strict-origin-when-cross-origin', 'same-origin'];
  // Per W3C Referrer Policy spec the header value may be a comma-separated list;
  // browsers parse left-to-right and use the last token they recognise. Unrecognised
  // tokens are skipped, so `unsafe-url, strict-origin-when-cross-origin` is effectively
  // strong. We must apply the same last-recognised-wins logic here.
  const allValidPolicies = ['no-referrer', 'no-referrer-when-downgrade', 'same-origin', 'origin',
    'strict-origin', 'origin-when-cross-origin', 'strict-origin-when-cross-origin', 'unsafe-url'];
  const tokens = raw.toLowerCase().split(',').map(t => t.trim()).filter(Boolean);
  const effective = [...tokens].reverse().find(t => allValidPolicies.includes(t)) ?? tokens[tokens.length - 1] ?? '';
  const isStrong = strongValues.includes(effective);
  const score = isStrong ? 10 : 5;
  return { header: 'Referrer-Policy', score, maxScore: 10, status: isStrong ? 'good' : 'warning', raw,
    findings: isStrong ? [] : [`Value '${raw}' may leak referrer information`],
    recommendations: isStrong ? [] : ['Use: strict-origin-when-cross-origin'] };
}

/**
 * Returns true when a Permissions-Policy directive is present and restrictive —
 * i.e. `feature=(...)` with any allowlist (including the empty allowlist `()`
 * that denies all origins). Returns false when the feature is absent or when
 * its value is the bare wildcard `*`, which allows every origin.
 */
function isPermissionsPolicyFeatureRestricted(policy: string, feature: string): boolean {
  const lower = policy.toLowerCase();
  const feat = feature.toLowerCase();
  const idx = lower.indexOf(feat + '=');
  if (idx === -1) return false;
  // Reject a partial suffix match (e.g. "notcamera=()").
  if (idx > 0 && /[\w-]/.test(lower[idx - 1])) return false;
  const rest = lower.slice(idx + feat.length + 1).trimStart();
  if (rest.startsWith('*')) return false; // `feature=*` — allow-all, not restrictive
  return rest.startsWith('(');            // `feature=(...)` — any allowlist is restrictive
}

export function checkPermissionsPolicy(headers: RawHeaders): HeaderFinding {
  const raw = getHeader(headers, 'permissions-policy') ?? getHeader(headers, 'feature-policy');
  if (!raw) return {
    header: 'Permissions-Policy', score: 0, maxScore: 10, status: 'missing',
    findings: ['Permissions-Policy not set — browser features are not restricted'],
    recommendations: ['Add Permissions-Policy: camera=(), microphone=(), geolocation=()'],
  };
  const hasCam = isPermissionsPolicyFeatureRestricted(raw, 'camera');
  const hasMic = isPermissionsPolicyFeatureRestricted(raw, 'microphone');
  const hasGeo = isPermissionsPolicyFeatureRestricted(raw, 'geolocation');
  const score = (hasCam && hasMic && hasGeo) ? 10 : 5;
  const isGood = score === 10;
  return {
    header: "Permissions-Policy",
    score,
    maxScore: 10,
    status: isGood ? "good" : "warning",
    raw,
    findings: isGood ? [] : ["Permissions-Policy does not restrict at least camera, microphone, and geolocation"],
    recommendations: isGood ? [] : ["Set Permissions-Policy to camera=(), microphone=(), geolocation=(), and any other features needed by your app"]
  };
}

/**
 * Set-Cookie values are joined with '\n' by fetchHeadersWithMeta (see fetch.ts)
 * since commas can legitimately appear inside a single cookie, e.g. the
 * Expires attribute ("Expires=Wed, 21 Oct 2015 07:28:00 GMT").
 */
function splitSetCookieHeader(raw: string): string[] {
  return raw.split('\n').map(c => c.trim()).filter(Boolean);
}

function parseCookieAttributes(cookie: string): { name: string; secure: boolean; httpOnly: boolean; sameSite?: string } {
  const parts = cookie.split(';').map(p => p.trim());
  const name = (parts.shift() ?? '').split('=')[0].trim() || '(unnamed)';
  let secure = false;
  let httpOnly = false;
  let sameSite: string | undefined;
  for (const part of parts) {
    const eq = part.indexOf('=');
    const key = (eq === -1 ? part : part.slice(0, eq)).trim().toLowerCase();
    const val = eq === -1 ? '' : part.slice(eq + 1).trim().toLowerCase();
    if (key === 'secure') secure = true;
    else if (key === 'httponly') httpOnly = true;
    else if (key === 'samesite') sameSite = val;
  }
  return { name, secure, httpOnly, sameSite };
}

export function checkSetCookie(headers: RawHeaders): HeaderFinding {
  const raw = getHeader(headers, 'set-cookie');
  // Not every response sets cookies — absence is not a security defect, so it
  // earns full credit rather than being penalized like a missing security header.
  if (!raw) {
    return { header: 'Set-Cookie', score: 10, maxScore: 10, status: 'good', findings: [], recommendations: [] };
  }

  const cookies = splitSetCookieHeader(raw);
  const findings: string[] = [];
  const recommendations: string[] = [];
  let worstDeduction = 0;

  for (const cookie of cookies) {
    const { name, secure, httpOnly, sameSite } = parseCookieAttributes(cookie);
    let deduction = 0;
    if (!secure) {
      deduction += 4;
      findings.push(`Cookie '${name}' missing Secure — can be transmitted over plain HTTP`);
      recommendations.push(`Add Secure to cookie '${name}'`);
    }
    if (!httpOnly) {
      deduction += 3;
      findings.push(`Cookie '${name}' missing HttpOnly — readable by JavaScript (XSS risk)`);
      recommendations.push(`Add HttpOnly to cookie '${name}'`);
    }
    if (sameSite === 'none' && !secure) {
      // Per spec, SameSite=None requires Secure — browsers reject the cookie outright.
      deduction += 3;
      findings.push(`Cookie '${name}' sets SameSite=None without Secure — invalid combination, browsers will reject this cookie`);
      recommendations.push(`Add Secure, or use SameSite=Lax/Strict, for cookie '${name}'`);
    } else if (sameSite !== 'strict' && sameSite !== 'lax') {
      deduction += 3;
      findings.push(`Cookie '${name}' missing a restrictive SameSite attribute — vulnerable to CSRF`);
      recommendations.push(`Add SameSite=Strict or SameSite=Lax to cookie '${name}'`);
    }
    worstDeduction = Math.max(worstDeduction, deduction);
  }

  const score = Math.max(0, 10 - worstDeduction);
  return {
    header: 'Set-Cookie', score, maxScore: 10, status: score === 10 ? 'good' : 'warning', raw,
    findings, recommendations,
  };
}

export function checkCrossOriginPolicies(headers: RawHeaders): HeaderFinding {
  const coep = getHeader(headers, 'cross-origin-embedder-policy');
  const coop = getHeader(headers, 'cross-origin-opener-policy');
  const corp = getHeader(headers, 'cross-origin-resource-policy');

  const norm = (v?: string) => v?.toLowerCase().trim() ?? '';
  // Only restrictive values provide isolation. The defaults (unsafe-none / the
  // permissive cross-origin) explicitly opt out and earn no credit.
  const coepOk = ['require-corp', 'credentialless'].includes(norm(coep));
  const coopOk = ['same-origin', 'same-origin-allow-popups'].includes(norm(coop));
  const corpOk = ['same-origin', 'same-site'].includes(norm(corp));

  const protective = [coepOk, coopOk, corpOk].filter(Boolean).length;
  const score = Math.min(protective * 2, 5);

  const findings: string[] = [];
  const recommendations: string[] = [];
  const consider = (val: string | undefined, ok: boolean, name: string, recommended: string) => {
    if (!val) {
      findings.push(`${name} not set`);
      recommendations.push(`Add ${name}: ${recommended}`);
    } else if (!ok) {
      findings.push(`${name}: '${val}' provides no cross-origin isolation`);
      recommendations.push(`Set ${name}: ${recommended}`);
    }
  };
  consider(coep, coepOk, 'Cross-Origin-Embedder-Policy', 'require-corp');
  consider(coop, coopOk, 'Cross-Origin-Opener-Policy', 'same-origin');
  consider(corp, corpOk, 'Cross-Origin-Resource-Policy', 'same-origin');

  const anyPresent = Boolean(coep || coop || corp);
  return {
    header: 'Cross-Origin Policies', score, maxScore: 5,
    status: score >= 4 ? 'good' : (score > 0 || anyPresent) ? 'warning' : 'missing',
    raw: [coep && `COEP: ${coep}`, coop && `COOP: ${coop}`, corp && `CORP: ${corp}`].filter(Boolean).join('; ') || undefined,
    findings,
    recommendations,
  };
}
