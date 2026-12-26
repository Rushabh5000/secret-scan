#!/usr/bin/env node
'use strict';

const fs   = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const VERSION = '1.0.0';

// ─── Secret rules ─────────────────────────────────────────────────────────────
// Each rule: { name, pattern (regex), severity: 'high'|'medium'|'low' }
const RULES = [
  // Private key blocks
  { name: 'Private Key',           severity: 'high',
    re: /-----BEGIN\s+(RSA\s+|EC\s+|DSA\s+|OPENSSH\s+)?PRIVATE KEY/i },
  // AWS
  { name: 'AWS Access Key',        severity: 'high',
    re: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: 'AWS Secret Key',        severity: 'high',
    re: /aws[_\-.]?secret[_\-.]?access[_\-.]?key\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})/i },
  // Stripe
  { name: 'Stripe Secret Key',     severity: 'high',
    re: /\bsk_(live|test)_[0-9a-zA-Z]{24,}\b/ },
  { name: 'Stripe Publishable Key', severity: 'medium',
    re: /\bpk_(live|test)_[0-9a-zA-Z]{24,}\b/ },
  // Google
  { name: 'Google API Key',        severity: 'high',
    re: /\bAIza[0-9A-Za-z\-_]{35}\b/ },
  { name: 'Google OAuth Token',    severity: 'high',
    re: /\bya29\.[0-9A-Za-z\-_]+/ },
  // GitHub
  { name: 'GitHub Token',          severity: 'high',
    re: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/ },
  { name: 'GitHub Classic Token',  severity: 'high',
    re: /\bghp_[A-Za-z0-9]{36}\b/ },
  // Slack
  { name: 'Slack Token',           severity: 'high',
    re: /\bxox[baprs]-[0-9A-Za-z\-]{10,}\b/ },
  { name: 'Slack Webhook',         severity: 'medium',
    re: /hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/ },
  // SendGrid
  { name: 'SendGrid API Key',      severity: 'high',
    re: /\bSG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}\b/ },
  // Twilio
  { name: 'Twilio Account SID',    severity: 'medium',
    re: /\bAC[a-z0-9]{32}\b/ },
  { name: 'Twilio Auth Token',     severity: 'high',
    re: /twilio.*auth.*token\s*[:=]\s*["']?[a-z0-9]{32}/i },
  // JWT
  { name: 'JWT Token',             severity: 'medium',
    re: /\beyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b/ },
  // Database URLs
  { name: 'Database URL (with password)', severity: 'high',
    re: /(postgres|postgresql|mysql|mongodb|redis):\/\/[^:]+:[^@\s"']{4,}@/ },
  // Generic password assignments
  { name: 'Hardcoded Password',    severity: 'medium',
    re: /(?:password|passwd|pwd|secret)\s*[:=]\s*["'](?!<|>|\$|\{)[^"']{6,}["']/i },
  // Generic API key assignments
  { name: 'Hardcoded API Key',     severity: 'medium',
    re: /(?:api[_\-.]?key|apikey|api[_\-.]?secret)\s*[:=]\s*["'][A-Za-z0-9\-_]{16,}["']/i },
  // NPM publish tokens
  { name: 'NPM Token',             severity: 'high',
    re: /\bnpm_[A-Za-z0-9]{36}\b/ },
  // Heroku
  { name: 'Heroku API Key',        severity: 'high',
    re: /heroku.*[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i },
  // Square
  { name: 'Square Access Token',   severity: 'high',
    re: /\bEAAAE[A-Za-z0-9\-_]{60,}\b/ },
  // Telegram
  { name: 'Telegram Bot Token',    severity: 'high',
    re: /\b\d{9,10}:[A-Za-z0-9\-_]{35}\b/ },
];

// Files/dirs to always skip
const SKIP_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', 'out', '.next', '.nuxt',
  'vendor', 'venv', '.venv', 'target', '.turbo', 'coverage',
]);

// File extensions to skip (binary/compiled)
const SKIP_EXTS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.bmp', '.ico', '.svg',
  '.pdf', '.zip', '.tar', '.gz', '.rar', '.7z',
  '.exe', '.dll', '.so', '.dylib', '.bin', '.wasm',
  '.ttf', '.otf', '.woff', '.woff2', '.eot',
  '.mp3', '.mp4', '.wav', '.avi', '.mov',
  '.lock',  // yarn.lock / package-lock too noisy
]);

// Known-safe filenames to skip
const SKIP_FILES = new Set([
  '.env.example', '.env.sample', '.env.template', 'changelog.md', 'readme.md',
]);

// ─── ANSI ─────────────────────────────────────────────────────────────────────
const isTTY  = process.stdout.isTTY;
const c      = (code, t) => isTTY ? `\x1b[${code}m${t}\x1b[0m` : t;
const bold   = t => c('1',  t);
const dim    = t => c('2',  t);
const red    = t => c('31', t);
const green  = t => c('32', t);
const yellow = t => c('33', t);
const cyan   = t => c('36', t);

function severityColor(s) {
  return s === 'high' ? red(s.toUpperCase()) : yellow(s.toUpperCase());
}

// ─── Scanner ──────────────────────────────────────────────────────────────────
function scanContent(filePath, content, displayPath) {
  const findings = [];
  const lines    = content.split('\n');

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    for (const rule of RULES) {
      rule.re.lastIndex = 0;
      if (rule.re.test(line)) {
        // Redact the match in the snippet
        const snippet = line.trim().slice(0, 120).replace(rule.re, m =>
          m.slice(0, 4) + '…' + '*'.repeat(Math.max(0, m.length - 4))
        );
        findings.push({
          rule:     rule.name,
          severity: rule.severity,
          file:     displayPath,
          line:     i + 1,
          snippet,
        });
      }
    }
  }
  return findings;
}

function walkAndScan(rootDir) {
  const all = [];
  let fileCount = 0;

  (function walk(dir) {
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }

    for (const e of entries) {
      if (SKIP_DIRS.has(e.name)) continue;
      const full = path.join(dir, e.name);

      if (e.isDirectory()) { walk(full); continue; }

      const ext      = path.extname(e.name).toLowerCase();
      const basename = e.name.toLowerCase();
      if (SKIP_EXTS.has(ext) || SKIP_FILES.has(basename)) continue;

      let content;
      try { content = fs.readFileSync(full, 'utf8'); } catch { continue; }

      fileCount++;
      const display = path.relative(rootDir, full).replace(/\\/g, '/');
      all.push(...scanContent(full, content, display));
    }
  })(rootDir);

  return { findings: all, fileCount };
}

// ─── Git history scan ─────────────────────────────────────────────────────────
function scanGitHistory(repoDir, maxCommits = 100) {
  const all = [];
  let scanned = 0;

  try {
    // Get list of recent commits (array args — never a shell string, even though
    // maxCommits is currently always the hardcoded default)
    const logR = spawnSync(
      'git', ['log', '--oneline', `-${Math.max(1, parseInt(maxCommits, 10) || 100)}`, '--format=%H'],
      { cwd: repoDir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }
    );
    const log = logR.status === 0 ? (logR.stdout || '').trim() : '';

    if (!log) return { findings: all, scanned };
    const hashes = log.split('\n').filter(Boolean);

    for (const hash of hashes) {
      let diff;
      try {
        const r = spawnSync('git', ['show', hash, '--diff-filter=A', '-U0', '--format='],
          { cwd: repoDir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }
        );
        if (r.status !== 0) continue;
        diff = r.stdout || '';
      } catch { continue; }

      scanned++;
      const lines = diff.split('\n');
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (!line.startsWith('+') || line.startsWith('+++')) continue;
        const content = line.slice(1);

        for (const rule of RULES) {
          rule.re.lastIndex = 0;
          if (rule.re.test(content)) {
            const snippet = content.trim().slice(0, 120).replace(rule.re, m =>
              m.slice(0, 4) + '…' + '*'.repeat(Math.max(0, m.length - 4))
            );
            all.push({
              rule:     rule.name,
              severity: rule.severity,
              file:     `git:${hash.slice(0, 7)}`,
              line:     i + 1,
              snippet,
            });
          }
        }
      }
    }
  } catch {}

  return { findings: all, scanned };
}

// ─── CLI ──────────────────────────────────────────────────────────────────────
const args       = process.argv.slice(2);
const flags      = new Set(args.filter(a => a.startsWith('-')));
const positional = args.filter(a => !a.startsWith('-'));

if (flags.has('--version') || flags.has('-v')) {
  console.log(`secret-scan v${VERSION}`); process.exit(0);
}

if (flags.has('--help') || flags.has('-h')) {
  console.log(`
${bold('secret-scan')} — Scan for accidentally committed secrets

${bold('USAGE')}
  secret-scan [directory] [options]

${bold('OPTIONS')}
  --git          Also scan last 100 commits in git history
  --strict       Exit code 1 on any findings (default: exit 1 only on high severity)
  --json         Output as JSON
  --version      Show version
  --help         Show this help

${bold('DETECTS')}
  AWS keys · Stripe keys · Google API keys · GitHub tokens · Slack tokens
  SendGrid · Twilio · JWT tokens · Database URLs with passwords
  Hardcoded passwords/API keys · NPM tokens · Telegram bot tokens · Private keys

${bold('EXAMPLES')}
  secret-scan                  Scan current directory
  secret-scan ./backend        Scan a specific directory
  secret-scan --git            Include git history scan
  secret-scan --strict         Exit 1 on any finding (CI mode)
`);
  process.exit(0);
}

const targetDir  = path.resolve(positional[0] || '.');
const scanGit    = flags.has('--git');
const strict     = flags.has('--strict');
const asJson     = flags.has('--json');

if (!fs.existsSync(targetDir)) {
  console.error(red(`\nDirectory not found: ${targetDir}\n`)); process.exit(1);
}

if (!asJson) process.stderr.write(dim('Scanning files…\r'));
const { findings: fileFindings, fileCount } = walkAndScan(targetDir);

let gitFindings = [], gitCommits = 0;
if (scanGit) {
  if (!asJson) process.stderr.write(dim('Scanning git history…\r'));
  const g = scanGitHistory(targetDir);
  gitFindings = g.findings;
  gitCommits  = g.scanned;
}

const all = [...fileFindings, ...gitFindings];

// Deduplicate by rule+file+line
const seen = new Set();
const deduped = all.filter(f => {
  const key = `${f.rule}|${f.file}|${f.line}`;
  if (seen.has(key)) return false;
  seen.add(key);
  return true;
});

const high   = deduped.filter(f => f.severity === 'high');
const medium = deduped.filter(f => f.severity === 'medium');

if (asJson) {
  console.log(JSON.stringify({
    scanned: { files: fileCount, commits: gitCommits },
    findings: deduped,
  }, null, 2));
  process.exit((strict ? deduped.length > 0 : high.length > 0) ? 1 : 0);
}

process.stderr.write('                        \r');

console.log(`\n${bold('secret-scan')}  ${cyan(path.basename(targetDir))}`);
const scanInfo = [`${fileCount} files`];
if (scanGit) scanInfo.push(`${gitCommits} commits`);
console.log(dim(`  Scanned ${scanInfo.join(', ')}\n`));

if (!deduped.length) {
  console.log(green('  ✓ No secrets found.\n'));
  process.exit(0);
}

console.log(red(`  ✘ ${deduped.length} potential secret(s) found:\n`));

// Group by severity
for (const severity of ['high', 'medium', 'low']) {
  const group = deduped.filter(f => f.severity === severity);
  if (!group.length) continue;

  console.log(`  ${severityColor(severity)}:`);
  for (const f of group) {
    console.log(`    ${bold(f.rule.padEnd(30))} ${cyan(f.file + ':' + f.line)}`);
    console.log(dim(`      ${f.snippet}`));
  }
  console.log();
}

console.log(dim('  Snippets are redacted. Review the flagged files manually.'));
if (scanGit) {
  console.log(dim('  Git findings show the commit hash — use `git show <hash>` to inspect.'));
}
console.log();

const exitCode = (strict ? deduped.length > 0 : high.length > 0) ? 1 : 0;
process.exit(exitCode);
