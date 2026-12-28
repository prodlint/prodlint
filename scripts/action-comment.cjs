// Builds the PR comment that the GitHub Action (action.yml) posts.
//
// This used to be an inline `node -e "..."` in action.yml, where bash's double-quote
// processing quietly rewrote the escaper's regex and dropped the backslash from it.
// Anything here that comes from the scanned repo — file paths, and finding messages that
// echo import names, table names and the like — is untrusted. It's flattened to one line
// so it can't open new markdown blocks, and rendered as inline code, where GitHub doesn't
// autolink, @-mention or render HTML.
//
// Usage: node scripts/action-comment.cjs <prodlint-result.json> <comment.md>
// INPUT_PATH, the folder that was scanned, goes in front of the file names when it isn't the root.

const fs = require('fs');

const MAX_LISTED = 10;
const MAX_FIELD_LENGTH = 300;

// Control characters (newlines included) and the Unicode line and paragraph separators.
const CONTROL_CHARS = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/gu;

function singleLine(value) {
  const flat = String(value).replace(CONTROL_CHARS, ' ').trim();
  return flat.length > MAX_FIELD_LENGTH ? `${flat.slice(0, MAX_FIELD_LENGTH)}…` : flat;
}

// A code span only closes on a backtick run as long as its fence, so the fence is one
// backtick longer than the longest run inside. Content touching a fence gets padded.
function inlineCode(value) {
  const text = singleLine(value);
  const longestRun = Math.max(0, ...(text.match(/`+/g) || []).map((run) => run.length));
  const fence = '`'.repeat(longestRun + 1);
  const pad = text.startsWith('`') || text.endsWith('`') ? ' ' : '';
  return `${fence}${pad}${text}${pad}${fence}`;
}

// The rule's page, with an example and the fix. Only for what can be a rule's id, so nothing
// else gets into the address
function ruleLink(ruleId) {
  const code = inlineCode(ruleId);
  return /^[a-z][a-z0-9-]{0,60}$/.test(String(ruleId)) ? `[${code}](https://prodlint.com/rules/${ruleId})` : code;
}

// For table cells: escape every character with markdown meaning, backslash first.
function plain(value) {
  return singleLine(value).replace(/[\\`*_{}[\]()<>#|~!&]/g, '\\$&');
}

// A critical finding fails the check whatever the score, so it decides the icon too
function scoreIcon(score, criticals) {
  if (criticals > 0) return '🚨';
  if (score >= 80) return '✅';
  if (score >= 60) return '⚠️';
  return '🚨';
}

function categoryIcon(score) {
  if (score >= 80) return '🟢';
  if (score >= 60) return '🟡';
  return '🔴';
}

function buildComment(result, scannedPath = '.') {
  const score = Number(result.overallScore) || 0;
  const folder = scannedPath.trim().replace(/^(?:\.\/)+|\/+$/g, '');
  const inRepo = (file) => (folder === '' || folder === '.' || folder.startsWith('/') ? file : `${folder}/${file}`);
  const of = (severity) => (result.findings || []).filter((f) => f.severity === severity);
  const criticals = of('critical');
  if (Number(result.filesScanned) === 0 && (result.findings || []).length === 0) {
    return `## ⚠️ prodlint had nothing to scan\n\nThere are no JavaScript or TypeScript files in ${inlineCode(scannedPath)}. Check the action's \`path\` input.`;
  }
  const lines = [
    `## ${scoreIcon(score, criticals.length)} Production Readiness: **${score}/100**`,
    '',
    '| Category | Score | Issues |',
    '|----------|-------|--------|',
  ];

  for (const c of result.categoryScores || []) {
    const categoryScore = Number(c.score) || 0;
    lines.push(`| ${categoryIcon(categoryScore)} ${plain(c.category)} | ${categoryScore}/100 | ${Number(c.findingCount) || 0} |`);
  }

  // With no criticals, the warnings are what a score below the threshold is about
  const listed = criticals.length > 0 ? criticals : of('warning');
  if (listed.length > 0) {
    lines.push('', criticals.length > 0 ? '### Critical Issues' : '### Warnings', '');
    for (const f of listed.slice(0, MAX_LISTED)) {
      lines.push(`- ${ruleLink(f.ruleId)} ${inlineCode(`${inRepo(f.file)}:${Number(f.line) || 0}`)} — ${inlineCode(f.message)}`);
    }
    if (listed.length > MAX_LISTED) {
      lines.push(`- ...and ${listed.length - MAX_LISTED} more`);
    }
  }

  // Said here because a pull request can add the comment that silences what it brings in
  const silenced = Number(result.suppressed) || 0;
  if (silenced > 0) lines.push('', `${silenced} finding${silenced === 1 ? '' : 's'} silenced by \`prodlint-disable\` comments`);

  lines.push('', '---');
  lines.push(`*Scanned ${Number(result.filesScanned) || 0} files in ${Number(result.scanDurationMs) || 0}ms · [prodlint](https://prodlint.com)*`);
  return lines.join('\n');
}

if (require.main === module) {
  const [resultPath, outputPath] = process.argv.slice(2);
  const result = JSON.parse(fs.readFileSync(resultPath, 'utf8'));
  fs.writeFileSync(outputPath, buildComment(result, process.env.INPUT_PATH) + '\n');
}

module.exports = { buildComment, inlineCode, singleLine };
