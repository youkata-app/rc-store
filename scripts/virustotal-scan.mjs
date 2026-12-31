#!/usr/bin/env node
/**
 * Scan release binaries via VirusTotal API v3 and format a Markdown report table.
 *
 * Usage (CLI):
 *   node scripts/virustotal-scan.mjs --files ./a.apk ./b.exe \
 *     [--markdown-out vt.md] [--json-out vt.json] \
 *     [--timeout-sec 180] [--poll-interval-sec 20]
 *
 * Auth:
 *   Reads VT_API_KEY from environment or gitignored .env.rc-store.
 *   Never prints or commits the API key.
 *
 * Sharing notice:
 *   Standard VirusTotal submissions are shared with the VirusTotal community
 *   and security partners. Existing reports are always checked by SHA-256 first;
 *   files are uploaded only when VirusTotal returns 404 NotFoundError.
 */

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const VT_API_BASE = 'https://www.virustotal.com/api/v3';
const DIRECT_UPLOAD_MAX_BYTES = 32 * 1024 * 1024;
const LARGE_UPLOAD_MAX_BYTES = 650 * 1024 * 1024;
const DEFAULT_TIMEOUT_SEC = 180;
const DEFAULT_POLL_INTERVAL_SEC = 20;
const VT_BLOCK_START = '<!-- vt-scan:start -->';
const VT_BLOCK_END = '<!-- vt-scan:end -->';

function loadLocalEnv() {
  const envPath = path.resolve(process.cwd(), '.env.rc-store');
  if (!fs.existsSync(envPath)) return;
  for (const line of fs.readFileSync(envPath, 'utf8').split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq <= 0) continue;
    const key = trimmed.slice(0, eq).trim();
    const val = trimmed.slice(eq + 1).trim();
    if (!process.env[key]) process.env[key] = val;
  }
}

export async function computeSha256(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('error', reject);
    stream.on('end', () => resolve(hash.digest('hex').toLowerCase()));
  });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function statsToSummary(stats = {}) {
  const malicious = Number(stats.malicious || 0);
  const suspicious = Number(stats.suspicious || 0);
  const undetected = Number(stats.undetected || 0);
  const harmless = Number(stats.harmless || 0);
  const flagged = malicious + suspicious;
  const total = flagged + undetected + harmless;
  if (total === 0) return { flagged, total, label: 'Pending (no engine results yet)' };
  const label = flagged > 0 ? `${flagged}/${total} flagged` : `${flagged}/${total} clean`;
  return { flagged, total, label };
}

function permalinkFor(sha256) {
  return `https://www.virustotal.com/gui/file/${sha256}`;
}

async function vtFetchJson(url, apiKey, fetchFn = fetch) {
  let attempt = 0;
  while (attempt < 2) {
    const res = await fetchFn(url, {
      headers: { 'x-apikey': apiKey, Accept: 'application/json' },
    });
    if (res.status === 429 && attempt === 0) {
      const retryAfter = Number(res.headers.get('retry-after') || 20);
      await sleep(Math.min(Math.max(retryAfter, 5), 60) * 1000);
      attempt++;
      continue;
    }
    const text = await res.text();
    const json = text ? JSON.parse(text) : null;
    return { status: res.status, ok: res.ok, json };
  }
  throw new Error(`VirusTotal rate limit exceeded for ${url}`);
}

function curlUpload(uploadUrl, filePath, apiKey) {
  const curlBin = process.platform === 'win32' ? 'curl.exe' : 'curl';
  const safeKey = apiKey.replace(/["\\\r\n]/g, '');
  // Pass API key via curl stdin config so it never appears in process arguments.
  const config = `header = "x-apikey: ${safeKey}"\n`;
  const raw = execFileSync(
    curlBin,
    ['-sS', '--fail-with-body', '-K', '-', '-X', 'POST', '-F', `file=@${filePath}`, uploadUrl],
    { input: config, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] },
  );
  return JSON.parse(raw);
}

async function uploadFile(filePath, sizeBytes, apiKey, { fetchFn = fetch, uploadFn = curlUpload } = {}) {
  let uploadUrl = `${VT_API_BASE}/files`;
  if (sizeBytes > DIRECT_UPLOAD_MAX_BYTES) {
    const urlRes = await vtFetchJson(`${VT_API_BASE}/files/upload_url`, apiKey, fetchFn);
    if (!urlRes.ok || !urlRes.json?.data) {
      throw new Error(`VirusTotal upload_url failed: HTTP ${urlRes.status}`);
    }
    uploadUrl = urlRes.json.data;
  }
  const uploaded = uploadFn(uploadUrl, filePath, apiKey);
  const analysisId = uploaded?.data?.id;
  if (!analysisId) throw new Error('VirusTotal upload succeeded without returning analysis ID');
  return analysisId;
}

async function pollAnalysis(analysisId, apiKey, timeoutSec, pollIntervalSec, fetchFn = fetch) {
  const deadline = Date.now() + timeoutSec * 1000;
  const intervalMs = Math.max(pollIntervalSec, 5) * 1000;
  while (Date.now() < deadline) {
    await sleep(Math.min(intervalMs, Math.max(deadline - Date.now(), 0)));
    const res = await vtFetchJson(`${VT_API_BASE}/analyses/${encodeURIComponent(analysisId)}`, apiKey, fetchFn);
    if (!res.ok) {
      throw new Error(`VirusTotal analysis lookup failed: HTTP ${res.status}`);
    }
    const attrs = res.json?.data?.attributes || {};
    if (attrs.status === 'completed') {
      return { completed: true, stats: attrs.stats || {}, analysisDate: attrs.date || null };
    }
  }
  return { completed: false, stats: null, analysisDate: null };
}

export async function scanSingleFile(filePath, apiKey, opts = {}) {
  const {
    timeoutSec = DEFAULT_TIMEOUT_SEC,
    pollIntervalSec = DEFAULT_POLL_INTERVAL_SEC,
    fetchFn = fetch,
    uploadFn = curlUpload,
    log = console.log,
  } = opts;

  const fileName = path.basename(filePath);
  const sizeBytes = fs.statSync(filePath).size;
  const sha256 = await computeSha256(filePath);
  const permalink = permalinkFor(sha256);

  const existing = await vtFetchJson(`${VT_API_BASE}/files/${sha256}`, apiKey, fetchFn);
  if (existing.ok) {
    const attrs = existing.json?.data?.attributes || {};
    const summary = statsToSummary(attrs.last_analysis_stats);
    log(`[vt] Cached report for ${fileName}: ${summary.label}`);
    return { file: fileName, sha256, sizeBytes, status: 'completed', source: 'cache', ...summary, permalink };
  }

  // Only a confirmed 404 permits uploading. Permission, quota, or 5xx errors must abort.
  if (existing.status !== 404) {
    throw new Error(`VirusTotal lookup failed for ${fileName}: HTTP ${existing.status}`);
  }

  if (sizeBytes > LARGE_UPLOAD_MAX_BYTES) {
    log(`[vt] Skipping upload for ${fileName}: exceeds 650 MB VirusTotal limit`);
    return {
      file: fileName,
      sha256,
      sizeBytes,
      status: 'skipped',
      source: 'size-limit',
      flagged: 0,
      total: 0,
      label: 'Skipped (>650 MB limit)',
      permalink,
    };
  }

  log(`[vt] Uploading ${fileName} (${(sizeBytes / (1024 * 1024)).toFixed(1)} MB) to VirusTotal...`);
  const analysisId = await uploadFile(filePath, sizeBytes, apiKey, { fetchFn, uploadFn });
  const polled = await pollAnalysis(analysisId, apiKey, timeoutSec, pollIntervalSec, fetchFn);
  if (!polled.completed) {
    log(`[vt] Analysis still pending for ${fileName}; linking report URL`);
    return {
      file: fileName,
      sha256,
      sizeBytes,
      status: 'pending',
      source: 'upload',
      analysisId,
      flagged: 0,
      total: 0,
      label: 'Pending scan',
      permalink,
    };
  }

  const summary = statsToSummary(polled.stats);
  log(`[vt] Scan complete for ${fileName}: ${summary.label}`);
  return {
    file: fileName,
    sha256,
    sizeBytes,
    status: 'completed',
    source: 'upload',
    analysisId,
    ...summary,
    permalink,
  };
}

export async function scanFiles(filePaths, opts = {}) {
  loadLocalEnv();
  const apiKey = opts.apiKey || process.env.VT_API_KEY || '';
  if (!apiKey) throw new Error('VT_API_KEY is not set (add it to .env.rc-store or environment)');

  const results = [];
  for (const filePath of filePaths) {
    if (!fs.existsSync(filePath)) {
      throw new Error(`File not found for VirusTotal scan: ${filePath}`);
    }
    results.push(await scanSingleFile(filePath, apiKey, opts));
  }
  return results;
}

export function formatMarkdownSection(results) {
  if (!results || results.length === 0) return '';
  const rows = results.map((r) => {
    const safeName = String(r.file).replace(/\|/g, '\\|');
    const reportCell = `[View report](${r.permalink})`;
    return `| \`${safeName}\` | ${r.label} | \`${r.sha256}\` | ${reportCell} |`;
  });
  return [
    VT_BLOCK_START,
    '## VirusTotal Scan',
    '',
    '| File | Result | SHA-256 | Report |',
    '| --- | --- | --- | --- |',
    ...rows,
    '',
    '_Note: Standard VirusTotal scans share release binaries with security partners. Zero detections do not guarantee absence of risk._',
    VT_BLOCK_END,
  ].join('\n');
}

export function mergeNotesWithVtSection(existingNotes, vtSection) {
  const base = String(existingNotes || '').trimEnd();
  if (!vtSection) return base;
  const startIdx = base.indexOf(VT_BLOCK_START);
  const endIdx = base.indexOf(VT_BLOCK_END);
  if (startIdx >= 0 && endIdx > startIdx) {
    const before = base.slice(0, startIdx).trimEnd();
    const after = base.slice(endIdx + VT_BLOCK_END.length).trimStart();
    return [before, vtSection, after].filter(Boolean).join('\n\n');
  }
  return base ? `${base}\n\n${vtSection}` : vtSection;
}

function parseCliArgs(argv) {
  const opts = { files: [], timeoutSec: DEFAULT_TIMEOUT_SEC, pollIntervalSec: DEFAULT_POLL_INTERVAL_SEC };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--files') {
      while (argv[i + 1] && !argv[i + 1].startsWith('--')) opts.files.push(argv[++i]);
    } else if (a === '--markdown-out') {
      opts.markdownOut = argv[++i];
    } else if (a === '--json-out') {
      opts.jsonOut = argv[++i];
    } else if (a === '--timeout-sec') {
      opts.timeoutSec = Number(argv[++i]);
    } else if (a === '--poll-interval-sec') {
      opts.pollIntervalSec = Number(argv[++i]);
    }
  }
  return opts;
}

async function main() {
  const opts = parseCliArgs(process.argv.slice(2));
  if (opts.files.length === 0) {
    console.error(
      'Usage: node scripts/virustotal-scan.mjs --files <file...> [--markdown-out vt.md] [--json-out vt.json] [--timeout-sec 180] [--poll-interval-sec 20]',
    );
    process.exit(1);
  }
  const results = await scanFiles(opts.files, {
    timeoutSec: opts.timeoutSec,
    pollIntervalSec: opts.pollIntervalSec,
  });
  const markdown = formatMarkdownSection(results);
  if (opts.markdownOut) fs.writeFileSync(opts.markdownOut, `${markdown}\n`, 'utf8');
  if (opts.jsonOut) fs.writeFileSync(opts.jsonOut, `${JSON.stringify(results, null, 2)}\n`, 'utf8');
  if (!opts.markdownOut) console.log(`\n${markdown}`);
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main().catch((err) => {
    console.error(`[vt] Error: ${err.message}`);
    process.exit(1);
  });
}
