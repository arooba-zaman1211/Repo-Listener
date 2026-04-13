import express from "express";
import crypto from "crypto";
import dotenv from "dotenv";
import fs from "fs/promises";
import path from "path";
import { MongoClient } from "mongodb";

dotenv.config();

const app = express();
const secret = process.env.WEBHOOK_SECRET;
const port = process.env.PORT || 3000;
const githubToken = process.env.GITHUB_TOKEN;
const autoOpenPr = process.env.AUTO_OPEN_PR === "true";
const outputRoot = process.env.OUTPUT_DIR || process.cwd();
const maxDocFilesInFullScan = Number(process.env.MAX_DOC_FILES_IN_FULL_SCAN || 30);
const schemaVersion = "1.0.0";
const maxFilePreviewChars = Number(process.env.MAX_FILE_PREVIEW_CHARS || 800);
const kvRestUrl = process.env.KV_REST_API_URL;
const kvRestToken = process.env.KV_REST_API_TOKEN;
const kvEnabled = Boolean(kvRestUrl && kvRestToken);
const defaultRepo = process.env.DEFAULT_REPO || "";
const mongoUri = process.env.MONGODB_URI;
const mongoDbName = process.env.MONGODB_DB_NAME || "repo_listener";
const mongoEnabled = Boolean(mongoUri);
let mongoClient;
let mongoDb;

if (!secret) {
  throw new Error("Missing WEBHOOK_SECRET in .env");
}

app.use(
  express.json({
    verify: (req, _res, buf) => {
      req.rawBody = buf;
    },
  })
);

app.get("/", (req, res) => {
  res.send("Server is running");
});

function verifySignature(req) {
  const signature = req.header("x-hub-signature-256");
  if (!signature || !req.rawBody) return false;

  const hmac = crypto.createHmac("sha256", secret);
  const digest = "sha256=" + hmac.update(req.rawBody).digest("hex");

  const sigBuf = Buffer.from(signature);
  const digestBuf = Buffer.from(digest);

  if (sigBuf.length !== digestBuf.length) {
    return false;
  }

  return crypto.timingSafeEqual(sigBuf, digestBuf);
}

function classifyChangedFile(filePath) {
  const normalized = filePath.toLowerCase();

  if (
    normalized.startsWith("docs/") ||
    normalized === "readme.md" ||
    normalized.startsWith("readme")
  ) {
    return "docs_change";
  }

  if (
    /(route|router|controller|endpoint|api)/.test(normalized) &&
    /\.(js|ts|py|go|java|kt|rb|php)$/.test(normalized)
  ) {
    return "api_route_candidate";
  }

  if (
    /(schema|model|dto|entity|openapi|swagger|types?)/.test(normalized) &&
    /\.(js|ts|json|ya?ml|py|go|java|kt|rb|php)$/.test(normalized)
  ) {
    return "schema_candidate";
  }

  if (
    normalized.endsWith(".yml") ||
    normalized.endsWith(".yaml") ||
    normalized.endsWith(".json") ||
    normalized.endsWith(".toml") ||
    normalized.endsWith(".env") ||
    normalized.includes("config")
  ) {
    return "config_candidate";
  }

  return "other";
}

function extractRouteChangesFromPatch(filePath, patchText) {
  const changes = [];
  if (!patchText) return changes;

  const routeRegex =
    /(?:app|router)\.(get|post|put|patch|delete|options|head)\s*\(\s*['"`]([^'"`]+)['"`]/i;

  for (const rawLine of patchText.split("\n")) {
    if (!rawLine || rawLine.startsWith("@@") || rawLine.startsWith("+++")) {
      continue;
    }

    const isAdded = rawLine.startsWith("+");
    const isRemoved = rawLine.startsWith("-");
    if (!isAdded && !isRemoved) continue;

    const line = rawLine.slice(1);
    const match = line.match(routeRegex);
    if (!match) continue;

    changes.push({
      file: filePath,
      action: isAdded ? "added" : "removed",
      method: match[1].toUpperCase(),
      route: match[2],
      confidence: "high_confidence",
    });
  }

  return changes;
}

function extractSchemaSignals(filePath, patchText, classification) {
  if (!patchText) {
    return classification === "schema_candidate"
      ? [
          {
            file: filePath,
            type: "schema_change",
            signal: "Patch unavailable or truncated",
            confidence: "needs_review",
          },
        ]
      : [];
  }

  const signals = [];
  const schemaHints = /(required|properties|type|enum|nullable|format|oneOf|allOf)/i;

  for (const rawLine of patchText.split("\n")) {
    if (!rawLine || rawLine.startsWith("@@")) continue;
    if (!rawLine.startsWith("+") && !rawLine.startsWith("-")) continue;

    const line = rawLine.slice(1).trim();
    if (!schemaHints.test(line)) continue;

    signals.push({
      file: filePath,
      type: "schema_change",
      signal: line,
      confidence: classification === "schema_candidate" ? "high_confidence" : "needs_review",
    });
  }

  return signals;
}

function buildAnalysis(payload, compareData) {
  const files = compareData.files || [];
  const fileAnalyses = [];
  const endpointChanges = [];
  const schemaChanges = [];

  for (const file of files) {
    const classification = classifyChangedFile(file.filename);
    const patch = file.patch || "";

    const routeFindings = extractRouteChangesFromPatch(file.filename, patch);
    const schemaFindings = extractSchemaSignals(file.filename, patch, classification);

    endpointChanges.push(...routeFindings);
    schemaChanges.push(...schemaFindings);

    fileAnalyses.push({
      path: file.filename,
      status: file.status,
      additions: file.additions,
      deletions: file.deletions,
      classification,
      hasPatch: Boolean(file.patch),
    });
  }

  const hasNeedsReview =
    schemaChanges.some((item) => item.confidence === "needs_review") ||
    fileAnalyses.some(
      (item) =>
        (item.classification === "api_route_candidate" ||
          item.classification === "schema_candidate") &&
        !item.hasPatch
    );

  const impactedDocs = ["docs/CHANGELOG.md", "docs/IMPACTED_DOCS.md"];
  if (endpointChanges.length > 0 || schemaChanges.length > 0) {
    impactedDocs.push("docs/API.md");
  }

  const shortSha = (payload.after || "").slice(0, 7);

  return {
    repo: payload.repository?.full_name,
    branch: payload.ref,
    before: payload.before,
    after: payload.after,
    shortSha,
    compareUrl: compareData.html_url,
    totalFilesChanged: files.length,
    fileAnalyses,
    endpointChanges,
    schemaChanges,
    confidence: hasNeedsReview ? "needs_review" : "high_confidence",
    impactedDocs,
    generatedAt: new Date().toISOString(),
  };
}

function buildChangelogEntry(analysis) {
  const lines = [];
  lines.push(`## ${analysis.shortSha || "unknown"} - ${analysis.generatedAt}`);
  lines.push("");
  lines.push(`Repo: ${analysis.repo}`);
  lines.push(`Branch: ${analysis.branch}`);
  if (analysis.compareUrl) {
    lines.push(`Compare: ${analysis.compareUrl}`);
  }
  lines.push(`Confidence: ${analysis.confidence}`);
  lines.push("");
  lines.push("### Summary");
  lines.push(`- Files changed: ${analysis.totalFilesChanged}`);
  lines.push(`- Endpoint changes: ${analysis.endpointChanges.length}`);
  lines.push(`- Schema signals: ${analysis.schemaChanges.length}`);
  lines.push("");

  if (analysis.endpointChanges.length > 0) {
    lines.push("### Endpoint Changes");
    for (const change of analysis.endpointChanges) {
      lines.push(`- ${change.action.toUpperCase()} ${change.method} ${change.route} (${change.file})`);
    }
    lines.push("");
  }

  if (analysis.schemaChanges.length > 0) {
    lines.push("### Schema Signals");
    for (const change of analysis.schemaChanges.slice(0, 20)) {
      lines.push(`- ${change.confidence}: ${change.file} -> ${change.signal}`);
    }
    lines.push("");
  }

  return lines.join("\n");
}

function buildImpactedDocsContent(analysis) {
  const lines = [];
  lines.push("# Impacted Docs");
  lines.push("");
  lines.push(`Generated at: ${analysis.generatedAt}`);
  lines.push(`Confidence: ${analysis.confidence}`);
  lines.push("");
  for (const docPath of analysis.impactedDocs) {
    lines.push(`- ${docPath}`);
  }
  lines.push("");
  lines.push("## Review Queue");
  lines.push("");
  const reviewItems = analysis.schemaChanges.filter(
    (item) => item.confidence === "needs_review"
  );
  if (reviewItems.length === 0) {
    lines.push("- none");
  } else {
    for (const item of reviewItems.slice(0, 20)) {
      lines.push(`- ${item.file}: ${item.signal}`);
    }
  }
  lines.push("");
  return lines.join("\n");
}

async function ensureDir(dirPath) {
  await fs.mkdir(dirPath, { recursive: true });
}

async function writeLocalOutputs(payload, analysis, deliveryId) {
  const repoName = payload.repository?.full_name;
  const repoKeyName = repoKey(payload);
  if (mongoEnabled) {
    const existingData = await getRepoData(repoKeyName);
    const existingChangelog = existingData?.docs?.changelog || "";
    const header = "# Changelog\n\n";
    const nextChangelog = existingChangelog
      ? `${existingChangelog.trimEnd()}\n\n${buildChangelogEntry(analysis)}\n`
      : `${header}${buildChangelogEntry(analysis)}\n`;
    const runRecord = {
      deliveryId,
      receivedAt: new Date().toISOString(),
      repo: repoName,
      before: payload.before,
      after: payload.after,
      confidence: analysis.confidence,
    };
    const runs = Array.isArray(existingData?.runs) ? existingData.runs.slice(-99) : [];
    runs.push(runRecord);
    await upsertRepoData(repoKeyName, repoName, {
      docs: {
        ...(existingData?.docs || {}),
        changelog: nextChangelog,
        impactedDocs: buildImpactedDocsContent(analysis),
      },
      latestReport: analysis,
      runs,
    });
    return;
  }

  const docsDir = path.join(outputRoot, "docs");
  const analysisDir = path.join(outputRoot, "analysis");
  const runsDir = path.join(outputRoot, "runs");
  await Promise.all([ensureDir(docsDir), ensureDir(analysisDir), ensureDir(runsDir)]);

  const changelogPath = path.join(docsDir, "CHANGELOG.md");
  const impactedPath = path.join(docsDir, "IMPACTED_DOCS.md");
  const reportPath = path.join(
    analysisDir,
    `report-${analysis.shortSha || Date.now()}.json`
  );
  const runPath = path.join(runsDir, `${deliveryId || Date.now()}.json`);

  let existingChangelog = "";
  try {
    existingChangelog = await fs.readFile(changelogPath, "utf8");
  } catch (err) {
    if (err.code !== "ENOENT") throw err;
  }

  const header = "# Changelog\n\n";
  const nextChangelog = existingChangelog
    ? `${existingChangelog.trimEnd()}\n\n${buildChangelogEntry(analysis)}\n`
    : `${header}${buildChangelogEntry(analysis)}\n`;

  await Promise.all([
    fs.writeFile(changelogPath, nextChangelog, "utf8"),
    fs.writeFile(impactedPath, buildImpactedDocsContent(analysis), "utf8"),
    fs.writeFile(reportPath, JSON.stringify(analysis, null, 2), "utf8"),
    fs.writeFile(
      runPath,
      JSON.stringify(
        {
          deliveryId,
          receivedAt: new Date().toISOString(),
          repo: payload.repository?.full_name,
          before: payload.before,
          after: payload.after,
          confidence: analysis.confidence,
        },
        null,
        2
      ),
      "utf8"
    ),
  ]);
}

function repoKey(payload) {
  return (payload.repository?.full_name || "unknown-repo").replace(/[\/\\]/g, "__");
}

function repoKeyFromName(repoName) {
  return (repoName || "unknown-repo").replace(/[\/\\]/g, "__");
}

async function initMongo() {
  if (!mongoEnabled) return;
  mongoClient = new MongoClient(mongoUri);
  await mongoClient.connect();
  mongoDb = mongoClient.db(mongoDbName);
  await Promise.all([
    mongoDb.collection("repo_data").createIndex({ updatedAt: -1 }),
    mongoDb.collection("snapshots").createIndex({ updatedAt: -1 }),
    mongoDb.collection("snapshots").createIndex({ repoKey: 1 }, { unique: true }),
  ]);
  console.log(`MongoDB enabled (db=${mongoDbName})`);
}

function repoDataCollection() {
  return mongoDb.collection("repo_data");
}

function snapshotsCollection() {
  return mongoDb.collection("snapshots");
}

async function getRepoData(repoKeyName) {
  if (!mongoEnabled) return null;
  return repoDataCollection().findOne({ _id: repoKeyName });
}

async function upsertRepoData(repoKeyName, repoName, patch) {
  if (!mongoEnabled) return;
  const now = new Date().toISOString();
  await repoDataCollection().updateOne(
    { _id: repoKeyName },
    {
      $set: {
        ...patch,
        repo: repoName,
        updatedAt: now,
      },
    },
    { upsert: true }
  );
}

function summaryMarkdownFromFacts(repoFacts, docsFacts, gaps, heading = "Repository Summary") {
  const lines = [];
  lines.push(`# ${heading}`);
  lines.push("");
  lines.push(`Generated at: ${new Date().toISOString()}`);
  lines.push(`Repo: ${repoFacts.repo}`);
  lines.push(`Branch: ${repoFacts.branch}`);
  lines.push(`Commit: ${repoFacts.sha}`);
  lines.push("");
  lines.push("## Repo Facts");
  lines.push(`- Total files: ${repoFacts.totalFiles}`);
  lines.push(`- API candidate files: ${repoFacts.apiCandidateFiles}`);
  lines.push(`- Schema candidate files: ${repoFacts.schemaCandidateFiles}`);
  lines.push(`- Docs files: ${repoFacts.docsFiles}`);
  lines.push("");
  lines.push("## Docs Facts");
  lines.push(`- Docs indexed: ${docsFacts.totalDocs}`);
  lines.push(`- Heading count: ${docsFacts.headingCount}`);
  lines.push(`- Mentioned endpoints: ${docsFacts.mentionedEndpoints}`);
  lines.push("");
  lines.push("## Coverage Gaps");
  lines.push(`- Endpoints not mentioned in docs: ${gaps.endpointsMissingInDocs.length}`);
  lines.push(`- Schema files not referenced in docs: ${gaps.schemasMissingInDocs.length}`);
  lines.push("");
  if (gaps.endpointsMissingInDocs.length > 0) {
    lines.push("### Endpoint Gaps");
    for (const endpoint of gaps.endpointsMissingInDocs.slice(0, 50)) {
      lines.push(`- ${endpoint}`);
    }
    lines.push("");
  }
  if (gaps.schemasMissingInDocs.length > 0) {
    lines.push("### Schema Gaps");
    for (const file of gaps.schemasMissingInDocs.slice(0, 50)) {
      lines.push(`- ${file}`);
    }
    lines.push("");
  }
  return lines.join("\n");
}

async function kvPipeline(commands) {
  if (!kvEnabled) return null;
  const response = await fetch(`${kvRestUrl}/pipeline`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${kvRestToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(commands),
  });
  if (!response.ok) {
    const text = await response.text();
    throw new Error(`KV pipeline failed: ${response.status} ${text}`);
  }
  return response.json();
}

async function kvSetJson(key, value) {
  if (!kvEnabled) return false;
  await kvPipeline([["SET", key, JSON.stringify(value)]]);
  return true;
}

async function kvGetJson(key) {
  if (!kvEnabled) return null;
  const result = await kvPipeline([["GET", key]]);
  const raw = result?.[0]?.result;
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

function fileTypeFromPath(filePath) {
  const normalized = filePath.toLowerCase();
  if (normalized.endsWith(".md") || normalized.startsWith("docs/")) return "docs";
  if (/(route|router|controller|endpoint|api)/.test(normalized)) return "api";
  if (/(schema|model|dto|entity|openapi|swagger|types?)/.test(normalized)) return "schema";
  if (normalized.endsWith(".json") || normalized.endsWith(".yaml") || normalized.endsWith(".yml")) {
    return "config";
  }
  return "source";
}

function extractSchemaSymbolsFromText(text) {
  const symbols = new Set();
  const regexes = [
    /\b(?:class|interface|type|enum)\s+([A-Z][A-Za-z0-9_]*)/g,
    /["']([A-Za-z][A-Za-z0-9_]{2,})["']\s*:/g,
  ];
  for (const regex of regexes) {
    let match = regex.exec(text);
    while (match) {
      const name = match[1];
      if (name && name.length <= 64) symbols.add(name);
      match = regex.exec(text);
    }
  }
  return Array.from(symbols).slice(0, 80);
}

function extractDocHeadings(text) {
  return text
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => /^#{1,6}\s+/.test(line))
    .map((line) => line.replace(/^#{1,6}\s+/, "").trim())
    .slice(0, 50);
}

function extractKeywords(text) {
  const words = text
    .toLowerCase()
    .replace(/[^a-z0-9_\s-]/g, " ")
    .split(/\s+/)
    .filter((word) => word.length >= 4 && word.length <= 24);
  const counts = new Map();
  for (const word of words) {
    counts.set(word, (counts.get(word) || 0) + 1);
  }
  return Array.from(counts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 30)
    .map(([word]) => word);
}

function isLikelyTextFile(filePath) {
  const ext = path.extname(filePath).toLowerCase();
  const textExts = new Set([
    ".md",
    ".txt",
    ".js",
    ".ts",
    ".json",
    ".yml",
    ".yaml",
    ".env",
    ".py",
    ".go",
    ".java",
    ".kt",
    ".rb",
    ".php",
    ".html",
    ".css",
    ".xml",
    ".toml",
    ".sh",
  ]);
  return textExts.has(ext) || ext === "";
}

function previewText(text) {
  const clean = text.replace(/\r\n/g, "\n");
  if (clean.length <= maxFilePreviewChars) {
    return { preview: clean, truncated: false };
  }
  return { preview: clean.slice(0, maxFilePreviewChars), truncated: true };
}

async function readJsonOrDefault(filePath, fallback) {
  try {
    return JSON.parse(await fs.readFile(filePath, "utf8"));
  } catch {
    return fallback;
  }
}

async function writeFrontendIndexes({ repoKeyName, repoName, fileIndex, contentIndex, searchIndex }) {
  if (mongoEnabled) {
    await upsertRepoData(repoKeyName, repoName, {
      fileIndex: {
        schemaVersion,
        generatedAt: new Date().toISOString(),
        items: fileIndex,
      },
      contentIndex: {
        schemaVersion,
        generatedAt: new Date().toISOString(),
        items: contentIndex,
      },
      searchIndex: {
        schemaVersion,
        generatedAt: new Date().toISOString(),
        items: searchIndex,
      },
    });
    return;
  }

  const analysisDir = path.join(outputRoot, "analysis");
  await ensureDir(analysisDir);
  await Promise.all([
    fs.writeFile(
      path.join(analysisDir, "file-index.json"),
      JSON.stringify(
        {
          schemaVersion,
          generatedAt: new Date().toISOString(),
          items: fileIndex,
        },
        null,
        2
      ),
      "utf8"
    ),
    fs.writeFile(
      path.join(analysisDir, "content-index.json"),
      JSON.stringify(
        {
          schemaVersion,
          generatedAt: new Date().toISOString(),
          items: contentIndex,
        },
        null,
        2
      ),
      "utf8"
    ),
    fs.writeFile(
      path.join(analysisDir, "search-index.json"),
      JSON.stringify(
        {
          schemaVersion,
          generatedAt: new Date().toISOString(),
          items: searchIndex,
        },
        null,
        2
      ),
      "utf8"
    ),
  ]);
}

async function githubApiRequest(endpoint, options = {}) {
  const method = options.method || "GET";
  const headers = {
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "repo-listener-mvp",
    ...(options.headers || {}),
  };

  if (githubToken) {
    headers.Authorization = `Bearer ${githubToken}`;
  }

  const response = await fetch(`https://api.github.com${endpoint}`, {
    method,
    headers,
    body: options.body ? JSON.stringify(options.body) : undefined,
  });

  if (options.allow404 && response.status === 404) {
    return null;
  }

  if (!response.ok) {
    const text = await response.text();
    throw new Error(`GitHub API ${method} ${endpoint} failed: ${response.status} ${text}`);
  }

  if (response.status === 204) return null;
  return response.json();
}

async function githubRawRequest(url, options = {}) {
  const headers = {
    Accept: "application/vnd.github+json",
    "User-Agent": "repo-listener-mvp",
    ...(options.headers || {}),
  };
  if (githubToken) {
    headers.Authorization = `Bearer ${githubToken}`;
  }
  const response = await fetch(url, { method: options.method || "GET", headers });
  if (!response.ok) {
    const text = await response.text();
    throw new Error(`GitHub raw fetch failed: ${response.status} ${text}`);
  }
  return response.text();
}

function detectEndpointsFromText(text) {
  const endpoints = [];
  const routeRegex =
    /(?:app|router)\.(get|post|put|patch|delete|options|head)\s*\(\s*['"`]([^'"`]+)['"`]/gi;
  let match = routeRegex.exec(text);
  while (match) {
    endpoints.push(`${match[1].toUpperCase()} ${match[2]}`);
    match = routeRegex.exec(text);
  }
  return endpoints;
}

function countMarkdownHeadings(text) {
  return text.split("\n").filter((line) => /^#{1,6}\s+/.test(line)).length;
}

async function fetchRepoTree(owner, repo, sha) {
  const tree = await githubApiRequest(
    `/repos/${owner}/${repo}/git/trees/${sha}?recursive=1`
  );
  return tree.tree || [];
}

function classifyTreePath(filePath) {
  const normalized = filePath.toLowerCase();
  return {
    isDoc:
      normalized.startsWith("docs/") ||
      normalized === "readme.md" ||
      normalized.endsWith(".md"),
    isApiCandidate: /(route|router|controller|endpoint|api)/.test(normalized),
    isSchemaCandidate: /(schema|model|dto|entity|openapi|swagger|types?)/.test(normalized),
  };
}

async function fetchFileText(owner, repo, ref, filePath) {
  const url = `https://raw.githubusercontent.com/${owner}/${repo}/${encodeURIComponent(
    ref
  )}/${filePath
    .split("/")
    .map((part) => encodeURIComponent(part))
    .join("/")}`;
  return githubRawRequest(url);
}

async function runInitialFullScan(payload) {
  const owner = payload.repository?.owner?.login || payload.repository?.owner?.name;
  const repo = payload.repository?.name;
  const sha = payload.after;
  const branch = payload.ref;
  const key = repoKey(payload);

  const tree = await fetchRepoTree(owner, repo, sha);
  const blobs = tree.filter((item) => item.type === "blob");
  const fileIndex = blobs
    .map((blob) => ({
      path: blob.path,
      type: fileTypeFromPath(blob.path),
      size: blob.size || 0,
      sha: blob.sha,
      lastChangedSha: sha,
      indexedAt: new Date().toISOString(),
    }))
    .sort((a, b) => a.path.localeCompare(b.path));

  const repoFacts = {
    schemaVersion,
    repo: payload.repository?.full_name,
    branch,
    sha,
    totalFiles: blobs.length,
    apiCandidateFiles: 0,
    schemaCandidateFiles: 0,
    docsFiles: 0,
    extensionCounts: {},
    endpointInventory: [],
    generatedAt: new Date().toISOString(),
    mode: "full_scan",
  };

  const docsFiles = [];
  const apiFiles = [];
  const schemaFiles = [];
  for (const file of blobs) {
    const filePath = file.path;
    const meta = classifyTreePath(filePath);
    if (meta.isApiCandidate) {
      repoFacts.apiCandidateFiles += 1;
      apiFiles.push(filePath);
    }
    if (meta.isSchemaCandidate) {
      repoFacts.schemaCandidateFiles += 1;
      schemaFiles.push(filePath);
    }
    if (meta.isDoc) {
      repoFacts.docsFiles += 1;
      docsFiles.push(filePath);
    }
    const ext = path.extname(filePath).toLowerCase() || "<no_ext>";
    repoFacts.extensionCounts[ext] = (repoFacts.extensionCounts[ext] || 0) + 1;
  }

  const docsToRead = docsFiles.slice(0, maxDocFilesInFullScan);
  const apiToRead = apiFiles.slice(0, 40);
  const schemaToRead = schemaFiles.slice(0, 40);
  const detectedContentsMap = new Map();

  const docsFacts = {
    schemaVersion,
    repo: payload.repository?.full_name,
    branch,
    sha,
    totalDocs: docsFiles.length,
    indexedDocs: docsToRead,
    headingCount: 0,
    mentionedEndpoints: 0,
    generatedAt: new Date().toISOString(),
    mode: "full_scan",
  };

  const endpointSet = new Set();
  const contentIndex = [];
  const searchIndex = [];
  for (const filePath of apiToRead) {
    try {
      const text = await fetchFileText(owner, repo, sha, filePath);
      const endpoints = detectEndpointsFromText(text);
      for (const endpoint of endpoints) {
        endpointSet.add(endpoint);
      }
      contentIndex.push({
        path: filePath,
        type: "api",
        endpoints,
        schemaSymbols: [],
        updatedAt: new Date().toISOString(),
      });
      const snippet = previewText(text);
      detectedContentsMap.set(filePath, {
        path: filePath,
        source: "full_scan",
        contentPreview: snippet.preview,
        truncated: snippet.truncated,
        updatedAt: new Date().toISOString(),
      });
    } catch (err) {
      // Ignore unreadable files; mark by continuing scan
    }
  }

  for (const filePath of schemaToRead) {
    try {
      const text = await fetchFileText(owner, repo, sha, filePath);
      contentIndex.push({
        path: filePath,
        type: "schema",
        endpoints: [],
        schemaSymbols: extractSchemaSymbolsFromText(text),
        updatedAt: new Date().toISOString(),
      });
      const snippet = previewText(text);
      detectedContentsMap.set(filePath, {
        path: filePath,
        source: "full_scan",
        contentPreview: snippet.preview,
        truncated: snippet.truncated,
        updatedAt: new Date().toISOString(),
      });
    } catch (err) {
      // Ignore unreadable schema files in MVP mode
    }
  }

  for (const filePath of docsToRead) {
    try {
      const text = await fetchFileText(owner, repo, sha, filePath);
      docsFacts.headingCount += countMarkdownHeadings(text);
      docsFacts.mentionedEndpoints += detectEndpointsFromText(text).length;
      const headings = extractDocHeadings(text);
      searchIndex.push({
        path: filePath,
        title: headings[0] || path.basename(filePath),
        headings,
        keywords: extractKeywords(text),
        updatedAt: new Date().toISOString(),
      });
      const snippet = previewText(text);
      detectedContentsMap.set(filePath, {
        path: filePath,
        source: "full_scan",
        contentPreview: snippet.preview,
        truncated: snippet.truncated,
        updatedAt: new Date().toISOString(),
      });
    } catch (err) {
      // Ignore unreadable docs in MVP mode
    }
  }

  repoFacts.endpointInventory = Array.from(endpointSet).sort();

  const docsText = docsToRead.join("\n").toLowerCase();
  const gaps = {
    schemaVersion,
    repo: payload.repository?.full_name,
    sha,
    generatedAt: new Date().toISOString(),
    endpointsMissingInDocs: repoFacts.endpointInventory.filter(
      (endpoint) => !docsText.includes(endpoint.split(" ")[1].toLowerCase())
    ),
    schemasMissingInDocs: schemaFiles.filter(
      (filePath) => !docsText.includes(path.basename(filePath).toLowerCase())
    ),
    mode: "full_scan",
  };

  const summary = summaryMarkdownFromFacts(
    repoFacts,
    docsFacts,
    gaps,
    "Repository Summary (Full Scan)"
  );
  const statePayload = {
    schemaVersion,
    repo: payload.repository?.full_name,
    lastScannedSha: sha,
    updatedAt: new Date().toISOString(),
    initialized: true,
  };
  const detectedFileContents = {
    schemaVersion,
    generatedAt: new Date().toISOString(),
    repo: payload.repository?.full_name,
    sha,
    items: Array.from(detectedContentsMap.values()).sort((a, b) => a.path.localeCompare(b.path)),
  };

  if (mongoEnabled) {
    const existing = await getRepoData(key);
    await upsertRepoData(key, payload.repository?.full_name, {
      repoFacts,
      docsFacts,
      gaps,
      state: statePayload,
      detectedContents: detectedFileContents,
      docs: {
        ...(existing?.docs || {}),
        summary,
      },
    });
  } else {
    const analysisDir = path.join(outputRoot, "analysis");
    const docsDir = path.join(outputRoot, "docs");
    await Promise.all([ensureDir(analysisDir), ensureDir(docsDir)]);
    await Promise.all([
      fs.writeFile(
        path.join(analysisDir, "repo-facts.json"),
        JSON.stringify(repoFacts, null, 2),
        "utf8"
      ),
      fs.writeFile(
        path.join(analysisDir, "docs-facts.json"),
        JSON.stringify(docsFacts, null, 2),
        "utf8"
      ),
      fs.writeFile(path.join(analysisDir, "gaps.json"), JSON.stringify(gaps, null, 2), "utf8"),
      fs.writeFile(path.join(docsDir, "SUMMARY.md"), summary, "utf8"),
      fs.writeFile(
        path.join(analysisDir, `state-${key}.json`),
        JSON.stringify(statePayload, null, 2),
        "utf8"
      ),
      fs.writeFile(
        path.join(analysisDir, "detected-file-contents.json"),
        JSON.stringify(detectedFileContents, null, 2),
        "utf8"
      ),
    ]);
  }

  await writeFrontendIndexes({
    repoKeyName: key,
    repoName: payload.repository?.full_name,
    fileIndex,
    contentIndex: contentIndex.sort((a, b) => a.path.localeCompare(b.path)),
    searchIndex: searchIndex.sort((a, b) => a.path.localeCompare(b.path)),
  });
}

async function runIncrementalScan(payload, compareData) {
  const owner = payload.repository?.owner?.login || payload.repository?.owner?.name;
  const repo = payload.repository?.name;
  const after = payload.after;
  const key = repoKey(payload);
  const changedFiles = (compareData.files || []).map((f) => f.filename);
  const changedFileMeta = compareData.files || [];
  const changedDocs = changedFiles.filter((filePath) => classifyTreePath(filePath).isDoc);
  const changedApi = changedFiles.filter((filePath) => classifyTreePath(filePath).isApiCandidate);
  const changedSchema = changedFiles.filter(
    (filePath) => classifyTreePath(filePath).isSchemaCandidate
  );

  let repoFacts = {};
  let docsFacts = {};
  let gaps = {};
  const repoData = mongoEnabled ? await getRepoData(key) : null;

  repoFacts = mongoEnabled
    ? repoData?.repoFacts || {}
    : await readJsonOrDefault(path.join(outputRoot, "analysis", "repo-facts.json"), {
        schemaVersion,
        repo: payload.repository?.full_name,
        branch: payload.ref,
        sha: after,
        totalFiles: 0,
        apiCandidateFiles: 0,
        schemaCandidateFiles: 0,
        docsFiles: 0,
        extensionCounts: {},
        endpointInventory: [],
        generatedAt: new Date().toISOString(),
        mode: "incremental_scan",
      });
  docsFacts = mongoEnabled
    ? repoData?.docsFacts || {}
    : await readJsonOrDefault(path.join(outputRoot, "analysis", "docs-facts.json"), {
        schemaVersion,
        repo: payload.repository?.full_name,
        branch: payload.ref,
        sha: after,
        totalDocs: 0,
        indexedDocs: [],
        headingCount: 0,
        mentionedEndpoints: 0,
        generatedAt: new Date().toISOString(),
        mode: "incremental_scan",
      });
  gaps = mongoEnabled
    ? repoData?.gaps || {}
    : await readJsonOrDefault(path.join(outputRoot, "analysis", "gaps.json"), {
        schemaVersion,
        repo: payload.repository?.full_name,
        sha: after,
        generatedAt: new Date().toISOString(),
        endpointsMissingInDocs: [],
        schemasMissingInDocs: [],
        mode: "incremental_scan",
      });

  const fileIndexData = mongoEnabled
    ? repoData?.fileIndex || { schemaVersion, items: [] }
    : await readJsonOrDefault(path.join(outputRoot, "analysis", "file-index.json"), {
        schemaVersion,
        items: [],
      });
  const contentIndexData = mongoEnabled
    ? repoData?.contentIndex || { schemaVersion, items: [] }
    : await readJsonOrDefault(path.join(outputRoot, "analysis", "content-index.json"), {
        schemaVersion,
        items: [],
      });
  const searchIndexData = mongoEnabled
    ? repoData?.searchIndex || { schemaVersion, items: [] }
    : await readJsonOrDefault(path.join(outputRoot, "analysis", "search-index.json"), {
        schemaVersion,
        items: [],
      });

  const fileIndexMap = new Map((fileIndexData.items || []).map((item) => [item.path, item]));
  const contentIndexMap = new Map((contentIndexData.items || []).map((item) => [item.path, item]));
  const searchIndexMap = new Map((searchIndexData.items || []).map((item) => [item.path, item]));
  const fetchedTextByPath = new Map();
  const detectedContents = [];

  const endpointSet = new Set(repoFacts.endpointInventory || []);
  for (const filePath of changedApi) {
    try {
      const text = await fetchFileText(owner, repo, after, filePath);
      fetchedTextByPath.set(filePath, text);
      const endpoints = detectEndpointsFromText(text);
      for (const endpoint of endpoints) {
        endpointSet.add(endpoint);
      }
      contentIndexMap.set(filePath, {
        path: filePath,
        type: "api",
        endpoints,
        schemaSymbols: [],
        updatedAt: new Date().toISOString(),
      });
    } catch {
      // Ignore unreadable changed API files for MVP
    }
  }

  for (const filePath of changedSchema) {
    try {
      const text = await fetchFileText(owner, repo, after, filePath);
      fetchedTextByPath.set(filePath, text);
      contentIndexMap.set(filePath, {
        path: filePath,
        type: "schema",
        endpoints: [],
        schemaSymbols: extractSchemaSymbolsFromText(text),
        updatedAt: new Date().toISOString(),
      });
    } catch {
      // Ignore unreadable changed schema files for MVP
    }
  }
  repoFacts.endpointInventory = Array.from(endpointSet).sort();
  repoFacts.schemaVersion = schemaVersion;
  repoFacts.sha = after;
  repoFacts.branch = payload.ref;
  repoFacts.generatedAt = new Date().toISOString();
  repoFacts.mode = "incremental_scan";

  if (changedDocs.length > 0) {
    let headingDelta = 0;
    let endpointMentionsDelta = 0;
    for (const filePath of changedDocs.slice(0, maxDocFilesInFullScan)) {
      try {
        const text = await fetchFileText(owner, repo, after, filePath);
        fetchedTextByPath.set(filePath, text);
        headingDelta += countMarkdownHeadings(text);
        endpointMentionsDelta += detectEndpointsFromText(text).length;
        const headings = extractDocHeadings(text);
        searchIndexMap.set(filePath, {
          path: filePath,
          title: headings[0] || path.basename(filePath),
          headings,
          keywords: extractKeywords(text),
          updatedAt: new Date().toISOString(),
        });
      } catch {
        // Ignore unreadable docs in MVP mode
      }
    }
    docsFacts.headingCount = Math.max(0, headingDelta);
    docsFacts.mentionedEndpoints = Math.max(0, endpointMentionsDelta);
    docsFacts.indexedDocs = changedDocs.slice(0, maxDocFilesInFullScan);
  }
  docsFacts.sha = after;
  docsFacts.schemaVersion = schemaVersion;
  docsFacts.branch = payload.ref;
  docsFacts.generatedAt = new Date().toISOString();
  docsFacts.mode = "incremental_scan";

  const docsSurface = (docsFacts.indexedDocs || []).join("\n").toLowerCase();
  const endpointGaps = repoFacts.endpointInventory.filter(
    (endpoint) => !docsSurface.includes(endpoint.split(" ")[1].toLowerCase())
  );
  const schemaGaps = changedSchema.filter(
    (filePath) => !docsSurface.includes(path.basename(filePath).toLowerCase())
  );

  gaps.repo = payload.repository?.full_name;
  gaps.schemaVersion = schemaVersion;
  gaps.sha = after;
  gaps.generatedAt = new Date().toISOString();
  gaps.mode = "incremental_scan";
  gaps.endpointsMissingInDocs = endpointGaps;
  gaps.schemasMissingInDocs = schemaGaps;

  const shortSha = (after || "").slice(0, 7) || String(Date.now());
  const patchSummaryLines = [];
  patchSummaryLines.push(`# Patch Summary ${shortSha}`);
  patchSummaryLines.push("");
  patchSummaryLines.push(`Generated at: ${new Date().toISOString()}`);
  patchSummaryLines.push(`Changed files: ${changedFiles.length}`);
  patchSummaryLines.push(`Changed docs: ${changedDocs.length}`);
  patchSummaryLines.push(`Changed API candidates: ${changedApi.length}`);
  patchSummaryLines.push(`Changed schema candidates: ${changedSchema.length}`);
  patchSummaryLines.push("");
  patchSummaryLines.push("## Changed Files");
  for (const file of changedFiles) {
    patchSummaryLines.push(`- ${file}`);
  }
  patchSummaryLines.push("");

  for (const meta of changedFileMeta) {
    if (meta.status === "removed") {
      fileIndexMap.delete(meta.filename);
      contentIndexMap.delete(meta.filename);
      searchIndexMap.delete(meta.filename);
      continue;
    }
    fileIndexMap.set(meta.filename, {
      path: meta.filename,
      type: fileTypeFromPath(meta.filename),
      size: meta.changes || 0,
      sha: after,
      lastChangedSha: after,
      indexedAt: new Date().toISOString(),
    });

    if (isLikelyTextFile(meta.filename)) {
      let text = fetchedTextByPath.get(meta.filename);
      if (text === undefined) {
        try {
          text = await fetchFileText(owner, repo, after, meta.filename);
          fetchedTextByPath.set(meta.filename, text);
        } catch {
          text = undefined;
        }
      }
      if (typeof text === "string") {
        const snippet = previewText(text);
        detectedContents.push({
          path: meta.filename,
          status: meta.status,
          source: "incremental_scan",
          contentPreview: snippet.preview,
          truncated: snippet.truncated,
          updatedAt: new Date().toISOString(),
        });
      }
    }
  }

  const fileIndexItems = Array.from(fileIndexMap.values());
  repoFacts.totalFiles = fileIndexItems.length;
  repoFacts.docsFiles = fileIndexItems.filter((item) => item.type === "docs").length;
  repoFacts.apiCandidateFiles = fileIndexItems.filter((item) => item.type === "api").length;
  repoFacts.schemaCandidateFiles = fileIndexItems.filter((item) => item.type === "schema").length;
  const nextExtensionCounts = {};
  for (const item of fileIndexItems) {
    const ext = path.extname(item.path).toLowerCase() || "<no_ext>";
    nextExtensionCounts[ext] = (nextExtensionCounts[ext] || 0) + 1;
  }
  repoFacts.extensionCounts = nextExtensionCounts;

  const summary = summaryMarkdownFromFacts(
    repoFacts,
    docsFacts,
    gaps,
    "Repository Summary (Incremental)"
  );
  const statePayload = {
    schemaVersion,
    repo: payload.repository?.full_name,
    lastScannedSha: after,
    updatedAt: new Date().toISOString(),
    initialized: true,
  };
  const detectedFileContents = {
    schemaVersion,
    generatedAt: new Date().toISOString(),
    repo: payload.repository?.full_name,
    sha: after,
    items: detectedContents.sort((a, b) => a.path.localeCompare(b.path)),
  };
  const patchSummary = {
    shortSha,
    generatedAt: new Date().toISOString(),
    content: patchSummaryLines.join("\n"),
  };

  if (mongoEnabled) {
    const existing = await getRepoData(key);
    const patchSummaries = Array.isArray(existing?.patchSummaries)
      ? existing.patchSummaries.slice(-49)
      : [];
    patchSummaries.push(patchSummary);
    await upsertRepoData(key, payload.repository?.full_name, {
      repoFacts,
      docsFacts,
      gaps,
      state: statePayload,
      detectedContents: detectedFileContents,
      patchSummaries,
      docs: {
        ...(existing?.docs || {}),
        summary,
      },
    });
  } else {
    const analysisDir = path.join(outputRoot, "analysis");
    const docsDir = path.join(outputRoot, "docs");
    await Promise.all([ensureDir(analysisDir), ensureDir(docsDir)]);
    await Promise.all([
      fs.writeFile(
        path.join(analysisDir, "repo-facts.json"),
        JSON.stringify(repoFacts, null, 2),
        "utf8"
      ),
      fs.writeFile(
        path.join(analysisDir, "docs-facts.json"),
        JSON.stringify(docsFacts, null, 2),
        "utf8"
      ),
      fs.writeFile(path.join(analysisDir, "gaps.json"), JSON.stringify(gaps, null, 2), "utf8"),
      fs.writeFile(
        path.join(analysisDir, `patch-summary-${shortSha}.md`),
        patchSummary.content,
        "utf8"
      ),
      fs.writeFile(path.join(docsDir, "SUMMARY.md"), summary, "utf8"),
      fs.writeFile(
        path.join(analysisDir, `state-${key}.json`),
        JSON.stringify(statePayload, null, 2),
        "utf8"
      ),
      fs.writeFile(
        path.join(analysisDir, "detected-file-contents.json"),
        JSON.stringify(detectedFileContents, null, 2),
        "utf8"
      ),
    ]);
  }

  await writeFrontendIndexes({
    repoKeyName: key,
    repoName: payload.repository?.full_name,
    fileIndex: Array.from(fileIndexMap.values()).sort((a, b) => a.path.localeCompare(b.path)),
    contentIndex: Array.from(contentIndexMap.values()).sort((a, b) => a.path.localeCompare(b.path)),
    searchIndex: Array.from(searchIndexMap.values()).sort((a, b) => a.path.localeCompare(b.path)),
  });
}

async function readTextOrDefault(filePath, fallback = "") {
  try {
    return await fs.readFile(filePath, "utf8");
  } catch {
    return fallback;
  }
}

async function buildSnapshotFromDisk(payload, analysis, deliveryId, prResult) {
  const repoName = payload.repository?.full_name;
  const repoKeyName = repoKey(payload);

  if (mongoEnabled) {
    const repoData = await getRepoData(repoKeyName);
    return {
      schemaVersion,
      repo: repoName,
      repoKey: repoKeyName,
      branch: payload.ref,
      deliveryId,
      updatedAt: new Date().toISOString(),
      analysis,
      prResult,
      repoFacts: repoData?.repoFacts || {},
      docsFacts: repoData?.docsFacts || {},
      gaps: repoData?.gaps || {},
      fileIndex: repoData?.fileIndex || { schemaVersion, items: [] },
      contentIndex: repoData?.contentIndex || { schemaVersion, items: [] },
      searchIndex: repoData?.searchIndex || { schemaVersion, items: [] },
      detectedContents: repoData?.detectedContents || { schemaVersion, items: [] },
      docs: {
        changelog: repoData?.docs?.changelog || "",
        impactedDocs: repoData?.docs?.impactedDocs || "",
        summary: repoData?.docs?.summary || "",
      },
      state: repoData?.state || {},
    };
  }

  const analysisDir = path.join(outputRoot, "analysis");
  const docsDir = path.join(outputRoot, "docs");

  const repoFacts = await readJsonOrDefault(path.join(analysisDir, "repo-facts.json"), {});
  const docsFacts = await readJsonOrDefault(path.join(analysisDir, "docs-facts.json"), {});
  const gaps = await readJsonOrDefault(path.join(analysisDir, "gaps.json"), {});
  const fileIndex = await readJsonOrDefault(path.join(analysisDir, "file-index.json"), {
    schemaVersion,
    items: [],
  });
  const contentIndex = await readJsonOrDefault(path.join(analysisDir, "content-index.json"), {
    schemaVersion,
    items: [],
  });
  const searchIndex = await readJsonOrDefault(path.join(analysisDir, "search-index.json"), {
    schemaVersion,
    items: [],
  });
  const detectedContents = await readJsonOrDefault(
    path.join(analysisDir, "detected-file-contents.json"),
    {
      schemaVersion,
      items: [],
    }
  );
  const state = await readJsonOrDefault(path.join(analysisDir, `state-${repoKeyName}.json`), {});

  const changelog = await readTextOrDefault(path.join(docsDir, "CHANGELOG.md"), "");
  const impactedDocs = await readTextOrDefault(path.join(docsDir, "IMPACTED_DOCS.md"), "");
  const summary = await readTextOrDefault(path.join(docsDir, "SUMMARY.md"), "");

  return {
    schemaVersion,
    repo: repoName,
    repoKey: repoKeyName,
    branch: payload.ref,
    deliveryId,
    updatedAt: new Date().toISOString(),
    analysis,
    prResult,
    repoFacts,
    docsFacts,
    gaps,
    fileIndex,
    contentIndex,
    searchIndex,
    detectedContents,
    docs: {
      changelog,
      impactedDocs,
      summary,
    },
    state,
  };
}

async function persistSnapshot(snapshot) {
  const repoBase = `repo_listener:${snapshot.repoKey}`;
  const writes = [];
  if (kvEnabled) {
    writes.push(kvSetJson(`${repoBase}:latest`, snapshot));
    writes.push(kvSetJson("repo_listener:last_repo", { repo: snapshot.repo, repoKey: snapshot.repoKey }));
  }
  if (mongoEnabled) {
    writes.push(
      snapshotsCollection().updateOne(
        { repoKey: snapshot.repoKey },
        {
          $set: {
            repoKey: snapshot.repoKey,
            repo: snapshot.repo,
            updatedAt: new Date().toISOString(),
            snapshot,
          },
        },
        { upsert: true }
      )
    );
  }
  const analysisDir = path.join(outputRoot, "analysis");
  if (!mongoEnabled) {
    await ensureDir(analysisDir);
    writes.push(
      fs.writeFile(
        path.join(analysisDir, "api-latest.json"),
        JSON.stringify(snapshot, null, 2),
        "utf8"
      )
    );
  }
  await Promise.all(writes);
}

async function getSnapshotForApi(repoNameQuery) {
  const repoName = repoNameQuery || defaultRepo;
  const repoKeyName = repoKeyFromName(repoName);

  if (kvEnabled) {
    let keyToUse = repoKeyName;
    if (!repoName) {
      const lastRepo = await kvGetJson("repo_listener:last_repo");
      keyToUse = lastRepo?.repoKey || repoKeyName;
    }
    if (keyToUse && keyToUse !== "unknown-repo") {
      const snapshot = await kvGetJson(`repo_listener:${keyToUse}:latest`);
      if (snapshot) return snapshot;
    }
  }

  if (mongoEnabled) {
    if (repoName) {
      const snapshotDoc = await snapshotsCollection().findOne({
        repoKey: repoKeyFromName(repoName),
      });
      if (snapshotDoc?.snapshot) return snapshotDoc.snapshot;
    }
    const latestSnapshot = await snapshotsCollection()
      .find({})
      .sort({ updatedAt: -1 })
      .limit(1)
      .next();
    if (latestSnapshot?.snapshot) return latestSnapshot.snapshot;
  }

  return readJsonOrDefault(path.join(outputRoot, "analysis", "api-latest.json"), null);
}

async function upsertRepoFile(owner, repo, branch, targetPath, content, message) {
  const encodedPath = targetPath
    .split("/")
    .map((part) => encodeURIComponent(part))
    .join("/");

  const existing = await githubApiRequest(
    `/repos/${owner}/${repo}/contents/${encodedPath}?ref=${encodeURIComponent(branch)}`,
    { allow404: true }
  );

  const body = {
    message,
    content: Buffer.from(content, "utf8").toString("base64"),
    branch,
  };

  if (existing && existing.sha) {
    body.sha = existing.sha;
  }

  await githubApiRequest(`/repos/${owner}/${repo}/contents/${encodedPath}`, {
    method: "PUT",
    body,
  });
}

async function maybeCreateDocsPr(payload, analysis, changelogContent, impactedDocsContent) {
  if (!autoOpenPr) {
    return { status: "skipped", reason: "AUTO_OPEN_PR is not true" };
  }

  if (!githubToken) {
    return { status: "skipped", reason: "GITHUB_TOKEN missing" };
  }

  const owner = payload.repository?.owner?.login || payload.repository?.owner?.name;
  const repo = payload.repository?.name;
  const base = payload.repository?.default_branch || "main";
  const branch = `docs/sync-${analysis.shortSha || Date.now()}`;
  const title = `docs: sync changes from commit ${analysis.shortSha || "unknown"}`;

  const baseRef = await githubApiRequest(`/repos/${owner}/${repo}/git/ref/heads/${base}`);
  const baseSha = baseRef?.object?.sha;
  if (!baseSha) {
    throw new Error("Could not resolve base branch SHA");
  }

  try {
    await githubApiRequest(`/repos/${owner}/${repo}/git/refs`, {
      method: "POST",
      body: {
        ref: `refs/heads/${branch}`,
        sha: baseSha,
      },
    });
  } catch (err) {
    if (!String(err.message).includes("422")) {
      throw err;
    }
  }

  await upsertRepoFile(
    owner,
    repo,
    branch,
    "docs/CHANGELOG.md",
    changelogContent,
    `${title} - changelog`
  );

  await upsertRepoFile(
    owner,
    repo,
    branch,
    "docs/IMPACTED_DOCS.md",
    impactedDocsContent,
    `${title} - impacted docs`
  );

  try {
    const pull = await githubApiRequest(`/repos/${owner}/${repo}/pulls`, {
      method: "POST",
      body: {
        title,
        head: branch,
        base,
        body:
          "Automated docs sync from webhook diff analysis.\n\n" +
          `Confidence: ${analysis.confidence}\n` +
          `Files changed: ${analysis.totalFilesChanged}`,
      },
    });
    return { status: "created", url: pull.html_url };
  } catch (err) {
    if (String(err.message).includes("A pull request already exists")) {
      return { status: "exists", branch };
    }
    throw err;
  }
}

async function processPushEvent(payload, deliveryId) {
  const owner = payload.repository?.owner?.login || payload.repository?.owner?.name;
  const repo = payload.repository?.name;
  const before = payload.before;
  const after = payload.after;

  if (!owner || !repo || !before || !after) {
    throw new Error("Push payload missing owner/repo/before/after");
  }

  const compareData = await githubApiRequest(
    `/repos/${owner}/${repo}/compare/${before}...${after}`
  );

  const key = repoKey(payload);
  let hasState = false;
  if (mongoEnabled) {
    const repoData = await getRepoData(key);
    hasState = Boolean(repoData?.state?.initialized);
  } else {
    try {
      await fs.access(path.join(outputRoot, "analysis", `state-${key}.json`));
      hasState = true;
    } catch {
      hasState = false;
    }
  }

  if (!hasState) {
    await runInitialFullScan(payload);
  }
  await runIncrementalScan(payload, compareData);

  const analysis = buildAnalysis(payload, compareData);
  await writeLocalOutputs(payload, analysis, deliveryId);

  const changelogText = buildChangelogEntry(analysis);
  const impactedText = buildImpactedDocsContent(analysis);

  const prResult = await maybeCreateDocsPr(
    payload,
    analysis,
    `# Changelog\n\n${changelogText}\n`,
    impactedText
  );

  const snapshot = await buildSnapshotFromDisk(payload, analysis, deliveryId, prResult);
  await persistSnapshot(snapshot);

  console.log("Analysis complete:", {
    repo: analysis.repo,
    confidence: analysis.confidence,
    files: analysis.totalFilesChanged,
    pr: prResult,
  });

  return {
    repo: analysis.repo,
    confidence: analysis.confidence,
    files: analysis.totalFilesChanged,
    kvEnabled,
    pr: prResult,
  };
}

app.get("/api/overview", async (req, res) => {
  try {
    const snapshot = await getSnapshotForApi(req.query.repo);
    if (!snapshot) {
      return res.status(404).json({ error: "No snapshot available yet" });
    }
    return res.json({
      schemaVersion: snapshot.schemaVersion,
      repo: snapshot.repo,
      branch: snapshot.branch,
      updatedAt: snapshot.updatedAt,
      deliveryId: snapshot.deliveryId,
      kvEnabled,
      state: snapshot.state,
      analysis: snapshot.analysis,
      repoFacts: snapshot.repoFacts,
      docsFacts: snapshot.docsFacts,
      gaps: snapshot.gaps,
    });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

app.get("/api/latest", async (req, res) => {
  try {
    const snapshot = await getSnapshotForApi(req.query.repo);
    if (!snapshot) {
      return res.status(404).json({ error: "No snapshot available yet" });
    }
    return res.json(snapshot);
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

app.get("/api/file-index", async (req, res) => {
  try {
    const snapshot = await getSnapshotForApi(req.query.repo);
    if (!snapshot) {
      return res.status(404).json({ error: "No snapshot available yet" });
    }
    return res.json(snapshot.fileIndex || { schemaVersion, items: [] });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

app.get("/api/content-index", async (req, res) => {
  try {
    const snapshot = await getSnapshotForApi(req.query.repo);
    if (!snapshot) {
      return res.status(404).json({ error: "No snapshot available yet" });
    }
    return res.json(snapshot.contentIndex || { schemaVersion, items: [] });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

app.get("/api/search-index", async (req, res) => {
  try {
    const snapshot = await getSnapshotForApi(req.query.repo);
    if (!snapshot) {
      return res.status(404).json({ error: "No snapshot available yet" });
    }
    return res.json(snapshot.searchIndex || { schemaVersion, items: [] });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

app.get("/api/gaps", async (req, res) => {
  try {
    const snapshot = await getSnapshotForApi(req.query.repo);
    if (!snapshot) {
      return res.status(404).json({ error: "No snapshot available yet" });
    }
    return res.json(snapshot.gaps || { schemaVersion, endpointsMissingInDocs: [], schemasMissingInDocs: [] });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

app.get("/api/detected-contents", async (req, res) => {
  try {
    const snapshot = await getSnapshotForApi(req.query.repo);
    if (!snapshot) {
      return res.status(404).json({ error: "No snapshot available yet" });
    }
    return res.json(snapshot.detectedContents || { schemaVersion, items: [] });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

app.post("/webhooks", async (req, res) => {
  const deliveryId = req.header("x-github-delivery") || `delivery-${Date.now()}`;
  console.log("Webhook hit:", deliveryId);

  if (!verifySignature(req)) {
    console.log("Invalid signature");
    return res.status(401).send("Invalid signature");
  }

  const event = req.header("x-github-event");
  const payload = req.body;
  console.log("Event:", event);

  if (event !== "push") {
    return res.status(200).send("Ignored: non-push event");
  }

  try {
    const result = await processPushEvent(payload, deliveryId);
    return res.status(200).json({ ok: true, event, deliveryId, result });
  } catch (err) {
    console.error("Push processing failed:", err.message);
    return res.status(500).json({ ok: false, event, deliveryId, error: err.message });
  }
});

async function startServer() {
  try {
    await initMongo();
    app.listen(port, () => {
      console.log(`Listening on port ${port}`);
    });
  } catch (err) {
    console.error("Failed to start server:", err.message);
    process.exit(1);
  }
}

startServer();
