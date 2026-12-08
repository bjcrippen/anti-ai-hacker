import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
/** Bundled knowledge pack (repo docs snapshot + store research excerpt). */
export const KNOWLEDGE_DIR = path.resolve(here, "../../knowledge");

export type KnowledgeHit = {
  path: string;
  score: number;
  excerpt: string;
};

function tokenize(q: string): string[] {
  return q
    .toLowerCase()
    .split(/[^a-z0-9_.-]+/i)
    .map((t) => t.trim())
    .filter((t) => t.length >= 2);
}

export async function listKnowledgeFiles(): Promise<string[]> {
  const names = await readdir(KNOWLEDGE_DIR);
  return names
    .filter((n) => n.endsWith(".md"))
    .map((n) => path.join(KNOWLEDGE_DIR, n))
    .sort();
}

export async function searchKnowledge(
  query: string,
  limit = 5,
): Promise<KnowledgeHit[]> {
  const tokens = tokenize(query);
  const files = await listKnowledgeFiles();
  const hits: KnowledgeHit[] = [];

  for (const file of files) {
    const body = await readFile(file, "utf8");
    const lower = body.toLowerCase();
    let score = 0;
    for (const t of tokens) {
      if (lower.includes(t)) {
        score += 1;
      }
    }
    if (score === 0 && tokens.length > 0) {
      continue;
    }
    const rel = path.relative(KNOWLEDGE_DIR, file);
    const excerpt = excerptAround(body, tokens[0] ?? "", 500);
    hits.push({ path: rel, score: score || 0.1, excerpt });
  }

  hits.sort((a, b) => b.score - a.score);
  return hits.slice(0, limit);
}

function excerptAround(body: string, needle: string, max: number): string {
  if (!needle) {
    return body.slice(0, max);
  }
  const idx = body.toLowerCase().indexOf(needle.toLowerCase());
  if (idx < 0) {
    return body.slice(0, max);
  }
  const start = Math.max(0, idx - 120);
  return body.slice(start, start + max);
}
