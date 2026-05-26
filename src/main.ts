import { Devvit } from '@devvit/public-api';
import type { TriggerContext } from '@devvit/public-api';

Devvit.configure({
  redis: true,
  redditAPI: true,
});

// ---------------------------------------------------------------------------
// Configuration defaults (seeded in Redis on AppInstall)
// ---------------------------------------------------------------------------
const DEFAULT_DISTINCT_AUTHORS = 5;
const DEFAULT_WINDOW_SEC = 21600; // 6 hours
const DEFAULT_ACTION = 'remove';
const DEFAULT_TRUSTED_DOMAINS: string[] = [];

// Hardcoded internal-domain blocklist — never flag these
const INTERNAL_DOMAINS = new Set([
  'reddit.com',
  'redd.it',
  'redditmedia.com',
  'redditstatic.com',
]);

// Two-part public suffixes that require 3 labels for the registrable domain
const TWO_PART_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'me.uk', 'net.uk', 'ltd.uk',
  'co.in', 'net.in', 'org.in', 'ac.in',
  'com.au', 'net.au', 'org.au', 'edu.au', 'id.au',
  'com.br', 'net.br', 'org.br', 'gov.br', 'edu.br',
  'co.jp', 'or.jp', 'ne.jp', 'ac.jp', 'ad.jp', 'ed.jp',
  'co.nz', 'net.nz', 'org.nz', 'ac.nz', 'geek.nz',
  'co.za', 'org.za', 'net.za', 'ac.za',
  'com.mx', 'net.mx', 'org.mx',
  'com.ar', 'net.ar', 'org.ar',
  'com.cn', 'net.cn', 'org.cn',
  'co.kr', 'or.kr', 'ne.kr',
]);

// ---------------------------------------------------------------------------
// FNV-1a 32-bit hash (no external deps)
// ---------------------------------------------------------------------------
function fnv1a(s: string): string {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = (Math.imul(h, 16777619) >>> 0);
  }
  return h.toString(16).padStart(8, '0');
}

// ---------------------------------------------------------------------------
// Domain normalization
// ---------------------------------------------------------------------------
function normalizeDomain(raw: string): string | null {
  try {
    // Add scheme if missing so URL() can parse it
    const withScheme = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
    const url = new URL(withScheme);
    let host = url.hostname.toLowerCase();

    // Strip leading www.
    if (host.startsWith('www.')) {
      host = host.slice(4);
    }

    // Must have at least one dot
    if (!host.includes('.')) return null;

    // Collapse to registrable domain (eTLD+1)
    const labels = host.split('.');
    if (labels.length >= 3) {
      const twoPartSuffix = labels.slice(-2).join('.');
      if (TWO_PART_SUFFIXES.has(twoPartSuffix)) {
        host = labels.slice(-3).join('.');
      } else {
        host = labels.slice(-2).join('.');
      }
    }
    // If only 2 labels, host is already the registrable domain

    if (INTERNAL_DOMAINS.has(host)) return null;

    return host;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// URL extraction from text
// ---------------------------------------------------------------------------
function extractUrlsFromText(text: string): string[] {
  const urls = new Set<string>();

  // Markdown links: [text](url)
  const mdRe = /\[[^\]]*\]\((https?:\/\/[^)\s]+)\)/g;
  let m: RegExpExecArray | null;
  while ((m = mdRe.exec(text)) !== null) {
    urls.add(m[1]);
  }

  // Plain URLs: https?://...
  const plainRe = /https?:\/\/[^\s"'<>)\]]+/g;
  while ((m = plainRe.exec(text)) !== null) {
    // Avoid double-counting markdown URL captures
    urls.add(m[0]);
  }

  return [...urls];
}

// ---------------------------------------------------------------------------
// Config helpers
// ---------------------------------------------------------------------------
interface ThresholdCfg {
  distinctAuthors: number;
  windowSec: number;
  action: string;
  trustedDomains: string[];
}

async function getConfig(ctx: TriggerContext): Promise<ThresholdCfg> {
  const [da, ws, act, td] = await Promise.all([
    ctx.redis.hGet('cfg:thresholds', 'distinctAuthors'),
    ctx.redis.hGet('cfg:thresholds', 'windowSec'),
    ctx.redis.hGet('cfg:thresholds', 'action'),
    ctx.redis.hGet('cfg:thresholds', 'trustedDomains'),
  ]);
  return {
    distinctAuthors: da ? parseInt(da, 10) : DEFAULT_DISTINCT_AUTHORS,
    windowSec: ws ? parseInt(ws, 10) : DEFAULT_WINDOW_SEC,
    action: act ?? DEFAULT_ACTION,
    trustedDomains: td ? (JSON.parse(td) as string[]) : DEFAULT_TRUSTED_DOMAINS,
  };
}

// ---------------------------------------------------------------------------
// Enforcement — fail open on any error
// ---------------------------------------------------------------------------
async function enforce(
  ctx: TriggerContext,
  itemId: string,
  itemType: 'post' | 'comment',
  domain: string,
  distinct: number
): Promise<void> {
  try {
    // remove() takes full thing ID (t3_/t1_)
    const thingId = itemType === 'post' ? `t3_${itemId}` : `t1_${itemId}`;
    await ctx.reddit.remove(thingId, false);
    console.log(`[cld] removed ${itemType} ${itemId} for coord-seed dom=${domain} authors=${distinct}`);
  } catch (err) {
    console.error(`[cld][error] enforce remove failed for ${itemId}:`, err);
    // Fall back to report — get Post/Comment object first
    try {
      if (itemType === 'post') {
        const post = await ctx.reddit.getPostById(`t3_${itemId}`);
        await ctx.reddit.report(post, {
          reason: `coord-seed dom=${domain} authors=${distinct}`,
        });
      } else {
        const comment = await ctx.reddit.getCommentById(`t1_${itemId}`);
        await ctx.reddit.report(comment, {
          reason: `coord-seed dom=${domain} authors=${distinct}`,
        });
      }
    } catch (reportErr) {
      console.error('[cld][error] fallback report also failed:', reportErr);
    }
  }
}

// ---------------------------------------------------------------------------
// Mod alert — send once per flagged domain, fail open
// ---------------------------------------------------------------------------
async function alertMods(
  ctx: TriggerContext,
  domain: string,
  domHash: string,
  distinct: number,
  itemId: string,
  windowSec: number
): Promise<void> {
  const flaggedKey = `dom:${domHash}:flagged`;

  try {
    const already = await ctx.redis.get(flaggedKey);
    if (already === '1') return; // already alerted

    // Mark flagged before sending so concurrent triggers don't double-alert
    const ttlSec = windowSec * 2;
    // SetOptions.expiration expects a Date (Unix epoch in seconds would be wrong)
    const expiresAt = new Date(Date.now() + ttlSec * 1000);
    await ctx.redis.set(flaggedKey, '1', { expiration: expiresAt });

    const subredditName = await ctx.reddit.getCurrentSubredditName();
    const subject = `Coordinated link seeding detected: ${domain}`;
    const body = [
      `**Coordinated link seeding detected**`,
      ``,
      `- Domain: \`${domain}\``,
      `- Distinct authors in window: **${distinct}**`,
      `- Rolling window: ${windowSec / 3600} hours`,
      `- Triggering item ID: ${itemId}`,
      ``,
      `The triggering item has been removed. Check the mod queue for related items.`,
    ].join('\n');

    await ctx.reddit.sendPrivateMessageAsSubreddit({
      fromSubredditName: subredditName,
      to: `/r/${subredditName}`,
      subject,
      text: body,
    });
    console.log(`[cld] mod alert sent for domain=${domain} distinct=${distinct}`);
  } catch (err) {
    console.error('[cld][error] alertMods failed:', err);
    // Fail open — do not rethrow
  }
}

// ---------------------------------------------------------------------------
// Core per-domain sorted-set logic
// ---------------------------------------------------------------------------
async function processDomain(
  ctx: TriggerContext,
  domain: string,
  authorKey: string,
  itemId: string,
  itemType: 'post' | 'comment',
  cfg: ThresholdCfg
): Promise<void> {
  const domHash = fnv1a(domain);
  const kAuthors = `dom:${domHash}:authors`;
  const kMeta = `dom:${domHash}:meta`;
  const kFlagged = `dom:${domHash}:flagged`;

  const now = Math.floor(Date.now() / 1000);
  const windowStart = now - cfg.windowSec;
  const ttlSec = cfg.windowSec * 2;

  let distinct: number;
  try {
    // Use authorKey (stable per-author identifier) as the sorted-set member.
    // Score = unix timestamp; repeat submissions update score only, preserving distinct semantics.
    await ctx.redis.zAdd(kAuthors, { score: now, member: authorKey });
    await ctx.redis.zRemRangeByScore(kAuthors, 0, windowStart);
    await ctx.redis.expire(kAuthors, ttlSec);
    distinct = await ctx.redis.zCard(kAuthors);
  } catch (err) {
    console.error(`[cld][error] Redis sorted-set op failed for domain=${domain}:`, err);
    return; // fail open
  }

  console.log(`[cld] domain=${domain} distinct=${distinct} threshold=${cfg.distinctAuthors}`);

  // Update bounded metadata
  try {
    const [firstSeenRaw, sampleRaw] = await Promise.all([
      ctx.redis.hGet(kMeta, 'firstSeen'),
      ctx.redis.hGet(kMeta, 'sampleIds'),
    ]);
    const sampleIds: string[] = sampleRaw ? (JSON.parse(sampleRaw) as string[]) : [];
    if (!sampleIds.includes(itemId)) {
      sampleIds.push(itemId);
      if (sampleIds.length > 3) sampleIds.shift(); // FIFO cap 3
    }
    await ctx.redis.hSet(kMeta, {
      firstSeen: firstSeenRaw ?? String(now),
      lastSeen: String(now),
      distinct: String(distinct),
      sampleIds: JSON.stringify(sampleIds),
    });
    await ctx.redis.expire(kMeta, ttlSec);
  } catch (err) {
    console.error('[cld][error] meta update failed (non-fatal):', err);
  }

  // Check if already flagged (alert already sent by a prior trigger)
  let alreadyFlagged = false;
  try {
    const flagVal = await ctx.redis.get(kFlagged);
    alreadyFlagged = flagVal === '1';
  } catch (err) {
    console.error('[cld][error] flagged check failed:', err);
  }

  if (distinct >= cfg.distinctAuthors || alreadyFlagged) {
    if (!alreadyFlagged) {
      // First trigger: send mod alert (alertMods sets the flag)
      await alertMods(ctx, domain, domHash, distinct, itemId, cfg.windowSec);
    }
    // Enforce regardless of who sets the flag
    await enforce(ctx, itemId, itemType, domain, distinct);
  }
}

// ---------------------------------------------------------------------------
// Shared handler for post/comment submissions
// ---------------------------------------------------------------------------
async function handleSubmission(
  ctx: TriggerContext,
  authorKey: string,
  itemId: string,
  itemType: 'post' | 'comment',
  rawUrls: string[]
): Promise<void> {
  if (rawUrls.length === 0) return;

  let cfg: ThresholdCfg;
  try {
    cfg = await getConfig(ctx);
  } catch (err) {
    console.error('[cld][error] config fetch failed, failing open:', err);
    return;
  }

  // Deduplicate normalized domains
  const seen = new Set<string>();
  const domains: string[] = [];
  for (const raw of rawUrls) {
    const domain = normalizeDomain(raw);
    if (!domain) continue;
    if (INTERNAL_DOMAINS.has(domain)) continue;
    if (cfg.trustedDomains.includes(domain)) continue;
    if (seen.has(domain)) continue;
    seen.add(domain);
    domains.push(domain);
  }

  if (domains.length === 0) return;

  for (const domain of domains) {
    await processDomain(ctx, domain, authorKey, itemId, itemType, cfg);
  }
}

// ---------------------------------------------------------------------------
// Triggers
// ---------------------------------------------------------------------------

Devvit.addTrigger({
  event: 'AppInstall',
  onEvent: async (_event, ctx) => {
    try {
      const existing = await ctx.redis.hGet('cfg:thresholds', 'windowSec');
      if (!existing) {
        await ctx.redis.hSet('cfg:thresholds', {
          distinctAuthors: String(DEFAULT_DISTINCT_AUTHORS),
          windowSec: String(DEFAULT_WINDOW_SEC),
          action: DEFAULT_ACTION,
          trustedDomains: JSON.stringify(DEFAULT_TRUSTED_DOMAINS),
        });
        console.log('[cld] config seeded');
      }
    } catch (err) {
      console.error('[cld][error] AppInstall seed failed:', err);
    }
  },
});

Devvit.addTrigger({
  event: 'PostSubmit',
  onEvent: async (event, ctx) => {
    const post = event.post;
    if (!post) return;

    // authorId is a stable t2_ user ID; fall back to empty string (fail open)
    const authorKey = post.authorId || '';
    if (!authorKey) return;

    const rawUrls: string[] = [];

    // Link post: post.url is the external URL
    if (post.url && !post.isSelf) {
      rawUrls.push(post.url);
    }

    // Text post (or link post with selftext): scan body for URLs too
    if (post.selftext) {
      rawUrls.push(...extractUrlsFromText(post.selftext));
    }

    // Also scan title for inline links
    if (post.title) {
      rawUrls.push(...extractUrlsFromText(post.title));
    }

    await handleSubmission(ctx, authorKey, post.id, 'post', rawUrls);
  },
});

Devvit.addTrigger({
  event: 'CommentSubmit',
  onEvent: async (event, ctx) => {
    const comment = event.comment;
    if (!comment) return;

    // CommentV2.author is a username string; use it as the author key
    // CommentV2 does not expose authorId; username is stable enough for deduplication
    const authorKey = comment.author || '';
    if (!authorKey) return;

    const rawUrls = extractUrlsFromText(comment.body || '');
    await handleSubmission(ctx, authorKey, comment.id, 'comment', rawUrls);
  },
});

export default Devvit;
