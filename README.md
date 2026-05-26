# Coordinated Link Detector

A Reddit Devvit moderation app that detects coordinated link seeding. When multiple distinct authors post the same external registrable domain inside a configurable rolling time window, the app records each submission in Redis sorted sets, removes the triggering post or comment, and sends a private modmail alert to the subreddit's moderators — once per domain, per window.

---

## Why AutoMod cannot solve this

AutoMod can match URL patterns on the current item it is evaluating, but it has no persistent state. It cannot track *who* posted *which domain* across multiple separate submissions, expire old author entries by timestamp, or compute a distinct-author cardinality inside a rolling window. The coordinated-seeding exploit is an *aggregate* signal — it only becomes visible when you accumulate data across posts and comments over time. Detecting it therefore requires stateful server-side logic, which is exactly what this app provides via Redis sorted sets.

---

## Redis schema

| Key | Type | Purpose |
|-----|------|---------|
| `dom:{hash}:authors` | Sorted Set | Members = authorId (or username), scores = Unix timestamp. Entries older than `windowSec` are pruned on every access. |
| `dom:{hash}:flagged` | String (`"1"`) | Sentinel that prevents duplicate mod alerts for the same domain. Expires after `windowSec * 2`. |
| `dom:{hash}:meta` | Hash | `firstSeen`, `lastSeen`, `distinct`, `sampleIds` (JSON array, capped at 3, FIFO). Used for alert body. |
| `cfg:thresholds` | Hash | Runtime configuration: `distinctAuthors`, `windowSec`, `action`, `trustedDomains`. |

`{hash}` is the 8-character hex FNV-1a 32-bit hash of the registrable domain.

---

## Algorithm

1. **Trigger** fires on `PostSubmit` or `CommentSubmit`.
2. Extract URLs from the post URL field, selftext, title, or comment body (markdown and plain URLs). Normalize each to its registrable domain (eTLD+1). Skip internal Reddit domains and trusted-domain list.
3. For each domain, call `zAdd` to record the author in the sorted set (score = Unix seconds). Prune stale entries with `zRemRangeByScore`. Count distinct authors with `zCard`.
4. If `distinct >= distinctAuthors` threshold (or the domain was already flagged by a prior trigger): send a modmail alert (once per domain, guarded by `dom:{hash}:flagged`), then remove the triggering item.
5. Every Redis and Reddit API call is wrapped in try/catch — on error, log with `[cld][error]` and return without taking any moderation action (fail-open).

---

## Config defaults

| Field | Default | Description |
|-------|---------|-------------|
| `distinctAuthors` | `5` | Number of distinct authors posting the same domain before enforcement. |
| `windowSec` | `21600` (6 h) | Rolling time window in seconds. |
| `action` | `remove` | Enforcement action (currently `remove`). |
| `trustedDomains` | `[]` | JSON array of registrable domains to skip entirely, e.g. `["example.com"]`. |

Defaults are seeded in Redis on `AppInstall`. Override them via direct Redis edits or a future settings panel.

---

## Safety controls

- **Fail-open**: Every Redis and Reddit API call is wrapped in try/catch. On any error the item is *not* removed — false negatives are preferred over false positives from infrastructure issues.
- **No hard-delete**: The app calls `reddit.remove()` (mod-removal, reversible) rather than any permanent deletion API.
- **No public tip-off**: No comment or public-facing message is posted to the thread. Only a private modmail is sent to the subreddit's moderators.
- **Trusted-domain list**: Domains in `cfg:thresholds.trustedDomains` are silently skipped.
- **Internal domain blocklist**: `reddit.com`, `redd.it`, `redditmedia.com`, and `redditstatic.com` are hardcoded and always skipped.
- **One alert per domain per window**: The `dom:{hash}:flagged` key prevents repeated modmail spam.

---

## How to run

```bash
npm install
npm run typecheck   # verify types compile cleanly
devvit login
devvit playtest <your-test-subreddit>
```

The `devvit build` command is managed by the Devvit CLI toolchain. `npm run typecheck` runs `tsc --noEmit` to validate TypeScript locally.

---

## Demo script

1. In `devvit playtest`, lower the threshold so testing is easy. Connect to the Redis console (or add a temporary `AppInstall` handler) and run:
   ```
   hSet cfg:thresholds distinctAuthors 2
   ```
2. Log in as account A and submit a link post (or a comment containing) `https://malicious-site.example`.
3. Log in as account B (a different account) and submit another post/comment with the same URL.
4. The second submission should be removed. Check the subreddit modmail — you should see an alert with domain, distinct-author count, and the triggering item ID.
5. Restore the threshold:
   ```
   hSet cfg:thresholds distinctAuthors 5
   ```

---

## Known SDK caveats

- **`reddit.report()`** accepts a `Post | Comment` object (not a bare ID string), so the app fetches the object via `getPostById` / `getCommentById` if the primary `remove()` call fails.
- **`redis.set()` expiration** accepts a `Date` object, not a raw Unix timestamp integer.
- **`CommentV2.authorId`** is not exposed in this SDK version; the app uses `CommentV2.author` (username string) as the author key. This means the same user with the same username is correctly deduplicated, but two accounts sharing a username (impossible on Reddit) would not double-count.
- **Verify remove/report/modmail signatures** if upgrading from `@devvit/public-api` 0.11.6 — these method signatures are aligned to the local installed types and may change in future SDK releases.
