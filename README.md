# `openbao-2fa` (`scrt`) — Thin OpenBao Wrapper with Pluggable 2FA Approvals

`openbao-2fa` (`scrt`) is a tiny, stateless Go reverse proxy on top of an unmodified **OpenBao (`v2.7+`)** server.

Everything works identically to standard OpenBao (`X-Bao-Token`, `bao` CLI, UI, SDKs), while adding owner Telegram 2FA approvals for out-of-scope secrets using OpenBao's native **Control Groups**:

1. **Super Admin token** → accesses any secret immediately (1 request).
2. **Scoped token (in-scope secret)** → matches its specific OpenBao HCL policy (`secret/data/app1/*`) and returns the secret immediately (1 request).
3. **Scoped token (out-of-scope secret)** → falls back to OpenBao's `control_group` policy (`secret/data/*`). OpenBao defers execution and returns a single-use `wrap_info.token`, while `scrt` pushes an approval card to your Telegram showing **who**, **why (`X-Reason`)**, **secret path**, **IP**, and **User-Agent**. Once you tap **✅ Approve**, the client unwraps the secret.

Because OpenBao itself stores all tokens, policies, identities, and deferred requests, `scrt` holds **zero database or in-memory state** and its `BAO_APPROVER_TOKEN` **cannot read secrets itself**. Upgrading OpenBao is just swapping the `bao` binary or container tag.

---

## Quick Start (Local)

### 1. Start OpenBao (`v2.7.4+`) & build `scrt`

```bash
# Download stock OpenBao v2.7.4 into .bin/bao and build scrt:
make fetch-bao build

# Terminal 1 — start local dev OpenBao on 127.0.0.1:8200:
make dev-bao
```

### 2. Configure Telegram Bot (optional for local CLI testing)

1. Create a bot via `@BotFather` and copy `TELEGRAM_BOT_TOKEN`.
2. Discover your numeric chat & user ID by running:
   ```bash
   export TELEGRAM_BOT_TOKEN="123456:ABC..."
   ./scrt telegram-whoami
   # Send "/start" to your bot on Telegram; copy the printed exports:
   export TELEGRAM_CHAT_ID=...
   export TELEGRAM_ALLOWED_USER_IDS=...
   ```

### 3. Bootstrap OpenBao Control Groups & start `scrt`

```bash
# One-time setup (creates scrt-owner identity, scrt-owners group, policies, and least-privilege approver token):
./scrt bootstrap --bao-addr http://127.0.0.1:8200 --admin-token dev-root-token

# Export the printed BAO_APPROVER_TOKEN and start the proxy on :8080:
export BAO_APPROVER_TOKEN="hvs...."
./scrt serve --listen :8080 --bao-addr http://127.0.0.1:8200
```

---

## Minting Keys & `curl` Examples

Seed two demo secrets first (through `:8080` using the root/admin token):

```bash
curl -s -X POST -H "X-Bao-Token: dev-root-token" \
  -d '{"data":{"db_pass":"app1-secret"}}' \
  http://127.0.0.1:8080/v1/secret/data/app1/db

curl -s -X POST -H "X-Bao-Token: dev-root-token" \
  -d '{"data":{"stripe_key":"sk_live_prod_999"}}' \
  http://127.0.0.1:8080/v1/secret/data/prod/stripe
```

Mint a **Super Admin** key and a **Scoped** key:

```bash
# 1) Super Admin key:
./scrt key create --admin-token dev-root-token --name "ops-admin" --super-admin

# 2) Scoped key (direct access ONLY to secret/data/app1/*; everything else triggers Telegram 2FA):
./scrt key create --admin-token dev-root-token \
  --name "checkout-worker" \
  --allow "secret/data/app1/*" \
  --meta "team=payments"
```

### Case 1: Super Admin (or Scoped Key reading an *in-scope* secret) — Instant

```bash
curl -s -H "X-Bao-Token: $SCOPED_TOKEN" \
  http://127.0.0.1:8080/v1/secret/data/app1/db
```

### Case 2: Scoped Key reading an *out-of-scope* secret — Telegram 2FA

**Step 1 — Request the secret with a brief `X-Reason`:**

```bash
curl -s \
  -H "X-Bao-Token: $SCOPED_TOKEN" \
  -H "X-Reason: Investigating prod webhook timeout (INC-42)" \
  http://127.0.0.1:8080/v1/secret/data/prod/stripe
```

OpenBao immediately returns `wrap_info` (`token` + `accessor`), and your Telegram receives:
- **Who:** `checkout-worker` + policies + `team=payments`
- **Why:** `Investigating prod webhook timeout (INC-42)`
- **Secret & Action:** `secret/data/prod/stripe` (`read` / `GET`)
- **Metadata:** Client IP, User-Agent (`curl/...`), timestamp, TTL, accessor
- Inline buttons: **`[ ✅ Approve ]`** / **`[ ❌ Deny ]`** *(or run `./scrt approve <accessor>` locally)*

**Step 2 — After tapping `✅ Approve`, unwrap with the returned `wrap_info.token`:**

```bash
curl -s -X POST \
  -H "X-Bao-Token: $WRAP_TOKEN" \
  http://127.0.0.1:8080/v1/sys/wrapping/unwrap
```

---

## Adding Another Approval Strategy (Slack, Discord, Webhook, Email, etc.)

Approval channels are decoupled behind [`approval.Strategy`](internal/approval/strategy.go) and [`approval.Provider`](internal/approval/strategy.go):

1. Create a subpackage `internal/approval/<name>/` implementing:
   - `approval.Strategy` (`Name()`, `Notify(ctx, req)`, `Run(ctx, decisionHandler)`)
   - `approval.Provider` (`Name()`, `BindFlags(fs)`, `Build(logger)`)
2. Register `<name>.NewProvider()` in `registeredProviders()` in [`cmd/scrt/main.go`](cmd/scrt/main.go).

Multiple configured strategies run simultaneously via `approval.Multi`—notifications fan out concurrently to every active channel, and an owner decision from any channel authorizes or revokes the request in OpenBao.

---

## Connecting LLM Agents via Server-Side MCP (`/mcp`) — Zero Secrets in LLM Logs

`scrt serve` exposes a zero-install **Streamable HTTP MCP** endpoint at `/mcp` alongside `/v1/*`:

```json
{
  "mcpServers": {
    "secrets": {
      "url": "https://openbao-2fa.fibe.live/mcp",
      "headers": {
        "Authorization": "Bearer <SCOPED_BAO_TOKEN>"
      }
    }
  }
}
```

It exposes two minimal tools designed so **plaintext secret values never enter LLM provider logs**:

1. **`secret_list(path?, reason?)`** — Lists available secret names/folders (never values).
2. **`secret_prepare(path, reason, env_name?, field?, upper?)`** —
   - Instant if in-scope; pauses inside the single tool call for owner 2FA approval if out-of-scope (waking in `0ms` on Approve/Deny).
   - Never returns secret values; returns single-use (`num_uses=1`) `curl` commands targeting `/unwrap/dotenv`, `/unwrap/sh`, and `/unwrap/raw` so the agent injects secrets directly into `.env`, a child process's environment, or `stdin`, burning the token immediately on first read.

---

## Native iOS Client (`apple/Scrt.xcodeproj`) & Owner-Only Telegram Login

`apple/Scrt.xcodeproj` is a native SwiftUI iOS client (simplified Passwords.app workflow) for OpenBao KV v2:

- **Unseal Screen:** Automatically checks `GET /v1/sys/seal-status` (unauthenticated) and lets you submit Shamir unseal shares (`POST /v1/sys/unseal`) with live share progress if OpenBao restarts sealed.
- **Owner-Only Telegram Login (30-day KV-Admin token):**
  - Tap **Sign in with Telegram** in the app → `scrt` sends an approval card strictly to `TELEGRAM_CHAT_ID` / `TELEGRAM_ALLOWED_USER_IDS` with a 6-character verify code (`K7M-9P2`). Approving mints a non-renewable **30-day `scrt-kv-admin` token** wrapped inside a single-use 2-minute cubbyhole token that the iOS app unwraps directly.
  - Or send `/login` directly to your Telegram bot to receive a 2-minute single-use `Open in scrt App` deep link (`https://<host>/pair#<wrap_token>`, using a URL `#fragment` so the token never hits server logs).
- **Security & Convenience:** Device-only iOS Keychain storage (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`), Face ID / Passcode App Lock, local-only clipboard auto-expiration, sensitive-field masking, `.env` import/copy, cryptographically secure password & passphrase generator, and a Settings shortcut to OpenBao's native `/ui/`.

To run or archive for TestFlight:

```bash
open apple/Scrt.xcodeproj
```

---

## Asymmetric Encrypted Backups & Restore (`scrt backup`)

`scrt` includes zero-dependency **X25519 + HKDF-SHA256 + AES-256-GCM** encrypted backups so you can export your entire OpenBao vault at any time using only a **public key**, and restore it only with your separately stored **private key**:

```bash
# 1. Generate a backup keypair once (store backup-private.key separately & offline!)
./scrt backup keygen \
  --out-key ~/.scrt-backups/backup-private.key \
  --out-pub ~/.scrt-backups/backup-public.pub

# 2a. Export a portable encrypted logical backup of all KV v2 secrets + scrt policies/entities
./scrt backup export \
  --bao-addr https://openbao-2fa.fibe.live \
  --token "$BAO_TOKEN" \
  --pub ~/.scrt-backups/backup-public.pub \
  --out vault-kv-backup.scrtbak

# 2b. Export a full encrypted OpenBao Raft database snapshot (entire OpenBao state)
./scrt backup snapshot \
  --bao-addr https://openbao-2fa.fibe.live \
  --token "$BAO_ROOT_TOKEN" \
  --pub ~/.scrt-backups/backup-public.pub \
  --out vault-raft-snapshot.scrtbak

# 3a. Verify or restore a logical KV backup with your private key
./scrt backup restore --key ~/.scrt-backups/backup-private.key --dry-run vault-kv-backup.scrtbak
./scrt backup restore --bao-addr https://openbao-2fa.fibe.live --token "$BAO_ROOT_TOKEN" \
  --key ~/.scrt-backups/backup-private.key vault-kv-backup.scrtbak

# 3b. Verify or force-restore a full Raft database snapshot with your private key
./scrt backup snapshot-restore --key ~/.scrt-backups/backup-private.key --dry-run vault-raft-snapshot.scrtbak
./scrt backup snapshot-restore --bao-addr https://openbao-2fa.fibe.live --token "$BAO_ROOT_TOKEN" \
  --key ~/.scrt-backups/backup-private.key vault-raft-snapshot.scrtbak
```
