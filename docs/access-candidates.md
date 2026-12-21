# Applications for the local read comparison

Five candidate revisions were pinned on 2026-12-21. Their public documentation describes local Next.js and Supabase development. **No candidate has completed a disposable VM trial yet.** The selection includes two starters, so results must distinguish those projects from full applications. Published setup instructions do not establish that the stack works offline.

Use the same pinned revision, independent expectations, synthetic records and clean control for each tool. Record setup failures and unsupported tasks in the [trial results](access-trials.md). Keep external integrations disconnected, never reuse live credentials and never direct tests at public deployments.

## mckaywrigley/chatbot-ui

[81328b61d2a4ab597a7a057be70e785cf756d9f8](https://github.com/mckaywrigley/chatbot-ui/tree/81328b61d2a4ab597a7a057be70e785cf756d9f8)

Personal chat workspaces. The README uses npm, Docker, the Supabase CLI and an older Node.js setup. Check compatibility of the local storage setup before timing. Use synthetic workspace data and disable hosted inference.

[`README.md`](https://github.com/mckaywrigley/chatbot-ui/blob/81328b61d2a4ab597a7a057be70e785cf756d9f8/README.md) · [`license`](https://github.com/mckaywrigley/chatbot-ui/blob/81328b61d2a4ab597a7a057be70e785cf756d9f8/license) · [`package.json`](https://github.com/mckaywrigley/chatbot-ui/blob/81328b61d2a4ab597a7a057be70e785cf756d9f8/package.json) · [`supabase/config.toml`](https://github.com/mckaywrigley/chatbot-ui/blob/81328b61d2a4ab597a7a057be70e785cf756d9f8/supabase/config.toml) · [`supabase/seed.sql`](https://github.com/mckaywrigley/chatbot-ui/blob/81328b61d2a4ab597a7a057be70e785cf756d9f8/supabase/seed.sql) · [`supabase/migrations`](https://github.com/mckaywrigley/chatbot-ui/tree/81328b61d2a4ab597a7a057be70e785cf756d9f8/supabase/migrations)

## imbhargav5/nextbase-nextjs-supabase-starter

[00ad2da857b84322ff359db098cbf1cb4f4b7282](https://github.com/imbhargav5/nextbase-nextjs-supabase-starter/tree/00ad2da857b84322ff359db098cbf1cb4f4b7282)

Personal records in a split workspace. The web app is under `apps/web` and the database under `apps/database`. The workspace requires Node.js 24+ and pnpm 11. Use the local database startup task and leave hosted linking disabled.

[`README.md`](https://github.com/imbhargav5/nextbase-nextjs-supabase-starter/blob/00ad2da857b84322ff359db098cbf1cb4f4b7282/README.md) · [`LICENSE`](https://github.com/imbhargav5/nextbase-nextjs-supabase-starter/blob/00ad2da857b84322ff359db098cbf1cb4f4b7282/LICENSE) · [`package.json`](https://github.com/imbhargav5/nextbase-nextjs-supabase-starter/blob/00ad2da857b84322ff359db098cbf1cb4f4b7282/package.json) · [`apps/web/package.json`](https://github.com/imbhargav5/nextbase-nextjs-supabase-starter/blob/00ad2da857b84322ff359db098cbf1cb4f4b7282/apps/web/package.json) · [`apps/database/package.json`](https://github.com/imbhargav5/nextbase-nextjs-supabase-starter/blob/00ad2da857b84322ff359db098cbf1cb4f4b7282/apps/database/package.json) · [`apps/database/supabase/config.toml`](https://github.com/imbhargav5/nextbase-nextjs-supabase-starter/blob/00ad2da857b84322ff359db098cbf1cb4f4b7282/apps/database/supabase/config.toml) · [`apps/database/supabase/seed.sql`](https://github.com/imbhargav5/nextbase-nextjs-supabase-starter/blob/00ad2da857b84322ff359db098cbf1cb4f4b7282/apps/database/supabase/seed.sql) · [`apps/database/supabase/migrations`](https://github.com/imbhargav5/nextbase-nextjs-supabase-starter/tree/00ad2da857b84322ff359db098cbf1cb4f4b7282/apps/database/supabase/migrations)

## makerkit/next-supabase-saas-kit-lite

[9ff430df9c58516add0136bd01ed800ce551675e](https://github.com/makerkit/next-supabase-saas-kit-lite/tree/9ff430df9c58516add0136bd01ed800ce551675e)

Personal accounts. Both roots live under `apps/web`. Use the Node.js version required by the manifest (22.13 or newer), pnpm and Docker. Check install hooks and disable any hosted CAPTCHA integration for the isolated fixture.

[`README.md`](https://github.com/makerkit/next-supabase-saas-kit-lite/blob/9ff430df9c58516add0136bd01ed800ce551675e/README.md) · [`LICENSE`](https://github.com/makerkit/next-supabase-saas-kit-lite/blob/9ff430df9c58516add0136bd01ed800ce551675e/LICENSE) · [`package.json`](https://github.com/makerkit/next-supabase-saas-kit-lite/blob/9ff430df9c58516add0136bd01ed800ce551675e/package.json) · [`pnpm-workspace.yaml`](https://github.com/makerkit/next-supabase-saas-kit-lite/blob/9ff430df9c58516add0136bd01ed800ce551675e/pnpm-workspace.yaml) · [`apps/web/package.json`](https://github.com/makerkit/next-supabase-saas-kit-lite/blob/9ff430df9c58516add0136bd01ed800ce551675e/apps/web/package.json) · [`apps/web/supabase/config.toml`](https://github.com/makerkit/next-supabase-saas-kit-lite/blob/9ff430df9c58516add0136bd01ed800ce551675e/apps/web/supabase/config.toml) · [`apps/web/supabase/seed.sql`](https://github.com/makerkit/next-supabase-saas-kit-lite/blob/9ff430df9c58516add0136bd01ed800ce551675e/apps/web/supabase/seed.sql) · [`apps/web/supabase/migrations`](https://github.com/makerkit/next-supabase-saas-kit-lite/tree/9ff430df9c58516add0136bd01ed800ce551675e/apps/web/supabase/migrations)

## coremvp/nextjs

[394dce5683c2152bdb38542757495907e508b2f3](https://github.com/coremvp/nextjs/tree/394dce5683c2152bdb38542757495907e508b2f3)

Organization members, administrators and owners. This project uses Bun, Docker and a repository-specific environment helper. It needs synthetic memberships and projects. Its Hono routes do not directly match single-file GET discovery. Keep billing and email disconnected.

[`README.md`](https://github.com/coremvp/nextjs/blob/394dce5683c2152bdb38542757495907e508b2f3/README.md) · [`LICENSE`](https://github.com/coremvp/nextjs/blob/394dce5683c2152bdb38542757495907e508b2f3/LICENSE) · [`package.json`](https://github.com/coremvp/nextjs/blob/394dce5683c2152bdb38542757495907e508b2f3/package.json) · [`supabase/config.toml`](https://github.com/coremvp/nextjs/blob/394dce5683c2152bdb38542757495907e508b2f3/supabase/config.toml) · [`supabase/migrations`](https://github.com/coremvp/nextjs/tree/394dce5683c2152bdb38542757495907e508b2f3/supabase/migrations)

## guillermoscript/lms-front

[f7f2b6ad8efe93d992f7f965eb04171c31e27b6e](https://github.com/guillermoscript/lms-front/tree/f7f2b6ad8efe93d992f7f965eb04171c31e27b6e)

School memberships and tenant roles. The documented workflow uses npm workspaces, Docker and the Supabase CLI. Plan for local subdomain routing and review database setup time separately. The migration count exceeds the current discovery limit of 256 files.

[`README.md`](https://github.com/guillermoscript/lms-front/blob/f7f2b6ad8efe93d992f7f965eb04171c31e27b6e/README.md) · [`LICENSE`](https://github.com/guillermoscript/lms-front/blob/f7f2b6ad8efe93d992f7f965eb04171c31e27b6e/LICENSE) · [`package.json`](https://github.com/guillermoscript/lms-front/blob/f7f2b6ad8efe93d992f7f965eb04171c31e27b6e/package.json) · [`docs/GETTING_STARTED.md`](https://github.com/guillermoscript/lms-front/blob/f7f2b6ad8efe93d992f7f965eb04171c31e27b6e/docs/GETTING_STARTED.md) · [`supabase/config.toml`](https://github.com/guillermoscript/lms-front/blob/f7f2b6ad8efe93d992f7f965eb04171c31e27b6e/supabase/config.toml) · [`supabase/seed.sql`](https://github.com/guillermoscript/lms-front/blob/f7f2b6ad8efe93d992f7f965eb04171c31e27b6e/supabase/seed.sql) · [`supabase/migrations`](https://github.com/guillermoscript/lms-front/tree/f7f2b6ad8efe93d992f7f965eb04171c31e27b6e/supabase/migrations)

## Selection limits

Candidates without documented local Supabase setup, a verifiable license or a usable migration tree were excluded. For example, `usebasejump/basejump-next` depends on a separate database repository, `PocketLens/pocketlens-app` uses Vite, and `letsship/ship-bench-app` is already a synthetic benchmark. The revisions for `timelessco/recollect` and `nelsons502/TestTaker` could not be resolved. These are selection exclusions, not measured setup failures.

The [read-rule contract](access-rule.md) models one owner column. Organization roles and routed APIs require a separate explicit fixture or an unsupported result. Keep prerequisite installation, developer review, fixture setup and time to the first verified read separate.
