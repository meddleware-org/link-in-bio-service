# Changelog

## Unreleased

## [0.0.20] - 2026-12-11

- Every API error is an RFC 9457 problem document (`application/problem+json`: `type` `about:blank`, `title`, `status`, `detail`); `error` (the plain words), `code`, `issues`, `retryAfter` and `signIn` stay as extension members, so the console and the account app are unchanged (workspace decision D178). The committed OpenAPI documents describe it.
- The page takes the system colour mode and the serif and rounded font stacks from `@meddleware/design-tokens` 0.1.17; the local generator is deleted (FU-0111). The page tests run on Playwright 1.66.

## [0.0.19] - 2026-12-10

- The runtime base is the distroless `cc-debian13:nonroot` rebuild `sha256:14722696…` (glibc 2.41-12+deb13u6): it fixes CVE-2026-136270 in `libc6`, which the image scan refused in the previous base.
- `Cargo.lock`: `serde_json` 1.0.157 (RUSTSEC-2026-0649, 0650 and 0659: untrusted JSON could overflow the stack) and `serde` 1.0.230 (1.0.229 was yanked); `ecdsa` 0.17.1 and `p521` 0.14.1 (RUSTSEC-2026-0662: a P-521 signing key could leak through prehash signing; 0.17.0 and 0.14.0 were yanked; the service only verifies passkey signatures); `meddleware-identity` v0.0.7.

- `GET /api/v1/me/export` carries the document of every kept version (`versions[].document`) and the pictures the documents name (`pictures[]`: hash, serving path, type, size), so the whole page history can be taken out and an older page restored by `PUT /api/v1/page`; a round-trip test in `hosted/tests.rs` (FU-0206, audit F36).

## [0.0.18] - 2026-12-06

- **`rsa` 0.10.0 (RUSTSEC-2023-0071, the Marvin timing attack).** `crypto-glue` 0.2.3 moves the passkey attestation path from
  `rsa` 0.10.0-rc.19 to the first release with the fix. The service only ever verified with public keys, which the attack does not
  reach, but the `cargo-deny` ignore entry is gone: no advisory is ignored now.
- The page's development tools: `@meddleware/frontend-config` 0.0.19, `@meddleware/ui` 0.1.49 and `minimatch` 11.0.10 (advisory)
  in `page/package-lock.json`. Nothing in the image changes from them.

## [0.0.17] - 2026-12-06

- **Who runs the service (workspace docs/legal L-CO-1, L-CO-2).** `footer.operator` in the site configuration: `"notice"` takes the platform's
  own particulars (Meddleware Ltd, trading as Meddleware, company no. 17599393, its registered office and contact addresses) from the vendored
  `notice.json`; an object gives another operator's (`name`, `tradingName`, `registeredIn`, `number`, `office`, `contact`, `abuse`, `vatNumber`;
  email addresses and lines checked, unknown keys refused). The operator's own page shows the trading disclosure and the contact address as an
  `<address>` in the footer (tenant pages keep their report link); `GET /api/v1/instance` returns `operator` (null when unset) with the
  `disclosure` sentence. The hosted service checks it at start-up.
- **A display name and its ASCII form.** `PRODUCT_NAME` may be any Unicode (for example `µProfile`); the new `PRODUCT_NAME_ASCII` is used
  in the signed wallet statements (sign-up, sign-in, wallet link), which follow the CAIP-122 / EIP-4361 layout, and in payment and bank-feed
  descriptions. It defaults to `PRODUCT_NAME` when that is ASCII; a non-ASCII name without it, or a non-ASCII value in it, stops start-up.
- **One source for the rights notice (FU-0165).** `page/scripts/sync-tokens.mjs` vendors `@meddleware/design-tokens` `notice.json` (0.1.16)
  into `crates/core/tokens/` with the same drift check; `link_in_bio_core::notice` parses it, and `rights_notice` draws the marks' geometry
  and labels from it instead of constants kept in step by hand. A test holds the disclosure built from the particulars to the notice's sentence.
- The runtime base is the distroless `cc-debian13:nonroot` rebuild `sha256:46bae195…` (Debian 13.8, OpenSSL 3.5.10): it fixes CVE-2026-107494 and CVE-2026-124709 in `libssl3t64`, which the image scan refused in the old base (workspace FU-0227).

## [0.0.16] - 2026-12-03

- The page tooling's lock file (`page/package-lock.json`) is refreshed (`npm audit fix`): an advisory published on 2026-12-03 in a development-only package (`cross-spawn`) failed the audit gate. (`v0.0.15` was tagged first and stopped there; nothing was published under it: its changes are released here.)

## [0.0.15] - 2026-12-03 (not published)

- `Cargo.lock`: `pin-project-lite` 0.2.17 was yanked and failed the cargo-deny gate; updated to 0.2.19. (`v0.0.14` was tagged first and stopped at that gate; nothing was published under it: its changes are released here.)

## [0.0.14] - 2026-12-03 (not published)

- `OIDC_POST_LOGOUT_PATH` (a same-site path, `/admin/` by default) says where the provider sends the browser after sign-out. While Cloudflare Access is still in front of the console it is set to Access's own logout address, so signing out of the console ends the Access session too; before, Access signed the person straight back in as the email identity and the console looked as if sign-out had done nothing.

## [0.0.13] - 2026-11-28

- A 401 from a console that accepts OpenID Connect sessions (`ADMIN_AUTH` `both` or `oidc`) names where a sign-in starts (`"signIn": "/auth/login"`), so the console UI can offer a sign-in link instead of asking for a reload; an Access-only console answers as before. Used by link-in-bio-ui 0.0.8.

## [0.0.12] - 2026-11-28

- A completed sign-in (and a sign-out) now leaves the browser at `/admin/`, the console's own pages, instead of `/`, which is the account app's page: the console host serves no app API, so the app's page showed "This server does not offer that." The Keycloak client's post-logout address is `/admin/` too.

## [0.0.11] - 2026-11-27

- (The tag `v0.0.10` was pushed first, but its release stopped at the verification step, because the committed OpenAPI documents carry the crate version and were not regenerated; nothing was published under it. This is the same change, released as 0.0.11.)
- **The console signs operators in through the platform's OpenID Connect provider (ADR-0016 stage 6).** New `ADMIN_AUTH` setting (`access` default, `both`, `oidc`). The console process is a confidential client: `/auth/login`, `/auth/callback`, `/auth/logout` and a cluster-internal `/auth/backchannel-logout`; authorization code with PKCE `S256`, the issuer check of RFC 9207, an ID token verified by the shared `meddleware-identity` crate (the `phr` class required), membership decided by the policy decision point (AuthZEN to OpenFGA, allow cached 30 s, deny 5 s, fail closed), a server-side session (`__Host-lib-admin`, 12 hours absolute, 1 hour idle, new identifier at every sign-in). `GET /api/v1/admin/me` gains `via`. Migration 0007 adds `lib.admin_login_attempts` and `lib.admin_sessions` (hashes only). `ADMIN_AUTH=access` behaves exactly as 0.0.9.
- `deny.toml` allows one git source: the identity contract repository (`meddleware-identity`, pinned by tag and `Cargo.lock`).

## [0.0.9] - 2026-11-27

- **Documentation pass (workspace documentation standard, D144).** Every file has a header and line-level comments, and every item,
  struct field and enum variant has a doc comment; `missing_docs` and `clippy::missing_docs_in_private_items` are `deny` in the workspace
  lints. `CONTRIBUTING.md` is new. Applied migrations are untouched (their checksums include comments). Doc fixes found on the way: a
  misplaced doc in `chain_payments.rs`, a stale `ceil_div` doc in `refunds.rs`, and swapped `find` / `debtor_of` docs in `bank_transfer.rs`.
- **The page's stylesheet and script are shipped without comments.** The sources are now commented line by line, so `assets.rs` removes the
  comments when it embeds `page.css` and `enhance.js`. A visitor downloads only the code; the hashed asset paths change with the content, as
  they do with any release.
- **Provider errors no longer repeat the address that was called.** A failed call to a payment provider, bank feed or wallet server used to put
  the full request address (path and query included) into the error text, which reaches the logs and a bank feed's stored last error;
  the text now says what failed, not where (audit F37).
- The CLI's `--help` now describes each argument (the `check`, `render`, `worker`, `account` and `bank-feed` subcommands had undocumented ones).
- CI: `HOME=/root` is set on the browser-test command only, not the whole job, so the runner no longer warns that it cannot read
  `/root/.docker/config.json`.

## 0.0.8 — 2026-11-19

- **One rights notice (workspace docs/legal L-IP-1).** `footer.rights` in the site configuration (`symbol`: `kopimi`, `copyleft` or
  `copyright`; `href`, https; `organisation`; `statement`; optional `year`, default the current year) draws the notice exactly like
  the Vue sites' `CopyrightLine`: the symbol as a link to its document, then the year, the organisation and the statement. It replaces
  a footer link plus a `note`. The meddleware.link page lacked the Kopimi symbol for this reason.
- **Pages store the colour choice only when asked (PECR Sch. A1 para 6).** The page's colour control gains a **Remember on this
  device** box: a choice applies for the visit and is kept in `localStorage` only while the box is ticked; unticking removes it.

- CI: the page job builds the binary once and hands it to five browser jobs, one per Playwright project, in Playwright's
  image with the runner's fonts (D129); no job installs browsers or compiles Rust twice. `page/` takes a prebuilt binary
  from `LIB_PAGE_BIN` (local runs still build it).

## 0.0.7 — 2026-11-19

- `SUI_RPC_URL`: the Sui full node the app's wallet uses, reported as `suiRpcUrl` by `GET /api/v1/instance` (by default the
  public full node of `SUI_NETWORK`; a bare https origin, refused otherwise; none for networks other than testnet and
  mainnet). The deployment gives the same origin to the UI's CSP (FU-0144).

## 0.0.6 — 2026-11-18

- Unpublishing a page is in the audit log (`unpublish`, like `publish`) and sets the page's `updated_at`, so the
  console shows who took a page offline and when (FU-0150).
- `page/` tooling: frontend-config 0.0.14 with stylelint 18 and stylelint-config-standard 41; Playwright stays on 1.64.1
  (1.65 bundles a Firefox that crashes after axe scans); typescript-eslint 8.73 (`minimatch` 11, GHSA-g3hv-75wg-m249).

## 0.0.5 — 2026-11-18

Security audit first pass (`docs/audit/link-in-bio-service-audit.md`):

- The page server never reads a secret file: in `serve --mode pages` every `*_FILE` setting (the Web Risk and ThreatFox
  keys, every provider and bank key) is ignored, as `BILLING_PROVIDERS` and `BANK_FEEDS` already were. A Web Risk key
  path in the shared configuration used to make it fail at start.
- Pictures: at most 4096 pixels a side (was 8192) and 64 MiB per decode (was 256 MiB, more than the app pod holds);
  decoded off the async workers, one at a time per process, with two uploads at once.
- Answers from providers, banks, wallets, Web Risk, ThreatFox, Keto, the Access keys and DNS-over-HTTPS are read up to a
  fixed size (1 MiB for API answers, 16 MiB for bank statements).
- Open Payments: names are resolved by a resolver that refuses non-public addresses when the connection is made (no DNS
  rebinding between the check and the request); NAT64, 6to4 and site-local IPv6 addresses are judged by what they reach.
- Every router that listens beyond loopback has a time bound (30 s; 60 s for the app and the console) and a limit on
  requests at once shared by all its routes.
- The console's answers are `no-store`, `nosniff` and `no-referrer`; the draft preview's CSP adds `sandbox`.
- `ACCESS_TEAM_DOMAIN` must be https. Reserved handles include the names mail, DNS and browsers look up under a domain
  (`autoconfig`, `autodiscover`, `mta-sts`, `wpad`, `smtp`, `ns1`, …).
- The page cache stays at most 10 000 hosts under a flood of made-up host names; `unsafe_code` is `forbid`.

Audit findings F25–F29:

- One database role per process kind (api, console, worker, the account Job), each with the grants it needs
  (`docs/HOSTED.md` "Database roles per process"); the audit log is insert-only for all of them, and the worker's
  two-year retention runs through `lib.prune_audit_log` (schema 5), which removes nothing younger. Role tests: the page
  server's role reads only the public views and writes nothing; a writer cannot update, delete or truncate the audit log
  or run DDL.
- The console (`serve --mode admin`) holds no key: it reads no `*_FILE` setting and builds no provider or screener, and
  its Overview shows which providers, feeds and Web Risk are on from the configuration.
- A Square, GoCardless or Paddle payment is applied only when what the provider says was paid covers the checkout (Square
  and GoCardless at least its GBP amount; Paddle exactly its months of `PADDLE_PRICE_ID`). One that does not leaves the
  checkout open, is audited once as `payment-not-covering` and counted in `link_in_bio_payment_mismatches_total`.
- A refund that no request names takes months back pro rata, rounded down, on the running total of a purchase's
  refunds: never more than it bought, and every month once the whole amount is refunded. A refund of a checkout that
  was never paid takes nothing.
- Schema 5: pictures are keyed by `(sha256, account_id)`, so two accounts can each use a byte-identical picture. During
  the rollout an upload on a pod of the previous release fails until that pod is replaced.

Refunds on request, per-account change limits, and Web Risk's Update API:

- Refunds on request, at no cost to the platform beyond the operator's time: within 14 days a purchase may be cancelled
  (all of it back, less the days used at its monthly price ÷ 30 and its share of the provider's fee); later, whole
  unstarted months come back, newest purchases first, at what each purchase paid per month, less their fee share; a
  late Chain Payments payment comes back whole within 30 days. Amounts are in the unit paid (a coin, the buyer's
  currency), rounded down; a refund of 0 or less is refused. `GET /api/v1/billing/refunds`,
  `POST /api/v1/billing/refund-requests`, `…/{id}/withdraw`; one open request per account. The console's queue shows
  each purchase's exact amount, months and destination (the payer's bank account when the camt statement or bunq names
  it); the operator refunds by hand and records the reference, or declines (`…/{id}/declined`). A provider's refund
  notification of exactly a line's amount closes it. A request's refund takes back exactly its months. Schema 6
  (`lib.refund_lines`; purchases name their checkout and refunds their purchase).
- Per-account change limits (`ACCOUNT_LIMITS=standard|generous`, with `CHANGES_PER_ACCOUNT_HOUR` 30/300 and
  `NEW_LINKS_PER_ACCOUNT_DAY` 120/1200 overridable; 0 is no limit): over a limit, 429 with the limit, its reset and
  `Retry-After`, the draft kept. Changes are publishes and picture uploads, one count. A publish that only removes or hides links, and
  unpublishing, are never limited. The console's Overview shows the values in effect; `link_in_bio_limited_total`.
- Web Risk in one of two modes, `WEB_RISK_MODE=lookup|update` (default `lookup`), never both in one project:
  - lookup (`uris.search`): new links at publish time; the worker rechecks weekly only links a published page of an
    active account shows, and stops at 80 % of the month's allowance, keeping the rest for publishes. The allowance is
    `WEB_RISK_MONTHLY_CAP` (the free 100 000 at most) plus `WEB_RISK_PAID_MONTHLY_CALLS` (default 0, $0.50 per 1 000), a
    hard stop. It never calls `computeDiff` or `hashes.search`. A publish screens again any link whose verdict is due
    or stale.
  - update: the worker keeps the MALWARE, SOCIAL_ENGINEERING and UNWANTED_SOFTWARE hash-prefix lists in
    `lib.web_risk_lists` (schema 6) with `threatLists.computeDiff` (checksum checked, `recommendedNextDiff` followed);
    the app and the worker check links locally, daily, canonicalised and hashed as "URLs and hashing" specifies. Only a
    local match sends a hash prefix to `hashes.search` (billed: $50 per 1 000, no free tier), under
    `WEB_RISK_CONFIRM_MONTHLY_CAP` (default 0); an unconfirmed match is hidden until an operator reviews it. Full URLs
    are not sent to Google. `WEB_RISK_MAX_ENTRIES` (default 262 144) bounds each list. It never calls `uris.search`.
  - The console's Overview shows the mode and the month's counters. `WEB_RISK_ACCOUNT_DAILY_CAP` (unreleased) is
    removed: `NEW_LINKS_PER_ACCOUNT_DAY` bounds what an account can make the service check.
- Refunds: Chain Payments' `Fees` carry its 0.2 % platform fee (20 bps; no fixed fee, so no price shown and no
  `min_months` changes), so its refunds' fee share covers it. `BANK_TRANSFER_REFUND_FEE_PENCE` and
  `OPEN_PAYMENTS_REFUND_FEE_PENCE` (default 0) are deducted once per refund line. A checkout records its method's fees
  when it is made (schema 6), and a refund's fee share uses those.
- Metrics: `link_in_bio_web_risk_confirms`, `…_confirm_cap` and `…_prefixes` beside the existing call count and cap.

## 0.0.4 — 2026-11-18

- Open Payments (Interledger), off unless `BILLING_PROVIDERS` lists `open-payments`: an incoming payment on the
  operator's wallet address per checkout, the buyer's quote and interactive outgoing-payment grant (GNAP, RFC 9635) with
  the finish hash checked, every request signed with HTTP Message Signatures (RFC 9421, ed25519, `Content-Digest` per
  RFC 9530); paid only when the incoming payment has received the whole amount. New routes
  `POST /api/v1/billing/checkouts/{id}/open-payments` and `…/open-payments/finish`; schema 2
  (`lib.open_payments_grants`). The signing code is checked against the RFC 9421, RFC 9530 and RFC 9635 examples.
- Bank feeds for bank transfer, off unless `BANK_FEEDS` names them: Wise (camt.053 balance statements, SCA one-time
  token signed with the operator's RSA key), bunq (installation, device and session; signed requests, verified
  answers; the payments list) and Revolut Business (RS256 client assertion, refresh token; the transactions list). The
  worker polls them every `BANK_FEED_POLL_SECS` and pays checkouts by the same rules as an imported statement; schema 3
  (`lib.bank_feeds`, a cursor per feed); `link-in-bio bank-feed revolut-token` for Revolut's one-time code exchange;
  the console's overview lists each feed's last poll and error.
- Refund requests for unapplied Chain Payments payments (FU-0132): the account holder asks within 30 days, once per
  payment (`POST /api/v1/billing/events/{id}/refund-request`); the console lists them
  (`GET /api/v1/admin/refund-requests`) and records the refund sent by hand with its transaction reference
  (`POST /api/v1/admin/refund-requests/{id}/refunded`), which takes the months back as a `refund` event, once. Every
  step is audited. `GET /api/v1/billing` events now carry `id`, `unapplied`, `refundableUntil` and `refundRequest`.
  Schema 4 (`lib.refund_requests`).
- Dates and times through `time` instead of `chrono` (RUSTSEC-2026-0543, chrono unmaintained; FU-0134), sqlx
  included; the deny.toml exception is gone. The JSON is unchanged: RFC 3339 in UTC with `Z`, full precision in the
  API and audit entries, milliseconds for the banks and Open Payments; stored wallet challenges still read.

## 0.0.3 — 2026-11-17

Fixes from the first hosted deploy:

- The page server parses an account's page by the same rules as the app (`hosted::account_page_options`). It used to
  re-check the handle against the reserved list, so the operator's own account with a reserved handle published a page
  that was then answered 404.
- The page server never reads payment providers: `serve --mode pages` treats `BILLING_PROVIDERS` as `manual`, so it
  needs no provider settings and holds no key (it used to refuse to start without `CHAIN_PAYMENTS_KEY_FILE`).
- `link-in-bio account add-wallet --handle <h> --wallet <0x…>`: another Sui wallet signs in to one of the operator's own
  accounts. Tenants link wallets in the app by signing with them; this command refuses their accounts.

## 0.0.2 — 2026-11-17

- The hosted service: `serve --mode pages` (tenant pages by host, read-only database role), `serve --mode app` (the
  account API and the internal port), `serve --mode admin` (the operator console's API behind Cloudflare Access and a
  Keto role), `worker`, `migrate`, `account create`. PostgreSQL schema 1 (`lib` tables, `public.*_v1` views for pages).
- Sign-in: passkeys (WebAuthn, user verification required, webauthn-rs), Sui wallet sign-in (CAIP-122-style message),
  one-use recovery codes, `__Host-` session cookies, CSRF by Origin and a custom header.
- Invite codes issued only by the operator (to the operator, to an account, or to a saved selection); the invite tree.
- Billing behind a provider port: the router (switches, country evidence, minimum months so a fixed fee stays at most 3 %
  of a month), the manual provider (operator grants) and Chain Payments; a conformance suite.
- Link screening in layers (built-in checks, blocklist and ThreatFox, Web Risk behind a monthly cap); reports without an
  account, decisions with statements of reasons, suspension (410/451/403), appeals, the audit log, retention.
- Card and bank adapters behind the same port, each with conformance tests against a stand-in API:
  - Square (payment links);
  - GoCardless (billing requests over Open Banking);
  - Paddle (merchant of record);
  - bank transfer (SEPA with an EPC QR payload, or Faster Payments; ISO 11649 references; camt.053/054 statement import
    in the console).

  Provider notifications arrive at `/api/v1/webhooks/<provider>`.
- A Chain Payments payment that arrives after its checkout was paid or closed (`payment.unapplied`) is credited as the
  months its quote was for, once. A refund instead is the account holder's request and the operator's manual act.
- Custom domains by DNS TXT (off unless `CUSTOM_HOSTNAME_CAP` > 0); `openapi/app.json` and `openapi/admin.json`.

## 0.0.1 — 2026-11-16

- First release: the page document (schema 1) and its parser, the theme and contrast model from design-tokens, the
  server-side renderer (works without JavaScript), the picture pipeline, Profile Links (RFC 9264), JSON-LD, WebFinger, a
  read-only ActivityPub actor, NIP-05, atproto-did and security.txt; `serve --mode static|local`, `check`, `render`,
  `schema`, `theme-table`; the five-browser end-to-end run with the shared AAA accessibility sweep.
