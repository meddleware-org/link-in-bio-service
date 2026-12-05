//! The worker: one process (a PostgreSQL advisory lock makes it the single writer of these duties) that, on a schedule,
//!
//! - lifts suspensions whose time is up;
//! - keeps Web Risk's threat lists current (`threatLists.computeDiff`, when its key is configured), the only writer of
//!   `lib.web_risk_lists`;
//! - screens again the links that are due (unknown within the hour, clean daily, flagged weekly; locally);
//! - asks payment providers how checkouts no notification closed have ended (and applies a payment once);
//! - polls the bank feeds (Wise, bunq, Revolut Business; when configured) and pays bank-transfer checkouts from their
//!   credits by the same rules as an imported statement;
//! - checks custom domains' TXT records (when custom domains are on);
//! - syncs ThreatFox indicators (when its key is configured);
//! - prunes: page versions beyond 20, unused pictures and screens, expired sessions, challenges and invites, audit
//!   entries older than two years, decided cases older than two years.

use std::time::{Duration as StdDuration, Instant};

use serde_json::Value;
use time::Duration;

use link_in_bio_billing::bank_feed::{BankFeed, FeedState, bunq, revolut, wise};
use link_in_bio_billing::keys::RsaKey;
use link_in_bio_billing::{Outcome, ProviderEvent};

use super::app::DOMAIN_TXT_LABEL;
use super::config::{BankFeedEnv, HostedConfig};
use super::internal::{Matched, apply_event, match_credits};
use super::metrics::Metrics;
use super::{Shared, now};

/// How many published versions of each page are kept.
pub const KEEP_VERSIONS: i64 = 20;
/// How long audit entries are kept.
pub const AUDIT_KEEP: Duration = Duration::days(730);
/// How long decided reports and appeals are kept.
pub const CASES_KEEP: Duration = Duration::days(730);
/// The longest DNS-over-HTTPS answer read (a TXT lookup is well under a kilobyte).
const DOH_MAX_BYTES: usize = 64 * 1024;
/// A checkout open this long is asked about.
pub const RECONCILE_AFTER: Duration = Duration::minutes(30);
/// And given up after this long.
pub const CHECKOUT_LIFETIME: Duration = Duration::days(2);

/// When each slower duty last ran (in this process).
#[derive(Default)]
pub struct Schedule {
    /// When the bank feeds were last polled.
    feeds: Option<Instant>,
    /// When the hourly duties last ran.
    hourly: Option<Instant>,
    /// When the six-hourly duties last ran.
    six_hourly: Option<Instant>,
    /// When the daily duties last ran.
    daily: Option<Instant>,
    /// Web Risk list updates that failed in a row (the retry waits longer each time).
    web_risk_failures: u32,
}

/// Whether a slower duty is due: true the first time and whenever `every` has passed, and then the clock restarts.
fn due(last: &mut Option<Instant>, every: StdDuration) -> bool {
    if last.is_none_or(|t| t.elapsed() >= every) {
        *last = Some(Instant::now());
        true
    } else {
        false
    }
}

/// Record a failed duty: counted, and logged with its name and the error (never any request body).
fn failed(app: &Shared, duty: &str, e: impl std::fmt::Display) {
    Metrics::inc(&app.metrics.job_failures);
    tracing::error!(duty, error = %e, "worker duty failed");
}

/// Lift the suspensions whose time is up, and audit each.
pub async fn lift_suspensions(app: &Shared) {
    // The sweep returns the accounts it reinstated.
    match app.store.lift_expired_suspensions(now()).await {
        Ok(ids) => {
            for id in ids {
                let _ = app.store.audit("worker", "suspension-ended", &id.to_string(), &serde_json::json!({})).await;
            }
        }
        Err(e) => failed(app, "suspensions", e),
    }
}

/// Updates each Web Risk list that is due, then reloads this process's copy. A failure waits 15 minutes, doubling up to
/// 8 hours (Web Risk's back-off), and keeps the lists as they were.
pub async fn update_web_risk(app: &Shared, s: &mut Schedule) {
    // The retry doubles with each failure in a row, from 15 minutes up to 8 hours.
    // Update mode only: in lookup mode no list is kept and `computeDiff` is never called.
    // Only update mode keeps lists.
    let Some(w) = &app.screener.update else { return };
    let n = now();
    // 15, 30, 60, 120, 240 or 480 minutes, capped at 8 hours.
    let retry = Duration::minutes(15) * 2i32.pow(s.web_risk_failures.min(5));
    let mut changed = false;
    // Each of the three lists on its own schedule.
    for threat in link_in_bio_safety::webrisk::THREAT_TYPES {
        match link_in_bio_safety::update_list(w, &app.store, threat, n, retry.min(Duration::hours(8))).await {
            Ok(link_in_bio_safety::UpdateOutcome::Updated(entries)) => {
                s.web_risk_failures = 0;
                changed = true;
                tracing::info!(threat, entries, "web risk list updated");
            }
            Ok(link_in_bio_safety::UpdateOutcome::Failed(e)) => {
                s.web_risk_failures = s.web_risk_failures.saturating_add(1);
                failed(app, "web-risk-lists", format!("{threat}: {e}"));
            }
            Ok(link_in_bio_safety::UpdateOutcome::CapReached) => {
                tracing::warn!(threat, "web risk monthly cap reached; the list is not updated");
            }
            // Not due yet: nothing to do.
            Ok(link_in_bio_safety::UpdateOutcome::NotDue) => {}
            Err(e) => failed(app, "web-risk-lists", e),
        }
    }
    // A changed list is reloaded into this process at once.
    if changed && let Err(e) = w.refresh(&app.store, true).await {
        failed(app, "web-risk-lists", e);
    }
}

/// Screens again the links that are due. In lookup mode (each check a call) only links a published page shows are
/// rechecked, and rechecks stop for the month at 80 % of the allowance, keeping the rest for publishes; other due links
/// wait a week (a publish screens them again if they are stale). Otherwise every due link is checked, locally.
pub async fn rescreen(app: &Shared, limit: i64) {
    let n = now();
    // Lookup mode only rechecks links a published page shows; other modes check every due link locally.
    let due = if app.screener.lookup.is_some() {
        app.store.screens_due_on_published(n, limit, n + link_in_bio_safety::RESCAN_CLEAN_LOOKUP).await
    } else {
        app.store.screens_due(n, limit).await
    };
    match due {
        Ok(due) => {
            // Each due link is screened and recorded.
            for s in due {
                match app.screener.recheck(&app.store, &s.url, n).await {
                    Ok(Some(_)) => Metrics::inc(&app.metrics.screenings),
                    // The month's recheck share is spent: the rest waits for next month (or a publish).
                    Ok(None) => return,
                    Err(e) => {
                        failed(app, "screening", e);
                        return;
                    }
                }
            }
        }
        Err(e) => failed(app, "screening", e),
    }
}

/// Ask the provider about each checkout no notification closed (open for 30 minutes), apply a payment once, close the expired ones, and give up on one open for two days.
pub async fn reconcile(app: &Shared) {
    // A payment found this way uses the same ledger key as a notification would, so it is never counted twice.
    let n = now();
    // At most 50 old open checkouts a pass.
    let stale = match app.store.stale_checkouts(n - RECONCILE_AFTER, 50).await {
        Ok(s) => s,
        Err(e) => return failed(app, "reconcile", e),
    };
    for c in stale {
        // A provider that is no longer switched on is skipped.
        let Some(p) = app.billing.provider(&c.provider) else { continue };
        // What the provider says about the checkout now.
        match p.checkout_outcome(&c.provider_ref).await {
            Ok(Outcome::Paid) => {
                // What was paid, as the provider reports it now (checked against the checkout like a notification).
                let paid = match p.paid_facts(&c.provider_ref).await {
                    Ok(paid) => paid,
                    Err(e) => {
                        failed(app, "reconcile", e);
                        continue;
                    }
                };
                let e = ProviderEvent {
                    event_id: p.paid_event_id(&c.provider_ref),
                    provider_ref: c.provider_ref.clone(),
                    outcome: Outcome::Paid,
                    paid,
                    refunded: None,
                    evidence: serde_json::json!({ "source": "reconciliation" }),
                };
                if let Err(e) = apply_event(app, p.id(), &e).await {
                    failed(app, "reconcile", e);
                }
            }
            // The provider says it is over.
            Ok(Outcome::Expired | Outcome::Failed) => {
                let _ = app.store.close_checkout(c.id, "expired", n).await;
            }
            // Still open after two days: given up.
            Ok(_) if c.created_at < n - CHECKOUT_LIFETIME => {
                let _ = app.store.close_checkout(c.id, "expired", n).await;
            }
            Ok(_) => {}
            Err(e) => failed(app, "reconcile", e),
        }
    }
}

/// The bank feeds the configuration names, with their keys and tokens read from their files. Only the worker builds
/// them, so the other roles need none of these secrets.
pub fn bank_feeds(config: &HostedConfig) -> Result<Vec<Box<dyn BankFeed>>, String> {
    // Only the worker reads these files, so no other process needs the bank credentials.
    // A secret from its mounted file; the error names the file.
    let read = |f: &str| std::fs::read_to_string(f).map(|s| s.trim().to_string()).map_err(|e| format!("{f}: {e}"));
    // An RSA key from its mounted PEM file.
    let key = |f: &str| RsaKey::from_pem(&read(f)?).map_err(|e| format!("{f}: {e}"));
    let mut out: Vec<Box<dyn BankFeed>> = Vec::new();
    // One feed for each configured bank.
    for f in &config.bank_feeds {
        let http = link_in_bio_billing::http_client();
        out.push(match f {
            BankFeedEnv::Wise { api_base, api_version, token_file, profile_id, sca_key_file } => {
                Box::new(wise::Wise::new(
                    wise::Config {
                        api_base: api_base.clone(),
                        api_version: api_version.clone(),
                        token: read(token_file)?,
                        profile_id: *profile_id,
                        sca_key: sca_key_file.as_deref().map(key).transpose()?,
                    },
                    http,
                ))
            }
            BankFeedEnv::Bunq { api_base, api_key_file, key_file, permitted_ips } => Box::new(bunq::Bunq::new(
                bunq::Config {
                    api_base: api_base.clone(),
                    api_key: read(api_key_file)?,
                    key: key(key_file)?,
                    permitted_ips: permitted_ips.clone(),
                    description: format!("{} worker", config.product_name_ascii),
                },
                http,
            )),
            BankFeedEnv::Revolut { api_base, client_id, issuer, key_file, refresh_token_file } => {
                Box::new(revolut::Revolut::new(
                    revolut::Config {
                        api_base: api_base.clone(),
                        client_id: client_id.clone(),
                        issuer: issuer.clone(),
                        key: key(key_file)?,
                        refresh_token: read(refresh_token_file)?,
                    },
                    http,
                ))
            }
        });
    }
    Ok(out)
}

/// One poll of every bank feed: credits matched against bank-transfer checkouts, the cursor kept per feed. A feed
/// that fails keeps its cursor (and says why in the console's overview).
pub async fn poll_bank_feeds(app: &Shared, feeds: &[Box<dyn BankFeed>]) {
    // Credits are matched and the cursor saved per feed; a failed feed keeps its cursor and records why.
    for f in feeds {
        let n = now();
        // Where the feed left off.
        let from = match app.store.bank_feed(f.id()).await {
            Ok(r) => r.map(|r| FeedState { cursor: r.cursor, state: r.state }).unwrap_or_default(),
            Err(e) => return failed(app, "bank-feeds", e),
        };
        // A failure is recorded and the next feed is polled.
        let batch = match f.fetch(&from, n).await {
            Ok(b) => b,
            Err(e) => {
                failed(app, "bank-feeds", format!("{}: {e}", f.id()));
                let _ = app.store.bank_feed_failed(f.id(), &e.to_string(), n).await;
                continue;
            }
        };
        // Credits that name a checkout pay it; short, foreign and unknown ones are only reported.
        let Matched { paid, short, unknown } = match match_credits(app, &batch.credits).await {
            Ok(m) => m,
            Err(e) => {
                failed(app, "bank-feeds", e);
                continue;
            }
        };
        // A poll that found nothing for a checkout leaves no audit entry.
        if !paid.is_empty() || !short.is_empty() {
            let _ = app
                .store
                .audit(
                    &format!("worker:bank-feed:{}", f.id()),
                    "bank-feed-credits",
                    "bank-transfer",
                    &serde_json::json!({ "credits": batch.credits.len(), "paid": paid, "short": short, "unknown": unknown.len() }),
                )
                .await;
        }
        if let Err(e) =
            app.store.save_bank_feed(f.id(), batch.cursor.as_deref(), &batch.state, batch.credits.len() as i64, n).await
        {
            failed(app, "bank-feeds", e);
        }
    }
}

/// Whether a DNS-over-HTTPS answer (`application/dns-json`) holds the TXT value.
pub fn txt_holds(answer: &Value, token: &str) -> bool {
    // Type 16 is a TXT record; its value comes in quotes.
    answer["Answer"].as_array().is_some_and(|a| {
        a.iter()
            .filter(|r| r["type"].as_u64() == Some(16))
            .any(|r| r["data"].as_str().is_some_and(|d| d.trim_matches('"') == token))
    })
}

/// Check the custom domains that are pending or last checked more than a day ago: the TXT record names the account's token.
pub async fn check_domains(app: &Shared, http: &reqwest::Client) {
    // The lookup goes through a public DNS-over-HTTPS resolver, so the service needs no resolver of its own and sends only the host name.
    // Custom domains switched off: nothing to check.
    if app.config.custom_hostname_cap == 0 {
        return;
    }
    let n = now();
    // At most 50 domains a pass.
    let due = match app.store.domains_due(n - Duration::hours(24), 50).await {
        Ok(d) => d,
        Err(e) => return failed(app, "domains", e),
    };
    for d in due {
        // The record is on a fixed label under the domain.
        let name = format!("{DOMAIN_TXT_LABEL}.{}", d.hostname);
        let Ok(mut url) = url::Url::parse("https://cloudflare-dns.com/dns-query") else { return };
        url.query_pairs_mut().append_pair("name", &name).append_pair("type", "TXT");
        let answer = match http.get(url).header("accept", "application/dns-json").send().await {
            Ok(r) => link_in_bio_billing::read_limited(r, DOH_MAX_BYTES)
                .await
                .ok()
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok()),
            Err(_) => None,
        };
        let Some(answer) = answer else { continue };
        // Verified when the token is there; a verified domain that loses it fails; a pending one stays pending.
        let status = if txt_holds(&answer, &d.token) {
            "verified"
        } else if d.status == "verified" {
            "failed"
        } else {
            "pending"
        };
        if let Err(e) = app.store.set_domain_status(&d.hostname, status, n).await {
            failed(app, "domains", e);
        }
        // A change of state makes this process forget the host's page.
        if status != d.status {
            app.pages.forget(&d.hostname).await;
        }
    }
}

/// Fetch the last seven days of ThreatFox indicators and replace the stored set; an empty answer leaves the old set.
pub async fn sync_threatfox(app: &Shared, http: &reqwest::Client) {
    // No key means no ThreatFox sync.
    let Some(file) = &app.config.threatfox_key_file else { return };
    let Ok(key) = std::fs::read_to_string(file) else { return failed(app, "threatfox", "cannot read the key file") };
    match link_in_bio_safety::fetch_threatfox(http, "https://threatfox-api.abuse.ch/api/v1/", key.trim(), 7).await {
        Ok(rows) if !rows.is_empty() => {
            if let Err(e) = app.store.replace_iocs(&rows).await {
                failed(app, "threatfox", e);
            }
        }
        Ok(_) => {}
        Err(e) => failed(app, "threatfox", e),
    }
}

/// The daily clean-up: old page versions, unused pictures and screens, and expired or old rows.
pub async fn prune(app: &Shared) {
    let n = now();
    // Each clean-up is attempted; a failure of one does not stop the others.
    for r in [
        app.store.prune_versions(KEEP_VERSIONS).await,
        app.store.prune_assets().await,
        app.store.prune_screens().await,
        app.store.prune(n, AUDIT_KEEP, CASES_KEEP).await,
    ] {
        if let Err(e) = r {
            failed(app, "prune", e);
        }
    }
}

/// One pass of every duty that is due.
pub async fn tick(app: &Shared, http: &reqwest::Client, s: &mut Schedule, feeds: &[Box<dyn BankFeed>]) {
    // The duties that run every pass.
    lift_suspensions(app).await;
    update_web_risk(app, s).await;
    rescreen(app, 100).await;
    reconcile(app).await;
    // The bank feeds on their own interval.
    if !feeds.is_empty() && due(&mut s.feeds, StdDuration::from_secs(app.config.bank_feed_poll_secs)) {
        poll_bank_feeds(app, feeds).await;
    }
    if due(&mut s.hourly, StdDuration::from_secs(3600)) {
        check_domains(app, http).await;
    }
    if due(&mut s.six_hourly, StdDuration::from_secs(6 * 3600)) {
        sync_threatfox(app, http).await;
    }
    if due(&mut s.daily, StdDuration::from_secs(24 * 3600)) {
        prune(app).await;
    }
}

/// Runs until `stop` resolves, holding the single-writer lock. `feeds` are the bank feeds ([`bank_feeds`]).
pub async fn run(app: Shared, feeds: Vec<Box<dyn BankFeed>>, stop: impl std::future::Future<Output = ()>) {
    // The lock is a database advisory lock, so only one worker runs the duties even if several start.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let http = reqwest::Client::builder()
        .user_agent(concat!("link-in-bio/", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::none())
        .timeout(StdDuration::from_secs(10))
        .build()
        .unwrap_or_default();
    // The stop signal is polled from several places.
    tokio::pin!(stop);
    // Wait for the single-writer lock, trying again every 15 seconds.
    let _lock = loop {
        match app.store.try_worker_lock().await {
            Ok(Some(c)) => break c,
            Ok(None) => tracing::info!("another worker holds the lock; waiting"),
            Err(e) => tracing::warn!(error = %e, "cannot take the lock yet"),
        }
        tokio::select! {
            _ = &mut stop => return,
            _ = tokio::time::sleep(StdDuration::from_secs(15)) => {}
        }
    };
    tracing::info!("worker running");
    let mut schedule = Schedule::default();
    loop {
        // A pass every minute.
        tick(&app, &http, &mut schedule, &feeds).await;
        tokio::select! {
            _ = &mut stop => return,
            _ = tokio::time::sleep(StdDuration::from_secs(60)) => {}
        }
    }
}

/// Unit tests for the worker's helpers.
#[cfg(test)]
mod tests {
    use serde_json::json;

    /// A TXT answer that holds the token verifies; another token or an error answer does not.
    #[test]
    fn txt_records() {
        let a = json!({"Status": 0, "Answer": [{"name": "_link-in-bio.example.org", "type": 16, "data": "\"abc\""}]});
        assert!(super::txt_holds(&a, "abc"));
        assert!(!super::txt_holds(&a, "abd"));
        assert!(!super::txt_holds(&json!({"Status": 3}), "abc"));
    }
}
