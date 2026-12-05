//! The hosted service's configuration, from the environment (a ConfigMap; secrets come as files). Every switch defaults
//! to its safest value and each one can only close the service further: nobody else can sign up, no third-party page
//! is served, no payment is taken, unless a switch says so.

// Ordered maps and sets, so the configuration prints and compares the same way every time.
use std::collections::{BTreeMap, BTreeSet};

// The site configuration is the static mode's, reused for every tenant page.
use crate::config::{SiteConfig, SiteConfigFile};

use super::access::AdminAuth;

/// Who may create an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SignupMode {
    /// Nobody can create an account (the operator's own accounts are made with the CLI).
    Closed,
    /// Only with an operator-issued invite code.
    Invite,
    /// Anyone (18+) can sign up; publishing needs a paid period.
    Open,
}

/// Why the configuration was refused. Each message names the setting, and never repeats a credential or an address.
#[derive(Debug, thiserror::Error)]
pub enum HostedConfigError {
    /// A required setting is not set.
    #[error("{0} is not set")]
    Missing(&'static str),
    /// A setting has a value that is not allowed: its name and what is wrong.
    #[error("{0}: {1}")]
    Invalid(&'static str, String),
}

/// Whether a process holds the key files its configuration names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keys {
    /// The app and the worker: every switched-on provider's and feed's key files are required and read.
    Read,
    /// The console and the page server: switches for display only; no key file is required, kept or read.
    DisplayOnly,
}

/// The whole configuration of the hosted service, read once at start-up.
#[derive(Debug, Clone)]
pub struct HostedConfig {
    /// Whether this process holds key files ([`Keys`]).
    pub keys: Keys,
    /// Web Risk screening is switched on (a key file is configured and the monthly cap is above 0), as shown in the
    /// console; only a process with `Keys::Read` holds the key.
    pub web_risk_on: bool,
    /// The domain tenant pages live under (`<handle>.<pages_domain>`), e.g. `meddleware.link`.
    pub pages_domain: String,
    /// The app host (the passkey RP ID), e.g. `app.meddleware.link`.
    pub app_host: String,
    /// The app's origin, `https://<app host>`, which every state-changing request must come from.
    pub app_origin: String,
    /// The product's name shown to people (`PRODUCT_NAME`; any Unicode, for example "µProfile").
    pub product_name: String,
    /// The product's name in text that must be ASCII (`PRODUCT_NAME_ASCII`; the signed wallet statements, which follow the CAIP-122 /
    /// EIP-4361 layout, and payment and bank-feed descriptions). It defaults to `product_name` when that is ASCII.
    pub product_name_ascii: String,
    /// Who may create an account.
    pub signup: SignupMode,
    /// Whether tenant pages are served (off: only the operator's own).
    pub third_party_pages: bool,
    /// Whether the ActivityPub actor is served.
    pub federation: bool,
    /// The version of the terms an account accepts; `unset` keeps sign-up closed.
    pub terms_version: String,
    /// The price of one month, in pence.
    pub price_pence: u32,
    /// Days after the paid period ends that a page stays online.
    pub grace_days: i64,
    /// The payment providers that are switched on (`manual` is always one).
    pub billing_providers: BTreeSet<String>,
    /// For each provider that sells as the operator, the countries it may sell to.
    pub billing_countries: BTreeMap<String, BTreeSet<String>>,
    /// Custom domains allowed in total (0 = custom domains off). Hard stop at 100.
    pub custom_hostname_cap: i64,
    /// The file holding the Web Risk key, if configured.
    pub web_risk_key_file: Option<String>,
    /// Which Web Risk API screens links ([`WebRiskMode`]).
    pub web_risk_mode: WebRiskMode,
    /// Web Risk calls a month over every process. Lookup: the free allowance of `uris.search` (at most 100 000).
    /// Update: `threatLists.computeDiff` and `hashes.search` together.
    pub web_risk_monthly_cap: i64,
    /// Lookup only: `uris.search` calls a month beyond the free allowance ($0.50 per 1 000), a hard stop; 0 by default.
    pub web_risk_paid_monthly_calls: i64,
    /// `hashes.search` calls a month (the billed call: $50 per 1 000, no free tier); 0 means none, so a local prefix
    /// match is hidden until an operator reviews it.
    pub web_risk_confirm_monthly_cap: i64,
    /// The most prefixes kept per Web Risk list (`constraints.maxDatabaseEntries`).
    pub web_risk_max_entries: u32,
    /// How much one account may change its page ([`AccountLimits`]).
    pub account_limits: AccountLimits,
    /// The file holding the ThreatFox key, if configured.
    pub threatfox_key_file: Option<String>,
    /// The Sui network the app's wallet uses.
    pub sui_network: String,
    /// The Sui full node (gRPC-web) the app's wallet uses for `sui_network`: `SUI_RPC_URL`, a bare https origin, by default the
    /// public full node of testnet or mainnet; none for other networks. The UI's CSP allows the same origin (`CSP_CONNECT_SRC_EXTRA`).
    pub sui_rpc_url: Option<String>,
    /// Bytes of pictures one account may store.
    pub asset_quota_bytes: i64,
    /// The page-site template (footer, contact, security policy) every tenant page uses.
    pub site: SiteConfigFile,
    /// Who runs the service (the template's `footer.operator`, checked at start-up), for `/api/v1/instance`.
    pub operator: Option<link_in_bio_core::notice::Operator>,
    /// Chain Payments settings, when switched on.
    pub chain_payments: Option<ChainPaymentsEnv>,
    /// Square settings, when switched on.
    pub square: Option<SquareEnv>,
    /// GoCardless settings, when switched on.
    pub gocardless: Option<GoCardlessEnv>,
    /// Paddle settings, when switched on.
    pub paddle: Option<PaddleEnv>,
    /// Bank transfer settings, when switched on.
    pub bank_transfer: Option<BankTransferEnv>,
    /// Open Payments settings, when switched on.
    pub open_payments: Option<OpenPaymentsEnv>,
    /// The receiving banks' APIs the worker polls for bank-transfer credits (`BANK_FEEDS`); none by default.
    pub bank_feeds: Vec<BankFeedEnv>,
    /// Seconds between polls of the bank feeds.
    pub bank_feed_poll_secs: u64,
    /// The operator console's sign-in settings, when configured.
    pub access: Option<AccessEnv>,
    /// Which sign-in paths the console accepts (`ADMIN_AUTH`: `access` by default, `both`, `oidc`).
    pub admin_auth: AdminAuth,
    /// The OpenID Connect sign-in settings, present when `ADMIN_AUTH` is `both` or `oidc`.
    pub oidc: Option<OidcEnv>,
}

/// Which Web Risk API screens links. Never both in one Google project: once a project calls `threatLists.computeDiff`,
/// its `uris.search` calls are priced as `hashes.search` ($50 per 1 000) for the month.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum WebRiskMode {
    /// `uris.search` for each new link and weekly for links on published pages, within the free allowance (and any
    /// paid calls). The default.
    Lookup,
    /// Local hash-prefix lists (`threatLists.computeDiff`, free) checked daily; `hashes.search` only to confirm a match.
    Update,
}

/// How much one account may change its page, from a preset (`ACCOUNT_LIMITS=standard|generous`) with each value
/// overridable on its own; 0 means no limit. Removing or hiding links and unpublishing are never limited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountLimits {
    /// The preset the values started from.
    pub preset: LimitsPreset,
    /// Changes an hour (`CHANGES_PER_ACCOUNT_HOUR`): publishes and picture uploads, counted together.
    pub changes_per_hour: i64,
    /// Links a published page did not have before, a day (`NEW_LINKS_PER_ACCOUNT_DAY`).
    pub new_links_per_day: i64,
}

/// The named sets of account limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LimitsPreset {
    /// 30 changes an hour and 120 new links a day.
    Standard,
    /// Ten times the standard limits.
    Generous,
}

impl LimitsPreset {
    /// `(changes an hour, new links a day)`: standard is 30 and 120 (two full pages), generous ten times that.
    pub fn values(self) -> (i64, i64) {
        match self {
            LimitsPreset::Standard => (30, 120),
            LimitsPreset::Generous => (300, 1200),
        }
    }
}

/// Provider credentials are files (mounted from Secrets); the API bases default to each provider's sandbox.
#[derive(Debug, Clone)]
pub struct SquareEnv {
    /// The API's base address (the sandbox by default).
    pub api_base: String,
    /// The file holding the access token.
    pub access_token_file: String,
    /// The Square location payments are made at.
    pub location_id: String,
    /// The file holding the webhook signature key.
    pub signature_key_file: String,
    /// The fixed fee in pence.
    pub fixed_pence: u32,
    /// The percentage fee in basis points.
    pub percent_bps: u32,
}

/// GoCardless's settings.
#[derive(Debug, Clone)]
pub struct GoCardlessEnv {
    /// The API's base address (the sandbox by default).
    pub api_base: String,
    /// The file holding the access token.
    pub access_token_file: String,
    /// The file holding the webhook secret.
    pub webhook_secret_file: String,
    /// The fixed fee in pence.
    pub fixed_pence: u32,
    /// The percentage fee in basis points.
    pub percent_bps: u32,
}

/// Paddle's settings.
#[derive(Debug, Clone)]
pub struct PaddleEnv {
    /// The API's base address (the sandbox by default).
    pub api_base: String,
    /// The file holding the API key.
    pub api_key_file: String,
    /// The file holding the webhook secret.
    pub webhook_secret_file: String,
    /// The catalog price of one month.
    pub price_id: String,
    /// The fixed fee in pence.
    pub fixed_pence: u32,
    /// The percentage fee in basis points.
    pub percent_bps: u32,
}

/// Bank transfer settings.
#[derive(Debug, Clone)]
pub struct BankTransferEnv {
    /// The name payments are made out to.
    pub payee: String,
    /// SEPA or Faster Payments, with the account details.
    pub scheme: link_in_bio_billing::bank_transfer::Scheme,
    /// What sending one refund by bank transfer costs the operator, in pence (`BANK_TRANSFER_REFUND_FEE_PENCE`).
    pub refund_fee_pence: u32,
}

/// One bank feed's settings (keys and tokens are files; the API bases default to each bank's sandbox).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BankFeedEnv {
    /// The Wise feed: its address, API version, token file, profile and optional SCA key file.
    Wise {
        /// The Wise API base address.
        api_base: String,
        /// The Wise API version path segment.
        api_version: String,
        /// The file holding the Wise API token.
        token_file: String,
        /// The Wise profile whose balances are read.
        profile_id: u64,
        /// The file holding the optional strong-customer-authentication signing key.
        sca_key_file: Option<String>,
    },
    /// The bunq feed: its address, API key file, key file and permitted addresses.
    Bunq {
        /// The bunq API base address.
        api_base: String,
        /// The file holding the bunq API key.
        api_key_file: String,
        /// The file holding the installation's signing key.
        key_file: String,
        /// The addresses the API key is permitted to be used from.
        permitted_ips: Vec<String>,
    },
    /// The Revolut Business feed: its address, client, issuer, key file and refresh-token file.
    Revolut {
        /// The Revolut Business API base address.
        api_base: String,
        /// The OAuth client identifier.
        client_id: String,
        /// The issuer named in the client assertion.
        issuer: String,
        /// The file holding the client-assertion signing key.
        key_file: String,
        /// The file holding the refresh token.
        refresh_token_file: String,
    },
}

/// Open Payments: the operator's wallet address (the payee and the client), the client key's id at the wallet provider
/// and its file, and the wallet's asset.
#[derive(Debug, Clone)]
pub struct OpenPaymentsEnv {
    /// The operator's wallet address.
    pub wallet_address: String,
    /// The key id the wallet provider lists for the client key.
    pub key_id: String,
    /// The file holding the client's private key.
    pub key_file: String,
    /// The wallet's asset code.
    pub asset_code: String,
    /// The asset's decimals.
    pub asset_scale: u8,
    /// The price of a month in the asset's smallest unit, required unless the asset is pounds.
    pub minor_per_month: Option<u64>,
    /// What sending one refund from the operator's wallet costs, in pence (`OPEN_PAYMENTS_REFUND_FEE_PENCE`).
    pub refund_fee_pence: u32,
}

/// Chain Payments settings.
#[derive(Debug, Clone)]
pub struct ChainPaymentsEnv {
    /// The merchant API, inside the cluster.
    pub merchant_api: String,
    /// The public session API, as this process reaches it.
    pub public_api: String,
    /// The origin the buyer's browser calls.
    pub checkout_origin: String,
    /// The file holding the merchant API key.
    pub api_key_file: String,
    /// The methods to offer, as id and label.
    pub methods: Vec<(String, String)>,
    /// The webhook public key, if set.
    pub webhook_key: Option<String>,
}

/// The operator console's sign-in settings.
#[derive(Debug, Clone)]
pub struct AccessEnv {
    /// The Access team domain, an https address, which is both the token issuer and where its keys come from.
    pub team_domain: String,
    /// The audience tag the tokens must carry.
    pub audience: String,
    /// Keto's read address, for the role check.
    pub keto_read_url: String,
    /// The console's origin.
    pub admin_origin: String,
}

/// The console's sign-in through the platform's OpenID Connect provider (docs/auth/CONSOLE_SIGNIN.md in the platform workspace). The two secrets are files, never variables.
#[derive(Debug, Clone)]
pub struct OidcEnv {
    /// The provider's issuer URL, exactly as its discovery document names it.
    pub issuer: String,
    /// This console's client id at the provider.
    pub client_id: String,
    /// The file the client secret is mounted as.
    pub client_secret_file: String,
    /// The in-cluster base URL that replaces the issuer's public origin for the console's own calls.
    pub internal_base: Option<String>,
    /// The policy decision point's store URL.
    pub authz_url: String,
    /// The file holding the decision point's pre-shared key, if any.
    pub authz_key_file: Option<String>,
    /// The resource id of this console in the policy model (`console:<resource>`).
    pub resource: String,
    /// The console's own origin.
    pub admin_origin: String,
    /// Where the provider sends the browser after sign-out, as a path on the console's origin (`/admin/` by default); while Cloudflare Access is in front it is Access's own logout address, so the Access session ends too.
    pub post_logout_path: String,
    /// How long a session may sit unused, in seconds.
    pub idle_secs: u64,
    /// How long a session may live, in seconds.
    pub absolute_secs: u64,
    /// Development and tests only: accept `http` for the issuer and the origin.
    pub allow_insecure: bool,
}

/// A host name, lower-cased and checked; the error names the setting, not the value.
fn host(var: &'static str, v: &str) -> Result<String, HostedConfigError> {
    // A host name: at least two labels of letters, digits and hyphens, each up to 63 characters.
    let h = v.trim().trim_end_matches('.').to_ascii_lowercase();
    let ok = !h.is_empty()
        && h.len() <= 253
        && h.split('.').count() >= 2
        && h.split('.')
            .all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
    if ok { Ok(h) } else { Err(HostedConfigError::Invalid(var, "not a host name".into())) }
}

/// The public full node of a network the wallet adapter knows (gRPC-web, port 443).
fn public_full_node(network: &str) -> Option<&'static str> {
    match network {
        "testnet" => Some("https://fullnode.testnet.sui.io:443"),
        "mainnet" => Some("https://fullnode.mainnet.sui.io:443"),
        _ => None,
    }
}

/// `SUI_RPC_URL`: a bare https origin (`https://host` or `https://host:port`), the same value the UI's CSP takes, so no path, query,
/// credentials or anything that could add to a policy. Only testnet and mainnet take one (the wallet's override is for those).
fn sui_rpc_url(network: &str, v: Option<String>) -> Result<Option<String>, HostedConfigError> {
    // Unset means the network's public full node.
    let Some(v) = v.map(|v| v.trim().to_string()).filter(|v| !v.is_empty()) else {
        return Ok(public_full_node(network).map(str::to_string));
    };
    if public_full_node(network).is_none() {
        return Err(HostedConfigError::Invalid(
            "SUI_RPC_URL",
            format!("only testnet and mainnet take a full node (SUI_NETWORK is {network})"),
        ));
    }
    let bad =
        || HostedConfigError::Invalid("SUI_RPC_URL", "a bare https origin (https://host or https://host:port)".into());
    // Only a bare https origin: no path, query or credentials.
    let rest = v.strip_prefix("https://").ok_or_else(bad)?;
    let (h, port) = match rest.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    if let Some(p) = port
        && (p.is_empty()
            || p.len() > 5
            || !p.bytes().all(|b| b.is_ascii_digit())
            || !(1..=65535).contains(&p.parse::<u32>().unwrap_or(0)))
    {
        return Err(bad());
    }
    let h = host("SUI_RPC_URL", h).map_err(|_| bad())?;
    Ok(Some(match port {
        Some(p) => format!("https://{h}:{p}"),
        None => format!("https://{h}"),
    }))
}

/// A comma-separated list of two-letter country codes, upper-cased; anything else is dropped.
fn countries(v: &str) -> BTreeSet<String> {
    v.split(',')
        .map(|c| c.trim().to_ascii_uppercase())
        // Only two-letter country codes are kept.
        .filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()))
        .collect()
}

/// A switch: on or off (also true/false and 1/0), with a default.
fn on(get: &impl Fn(&str) -> Option<String>, var: &str, default: bool) -> Result<bool, HostedConfigError> {
    match get(var).as_deref().map(str::trim) {
        None | Some("") => Ok(default),
        // Both words and digits are accepted for a switch; anything else is an error.
        Some("on" | "true" | "1") => Ok(true),
        Some("off" | "false" | "0") => Ok(false),
        Some(_) => Err(HostedConfigError::Invalid("switch", format!("{var} must be on or off"))),
    }
}

/// A number within bounds, with a default; an out-of-range value is an error that names the setting.
fn number<T: std::str::FromStr + PartialOrd>(
    get: &impl Fn(&str) -> Option<String>,
    var: &'static str,
    default: T,
    min: T,
    max: T,
) -> Result<T, HostedConfigError> {
    match get(var) {
        None => Ok(default),
        Some(v) => match v.trim().parse::<T>() {
            Ok(n) if n >= min && n <= max => Ok(n),
            _ => Err(HostedConfigError::Invalid(var, "out of range".into())),
        },
    }
}

impl HostedConfig {
    /// The configuration of a process that holds key files (`Keys::Read`), read through `get`, which is the environment in production and a map in tests.
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Result<Self, HostedConfigError> {
        Self::from_env_with(get, Keys::Read)
    }

    /// The configuration of a process that holds key files (`Keys::Read`: the app and the worker) or holds none
    /// (`Keys::DisplayOnly`: the console and the page server). Without keys, the switches still parse and show (which
    /// providers and feeds are on, whether Web Risk is), but no `*_FILE` setting is required or kept, so nothing reads
    /// one.
    pub fn from_env_with(get: impl Fn(&str) -> Option<String>, keys: Keys) -> Result<Self, HostedConfigError> {
        // A process without keys still parses every switch, but requires and keeps no key file.
        let display_only = keys == Keys::DisplayOnly;
        // A required key file: its path, or nothing for a process that holds no keys.
        let key = |v: &'static str| -> Result<String, HostedConfigError> {
            if display_only {
                Ok(String::new())
            } else {
                get(v).filter(|x| !x.trim().is_empty()).ok_or(HostedConfigError::Missing(v))
            }
        };
        // An optional key file, with the same rule.
        let key_opt = |v: &'static str| -> Option<String> {
            if display_only { None } else { get(v).filter(|x| !x.trim().is_empty()) }
        };
        // Whether Web Risk is on is shown even to a process that does not hold the key.
        let web_risk_set = get("WEB_RISK_KEY_FILE").is_some_and(|v| !v.trim().is_empty());
        let pages_domain =
            host("PAGES_DOMAIN", &get("PAGES_DOMAIN").ok_or(HostedConfigError::Missing("PAGES_DOMAIN"))?)?;
        // The app host is the passkey relying-party id and the app's origin.
        let app_host = host("APP_HOST", &get("APP_HOST").ok_or(HostedConfigError::Missing("APP_HOST"))?)?;
        // Sign-up is closed unless a setting opens it.
        let signup = match get("SIGNUP_MODE").as_deref().map(str::trim) {
            None | Some("") | Some("closed") => SignupMode::Closed,
            Some("invite") => SignupMode::Invite,
            Some("open") => SignupMode::Open,
            Some(o) => {
                return Err(HostedConfigError::Invalid("SIGNUP_MODE", format!("{o} is not closed, invite or open")));
            }
        };
        let mut billing_providers: BTreeSet<String> = get("BILLING_PROVIDERS")
            .unwrap_or_else(|| "manual".into())
            .split(',')
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect();
        // The manual provider is always on: it is how the operator grants months.
        billing_providers.insert("manual".into());
        // Only the built-in providers are accepted, so a typo cannot silently turn nothing on.
        for p in &billing_providers {
            if !["manual", "chain-payments", "square", "gocardless", "paddle", "bank-transfer", "open-payments"]
                .contains(&p.as_str())
            {
                return Err(HostedConfigError::Invalid("BILLING_PROVIDERS", format!("{p} is not a built-in provider")));
            }
        }
        let mut billing_countries = BTreeMap::new();
        for p in &billing_providers {
            // Each provider's own list of countries, such as `SQUARE_COUNTRIES`.
            let var = format!("{}_COUNTRIES", p.to_ascii_uppercase().replace('-', "_"));
            if let Some(v) = get(&var) {
                billing_countries.insert(p.clone(), countries(&v));
            }
        }
        // Chain Payments needs its methods, its origin and its API addresses.
        let chain_payments = if billing_providers.contains("chain-payments") {
            // A required value of this provider.
            let need = |v: &'static str| get(v).ok_or(HostedConfigError::Missing(v));
            let methods: Vec<(String, String)> = need("CHAIN_PAYMENTS_METHODS")?
                .split(',')
                .filter_map(|m| m.split_once('=').map(|(id, label)| (id.trim().to_string(), label.trim().to_string())))
                .filter(|(id, label)| !id.is_empty() && !label.is_empty())
                .collect();
            if methods.is_empty() {
                return Err(HostedConfigError::Invalid(
                    "CHAIN_PAYMENTS_METHODS",
                    "id=label pairs, comma separated".into(),
                ));
            }
            let checkout_origin = need("CHAIN_PAYMENTS_ORIGIN")?;
            // The buyer's browser calls this origin, so it must be https.
            if !checkout_origin.starts_with("https://") {
                return Err(HostedConfigError::Invalid("CHAIN_PAYMENTS_ORIGIN", "must be https".into()));
            }
            Some(ChainPaymentsEnv {
                merchant_api: need("CHAIN_PAYMENTS_MERCHANT_API")?,
                public_api: need("CHAIN_PAYMENTS_PUBLIC_API")?,
                checkout_origin,
                api_key_file: key("CHAIN_PAYMENTS_KEY_FILE")?,
                methods,
                webhook_key: get("CHAIN_PAYMENTS_WEBHOOK_KEY").filter(|k| !k.trim().is_empty()),
            })
        } else {
            None
        };
        // A required value, which may not be blank.
        let need = |v: &'static str| get(v).filter(|x| !x.trim().is_empty()).ok_or(HostedConfigError::Missing(v));
        // An API base address defaults to the provider's sandbox and must be https (or the loopback address of a test).
        let base = |v: &'static str, sandbox: &str| -> Result<String, HostedConfigError> {
            let b = get(v).unwrap_or_else(|| sandbox.to_string());
            if b.starts_with("https://") || b.starts_with("http://127.0.0.1:") {
                Ok(b)
            } else {
                Err(HostedConfigError::Invalid(v, "must be https".into()))
            }
        };
        // Each provider's settings exist only when it is switched on.
        let square = if billing_providers.contains("square") {
            Some(SquareEnv {
                api_base: base("SQUARE_API_BASE", "https://connect.squareupsandbox.com")?,
                access_token_file: key("SQUARE_ACCESS_TOKEN_FILE")?,
                location_id: need("SQUARE_LOCATION_ID")?,
                signature_key_file: key("SQUARE_SIGNATURE_KEY_FILE")?,
                fixed_pence: number(&get, "SQUARE_FIXED_PENCE", 25u32, 0, 1000)?,
                percent_bps: number(&get, "SQUARE_PERCENT_BPS", 140u32, 0, 2000)?,
            })
        } else {
            None
        };
        // GoCardless: sandbox by default, fees overridable.
        let gocardless = if billing_providers.contains("gocardless") {
            Some(GoCardlessEnv {
                api_base: base("GOCARDLESS_API_BASE", "https://api-sandbox.gocardless.com")?,
                access_token_file: key("GOCARDLESS_ACCESS_TOKEN_FILE")?,
                webhook_secret_file: key("GOCARDLESS_WEBHOOK_SECRET_FILE")?,
                fixed_pence: number(&get, "GOCARDLESS_FIXED_PENCE", 20u32, 0, 1000)?,
                percent_bps: number(&get, "GOCARDLESS_PERCENT_BPS", 100u32, 0, 2000)?,
            })
        } else {
            None
        };
        // Paddle: sandbox by default, its price id required.
        let paddle = if billing_providers.contains("paddle") {
            Some(PaddleEnv {
                api_base: base("PADDLE_API_BASE", "https://sandbox-api.paddle.com")?,
                api_key_file: key("PADDLE_API_KEY_FILE")?,
                webhook_secret_file: key("PADDLE_WEBHOOK_SECRET_FILE")?,
                price_id: need("PADDLE_PRICE_ID")?,
                fixed_pence: number(&get, "PADDLE_FIXED_PENCE", 40u32, 0, 1000)?,
                percent_bps: number(&get, "PADDLE_PERCENT_BPS", 500u32, 0, 2000)?,
            })
        } else {
            None
        };
        // Bank transfer: the scheme and the account.
        let bank_transfer = if billing_providers.contains("bank-transfer") {
            use link_in_bio_billing::bank_transfer::Scheme;
            // The scheme decides which account details are required.
            let scheme = match need("BANK_TRANSFER_SCHEME")?.as_str() {
                "sepa" => Scheme::Sepa {
                    iban: need("BANK_TRANSFER_IBAN")?,
                    bic: get("BANK_TRANSFER_BIC").filter(|b| !b.is_empty()),
                    eur_cents_per_month: number(&get, "BANK_TRANSFER_EUR_CENTS_PER_MONTH", 0u64, 1, 100_000)?,
                },
                "faster-payments" => Scheme::FasterPayments {
                    sort_code: need("BANK_TRANSFER_SORT_CODE")?,
                    account_number: need("BANK_TRANSFER_ACCOUNT_NUMBER")?,
                },
                o => {
                    return Err(HostedConfigError::Invalid(
                        "BANK_TRANSFER_SCHEME",
                        format!("{o} is not sepa or faster-payments"),
                    ));
                }
            };
            Some(BankTransferEnv {
                payee: need("BANK_TRANSFER_PAYEE")?,
                scheme,
                refund_fee_pence: number(&get, "BANK_TRANSFER_REFUND_FEE_PENCE", 0u32, 0, 10_000)?,
            })
        } else {
            None
        };
        // Open Payments: the wallet address and key.
        let open_payments = if billing_providers.contains("open-payments") {
            let wallet_address = need("OPEN_PAYMENTS_WALLET_ADDRESS")?;
            // The wallet address must be https (or a loopback test address).
            if !(wallet_address.starts_with("https://") || wallet_address.starts_with("http://127.0.0.1:")) {
                return Err(HostedConfigError::Invalid("OPEN_PAYMENTS_WALLET_ADDRESS", "must be https".into()));
            }
            let minor_per_month = match get("OPEN_PAYMENTS_MINOR_PER_MONTH") {
                Some(_) => Some(number(&get, "OPEN_PAYMENTS_MINOR_PER_MONTH", 0u64, 1, 1_000_000_000_000)?),
                None => None,
            };
            Some(OpenPaymentsEnv {
                wallet_address,
                key_id: need("OPEN_PAYMENTS_KEY_ID")?,
                key_file: key("OPEN_PAYMENTS_KEY_FILE")?,
                asset_code: get("OPEN_PAYMENTS_ASSET_CODE").unwrap_or_else(|| "GBP".into()).trim().to_string(),
                asset_scale: number(&get, "OPEN_PAYMENTS_ASSET_SCALE", 2u8, 0, 18)?,
                minor_per_month,
                refund_fee_pence: number(&get, "OPEN_PAYMENTS_REFUND_FEE_PENCE", 0u32, 0, 10_000)?,
            })
        } else {
            None
        };
        // The feeds the worker will poll.
        let mut bank_feeds = Vec::new();
        let feeds: BTreeSet<String> = get("BANK_FEEDS")
            .unwrap_or_default()
            .split(',')
            .map(|f| f.trim().to_string())
            .filter(|f| !f.is_empty())
            .collect();
        // Bank feeds only reconcile bank transfers, so they need that provider on.
        if !feeds.is_empty() && bank_transfer.is_none() {
            return Err(HostedConfigError::Invalid(
                "BANK_FEEDS",
                "bank feeds reconcile bank transfers: add bank-transfer to BILLING_PROVIDERS".into(),
            ));
        }
        // Each named feed needs its own settings.
        for f in &feeds {
            bank_feeds.push(match f.as_str() {
                "wise" => BankFeedEnv::Wise {
                    api_base: base("WISE_API_BASE", link_in_bio_billing::bank_feed::wise::SANDBOX)?,
                    api_version: get("WISE_API_VERSION")
                        .filter(|v| !v.trim().is_empty())
                        .unwrap_or_else(|| link_in_bio_billing::bank_feed::wise::VERSION.into()),
                    token_file: key("WISE_TOKEN_FILE")?,
                    profile_id: number(&get, "WISE_PROFILE_ID", 0u64, 1, u64::MAX)?,
                    sca_key_file: key_opt("WISE_SCA_KEY_FILE"),
                },
                "bunq" => BankFeedEnv::Bunq {
                    api_base: base("BUNQ_API_BASE", link_in_bio_billing::bank_feed::bunq::SANDBOX)?,
                    api_key_file: key("BUNQ_API_KEY_FILE")?,
                    key_file: key("BUNQ_KEY_FILE")?,
                    permitted_ips: get("BUNQ_PERMITTED_IPS")
                        .unwrap_or_default()
                        .split(',')
                        .map(|i| i.trim().to_string())
                        .filter(|i| !i.is_empty())
                        .collect(),
                },
                "revolut" => BankFeedEnv::Revolut {
                    api_base: base("REVOLUT_API_BASE", link_in_bio_billing::bank_feed::revolut::SANDBOX)?,
                    client_id: need("REVOLUT_CLIENT_ID")?,
                    issuer: need("REVOLUT_ISSUER")?,
                    key_file: key("REVOLUT_KEY_FILE")?,
                    refresh_token_file: key("REVOLUT_REFRESH_TOKEN_FILE")?,
                },
                o => return Err(HostedConfigError::Invalid("BANK_FEEDS", format!("{o} is not wise, bunq or revolut"))),
            });
        }
        if bank_feeds.iter().any(|f| matches!(f, BankFeedEnv::Wise { profile_id: 0, .. })) {
            return Err(HostedConfigError::Missing("WISE_PROFILE_ID"));
        }
        // Between five minutes and a day, fifteen minutes by default.
        let bank_feed_poll_secs = number(&get, "BANK_FEED_POLL_SECS", 900u64, 300, 86_400)?;
        // Which sign-in paths the console accepts; `access` when unset, which is what ran before the migration.
        let admin_auth = match get("ADMIN_AUTH").as_deref().map(str::trim) {
            None | Some("") => AdminAuth::Access,
            Some(v) => AdminAuth::parse(v)
                .ok_or_else(|| HostedConfigError::Invalid("ADMIN_AUTH", "must be access, both or oidc".into()))?,
        };
        // The console's sign-in is configured only when both the team domain and the audience are set (and not read at all when only OpenID Connect is accepted).
        let access = match (get("ACCESS_TEAM_DOMAIN").filter(|_| admin_auth.accepts_access()), get("ACCESS_AUD")) {
            // The team domain is both the token issuer and where its signing keys are fetched: https only, or the keys
            // could be swapped on the way.
            // The identity keys come from this address, so it must be https.
            (Some(team), Some(_)) if !team.trim().starts_with("https://") => {
                return Err(HostedConfigError::Invalid("ACCESS_TEAM_DOMAIN", "must be https".into()));
            }
            (Some(team), Some(aud)) if !aud.trim().is_empty() => Some(AccessEnv {
                team_domain: team.trim().trim_end_matches('/').to_string(),
                audience: aud.trim().to_string(),
                keto_read_url: get("KETO_READ_URL").ok_or(HostedConfigError::Missing("KETO_READ_URL"))?,
                admin_origin: get("ADMIN_ORIGIN").ok_or(HostedConfigError::Missing("ADMIN_ORIGIN"))?,
            }),
            _ => None,
        };
        // The OpenID Connect sign-in: required when a mode accepts it, and then the https issuer and origin, unless this is a local test.
        let oidc = if admin_auth.accepts_session() {
            let allow_insecure = get("OIDC_ALLOW_INSECURE").is_some_and(|v| v == "1");
            let url = |var: &'static str| -> Result<String, HostedConfigError> {
                let v = get(var).filter(|x| !x.trim().is_empty()).ok_or(HostedConfigError::Missing(var))?;
                let v = v.trim().trim_end_matches('/').to_string();
                if v.starts_with("https://") || (allow_insecure && v.starts_with("http://")) {
                    Ok(v)
                } else {
                    Err(HostedConfigError::Invalid(var, "must be https".into()))
                }
            };
            let need =
                |var: &'static str| get(var).filter(|x| !x.trim().is_empty()).ok_or(HostedConfigError::Missing(var));
            Some(OidcEnv {
                issuer: url("OIDC_ISSUER")?,
                client_id: need("OIDC_CLIENT_ID")?,
                client_secret_file: need("OIDC_CLIENT_SECRET_FILE")?,
                internal_base: get("OIDC_INTERNAL_BASE").filter(|v| !v.trim().is_empty()),
                authz_url: need("AUTHZ_URL")?,
                authz_key_file: get("AUTHZ_KEY_FILE").filter(|v| !v.trim().is_empty()),
                resource: get("OIDC_RESOURCE").filter(|v| !v.trim().is_empty()).unwrap_or_else(|| "link-in-bio".into()),
                admin_origin: url("ADMIN_ORIGIN")?,
                post_logout_path: {
                    let p = get("OIDC_POST_LOGOUT_PATH")
                        .filter(|v| !v.trim().is_empty())
                        .unwrap_or_else(|| "/admin/".into());
                    // A same-site path only: one leading slash, no whitespace or control characters or backslash, bounded length.
                    if !p.starts_with('/')
                        || p.starts_with("//")
                        || p.len() > 512
                        || p.chars().any(|c| c.is_whitespace() || c.is_control() || c == '\\')
                    {
                        return Err(HostedConfigError::Invalid(
                            "OIDC_POST_LOGOUT_PATH",
                            "must be a path on this site".into(),
                        ));
                    }
                    p
                },
                idle_secs: number(&get, "SESSION_IDLE_SECS", 3600u64, 60, 604_800)?,
                absolute_secs: number(&get, "SESSION_ABSOLUTE_SECS", 43_200u64, 60, 604_800)?,
                allow_insecure,
            })
        } else {
            None
        };
        // The site template every tenant page uses, from a file, or a minimal one.
        let site: SiteConfigFile = match get("SITE_CONFIG") {
            Some(path) => {
                let bytes =
                    std::fs::read(&path).map_err(|e| HostedConfigError::Invalid("SITE_CONFIG", e.to_string()))?;
                serde_json::from_slice(&bytes).map_err(|e| HostedConfigError::Invalid("SITE_CONFIG", e.to_string()))?
            }
            None => serde_json::from_value(serde_json::json!({ "baseUrl": format!("https://{pages_domain}/") }))
                .map_err(|e| HostedConfigError::Invalid("SITE_CONFIG", e.to_string()))?,
        };
        // Who runs the service, checked now so a bad value stops start-up instead of every page.
        let operator = site
            .footer
            .operator
            .as_ref()
            .map(crate::config::operator)
            .transpose()
            .map_err(|e| HostedConfigError::Invalid("SITE_CONFIG", e.to_string()))?;
        // Lookup is the default; update is opt-in.
        let web_risk_mode = match get("WEB_RISK_MODE").as_deref().map(str::trim) {
            None | Some("") | Some("lookup") => WebRiskMode::Lookup,
            Some("update") => WebRiskMode::Update,
            Some(o) => return Err(HostedConfigError::Invalid("WEB_RISK_MODE", format!("{o} is not lookup or update"))),
        };
        // The free allowance with a margin, at most the hard stop.
        let web_risk_monthly_cap = number(&get, "WEB_RISK_MONTHLY_CAP", 90_000i64, 0, 100_000)?;
        let web_risk_paid_monthly_calls = number(&get, "WEB_RISK_PAID_MONTHLY_CALLS", 0i64, 0, 9_900_000)?;
        let web_risk_confirm_monthly_cap = number(&get, "WEB_RISK_CONFIRM_MONTHLY_CAP", 0i64, 0, 100_000)?;
        // Each mode's own budget only: a value meant for the other mode would not do what it says.
        // Each mode takes only its own budget, so a value meant for the other mode is an error, not a silent no-op.
        if web_risk_mode == WebRiskMode::Update && web_risk_paid_monthly_calls > 0 {
            return Err(HostedConfigError::Invalid(
                "WEB_RISK_PAID_MONTHLY_CALLS",
                "applies to WEB_RISK_MODE=lookup only (update mode bills hashes.search: WEB_RISK_CONFIRM_MONTHLY_CAP)"
                    .into(),
            ));
        }
        if web_risk_mode == WebRiskMode::Lookup && web_risk_confirm_monthly_cap > 0 {
            return Err(HostedConfigError::Invalid(
                "WEB_RISK_CONFIRM_MONTHLY_CAP",
                "applies to WEB_RISK_MODE=update only (lookup mode never calls hashes.search)".into(),
            ));
        }
        // Confirmations are counted in the call cap too, so they cannot exceed it.
        if web_risk_confirm_monthly_cap > web_risk_monthly_cap {
            return Err(HostedConfigError::Invalid(
                "WEB_RISK_CONFIRM_MONTHLY_CAP",
                "is part of WEB_RISK_MONTHLY_CAP, so at most that".into(),
            ));
        }
        let web_risk_max_entries = number(&get, "WEB_RISK_MAX_ENTRIES", 262_144u32, 1024, 1_048_576)?;
        // Web Risk accepts only powers of two for the list size.
        if !web_risk_max_entries.is_power_of_two() {
            return Err(HostedConfigError::Invalid(
                "WEB_RISK_MAX_ENTRIES",
                "a power of two from 1024 to 1048576".into(),
            ));
        }
        let preset = match get("ACCOUNT_LIMITS").as_deref().map(str::trim) {
            None | Some("") | Some("standard") => LimitsPreset::Standard,
            Some("generous") => LimitsPreset::Generous,
            Some(o) => {
                return Err(HostedConfigError::Invalid("ACCOUNT_LIMITS", format!("{o} is not standard or generous")));
            }
        };
        // The preset gives the defaults; each value can be overridden on its own.
        let (publishes, new_links) = preset.values();
        // The preset's values, each overridable.
        let account_limits = AccountLimits {
            preset,
            changes_per_hour: number(&get, "CHANGES_PER_ACCOUNT_HOUR", publishes, 0, 100_000)?,
            new_links_per_day: number(&get, "NEW_LINKS_PER_ACCOUNT_DAY", new_links, 0, 1_000_000)?,
        };
        // Off by default, and never more than 100.
        let custom_hostname_cap = number(&get, "CUSTOM_HOSTNAME_CAP", 0i64, 0, 100)?;
        // Testnet unless told otherwise.
        let sui_network = get("SUI_NETWORK").unwrap_or_else(|| "testnet".into());
        // The display name, and its ASCII form for signed and machine-read text: a non-ASCII name needs an explicit ASCII form.
        let product_name = get("PRODUCT_NAME").unwrap_or_else(|| "Link in Bio".into());
        let product_name_ascii = match get("PRODUCT_NAME_ASCII").map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
        {
            Some(a) if a.is_ascii() && !a.chars().any(|c| c.is_ascii_control()) => a,
            Some(_) => {
                return Err(HostedConfigError::Invalid("PRODUCT_NAME_ASCII", "must be printable ASCII".into()));
            }
            None if product_name.is_ascii() => product_name.clone(),
            None => {
                return Err(HostedConfigError::Invalid(
                    "PRODUCT_NAME_ASCII",
                    "PRODUCT_NAME is not ASCII, so its ASCII form must be given".into(),
                ));
            }
        };
        Ok(Self {
            keys,
            // Web Risk counts as on when a key is configured and the cap is above zero.
            web_risk_on: web_risk_set && web_risk_monthly_cap > 0,
            app_origin: format!("https://{app_host}"),
            product_name,
            product_name_ascii,
            signup,
            // Off by default: only the operator's pages are served.
            third_party_pages: on(&get, "THIRD_PARTY_PAGES", false)?,
            federation: on(&get, "FEDERATION", true)?,
            terms_version: get("TERMS_VERSION").unwrap_or_else(|| "unset".into()),
            price_pence: number(&get, "PRICE_PENCE", 300u32, 1, 100_000)?,
            grace_days: number(&get, "GRACE_DAYS", 7i64, 0, 60)?,
            billing_providers,
            billing_countries,
            custom_hostname_cap,
            web_risk_key_file: key_opt("WEB_RISK_KEY_FILE"),
            web_risk_mode,
            web_risk_monthly_cap,
            web_risk_paid_monthly_calls,
            web_risk_confirm_monthly_cap,
            web_risk_max_entries,
            account_limits,
            threatfox_key_file: key_opt("THREATFOX_KEY_FILE"),
            sui_rpc_url: sui_rpc_url(&sui_network, get("SUI_RPC_URL"))?,
            sui_network,
            // Half a mebibyte of pictures by default.
            asset_quota_bytes: number(&get, "ASSET_QUOTA_BYTES", 512 * 1024i64, 64 * 1024, 16 * 1024 * 1024)?,
            pages_domain,
            app_host,
            site,
            operator,
            chain_payments,
            square,
            gocardless,
            paddle,
            bank_transfer,
            open_payments,
            bank_feeds,
            bank_feed_poll_secs,
            access,
            admin_auth,
            oidc,
        })
    }

    /// A refusal to sign up is the default: an instance that has not chosen its terms cannot take accounts.
    pub fn signup_open_to_public(&self) -> bool {
        // Both a mode and chosen terms.
        self.signup != SignupMode::Closed && self.terms_version != "unset"
    }

    /// The page-site configuration of one tenant page.
    pub fn site_for(&self, handle: &str, host: &str) -> Result<SiteConfig, crate::config::ConfigError> {
        // The shared template, with this page's address, federation and report link.
        let mut f = self.site.clone();
        f.base_url = format!("https://{host}/");
        f.federation = self.federation && f.federation;
        f.footer.report_url = Some(format!("{}/report?page={handle}", self.app_origin));
        SiteConfig::from_file(f)
    }

    /// The handle a page host names (`<handle>.<pages_domain>`), if it is one.
    pub fn handle_of_host<'a>(&self, host: &'a str) -> Option<&'a str> {
        // One label under the pages domain is a handle; more labels are not.
        let h = host.strip_suffix(&self.pages_domain)?.strip_suffix('.')?;
        (!h.is_empty() && !h.contains('.')).then_some(h)
    }
}

/// Unit tests for the configuration.
#[cfg(test)]
mod tests {
    use super::*;

    /// A lookup over a fixed list of settings, for the tests.
    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string())
    }

    /// The console's post-logout path defaults to the console's own pages and accepts only a path on this site.
    #[test]
    fn the_post_logout_path_stays_on_this_site() {
        let base = [
            ("PAGES_DOMAIN", "example.link"),
            ("APP_HOST", "app.example.link"),
            ("ADMIN_AUTH", "oidc"),
            ("OIDC_ISSUER", "https://id.example/realms/x"),
            ("OIDC_CLIENT_ID", "c"),
            ("OIDC_CLIENT_SECRET_FILE", "/s"),
            ("AUTHZ_URL", "http://fga.example"),
            ("ADMIN_ORIGIN", "https://admin.example"),
        ];
        let with = |extra: &[(&'static str, &'static str)]| {
            let all: Vec<(&str, &str)> = base.iter().chain(extra.iter()).copied().collect();
            HostedConfig::from_env(move |k| all.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string()))
        };
        assert_eq!(with(&[]).unwrap().oidc.unwrap().post_logout_path, "/admin/");
        let access = "/cdn-cgi/access/logout?returnTo=https%3A%2F%2Fadmin.example%2F";
        assert_eq!(with(&[("OIDC_POST_LOGOUT_PATH", access)]).unwrap().oidc.unwrap().post_logout_path, access);
        for bad in ["admin", "//evil.example/", "https://evil.example/", "/a b", "/a\\b"] {
            assert!(with(&[("OIDC_POST_LOGOUT_PATH", bad)]).is_err(), "{bad}");
        }
    }

    /// With only the two required settings everything is closed: no sign-up, no third-party pages, only the manual provider, no custom domains, no feeds, no billed Web Risk calls and the standard limits; hosts resolve to handles only one label deep.
    #[test]
    fn defaults_are_closed() {
        let c =
            HostedConfig::from_env(env(&[("PAGES_DOMAIN", "example.link"), ("APP_HOST", "app.example.link")])).unwrap();
        assert_eq!(c.signup, SignupMode::Closed);
        assert!(!c.third_party_pages);
        assert_eq!(c.billing_providers, BTreeSet::from(["manual".to_string()]));
        assert_eq!(c.custom_hostname_cap, 0);
        assert!(c.bank_feeds.is_empty() && c.open_payments.is_none());
        assert_eq!(c.web_risk_confirm_monthly_cap, 0, "no billed Web Risk call unless asked for");
        assert_eq!((c.web_risk_mode, c.web_risk_paid_monthly_calls), (WebRiskMode::Lookup, 0));
        assert_eq!(
            c.account_limits,
            AccountLimits { preset: LimitsPreset::Standard, changes_per_hour: 30, new_links_per_day: 120 }
        );
        assert!(!c.signup_open_to_public());
        assert_eq!(c.handle_of_host("alice.example.link"), Some("alice"));
        assert_eq!(c.handle_of_host("a.b.example.link"), None);
        assert_eq!(c.handle_of_host("example.link"), None);
        assert_eq!(c.handle_of_host("evilexample.link"), None);
        let s = c.site_for("alice", "alice.example.link").unwrap();
        assert_eq!(s.base_url, "https://alice.example.link/");
        assert_eq!(s.footer.report_url.as_deref(), Some("https://app.example.link/report?page=alice"));
    }

    /// The full node is the network's public one unless set, and a set value must be a bare https origin; paths, queries, credentials, wildcards, policy injection and bad ports are refused.
    #[test]
    fn the_full_node_is_the_public_one_unless_set_and_only_a_bare_https_origin() {
        let base = [("PAGES_DOMAIN", "example.link"), ("APP_HOST", "app.example.link")];
        let with = |extra: &[(&'static str, &'static str)]| {
            let mut v: Vec<(&str, &str)> = base.to_vec();
            v.extend_from_slice(extra);
            HostedConfig::from_env(env(Box::leak(v.into_boxed_slice())))
        };
        assert_eq!(with(&[]).unwrap().sui_rpc_url.as_deref(), Some("https://fullnode.testnet.sui.io:443"));
        assert_eq!(
            with(&[("SUI_NETWORK", "mainnet")]).unwrap().sui_rpc_url.as_deref(),
            Some("https://fullnode.mainnet.sui.io:443")
        );
        assert_eq!(with(&[("SUI_NETWORK", "localnet")]).unwrap().sui_rpc_url, None);
        assert_eq!(
            with(&[("SUI_RPC_URL", " https://Sui.Example:8443 ")]).unwrap().sui_rpc_url.as_deref(),
            Some("https://sui.example:8443")
        );
        assert_eq!(
            with(&[("SUI_RPC_URL", "https://sui.example")]).unwrap().sui_rpc_url.as_deref(),
            Some("https://sui.example")
        );
        for bad in [
            "http://sui.example",
            "https://sui.example/grpc",
            "https://*.example",
            "https://sui.example;script-src *",
            "https://user@sui.example",
            "https://sui.example:0",
            "https://sui.example:99999",
            "https://sui",
            "sui.example",
            "https://sui.example?x=1",
        ] {
            assert!(with(&[("SUI_RPC_URL", bad)]).is_err(), "{bad} must be refused");
        }
        assert!(with(&[("SUI_NETWORK", "localnet"), ("SUI_RPC_URL", "https://sui.example")]).is_err());
    }

    /// Bank feeds read their settings and default to each bank's sandbox, polling every 15 minutes.
    #[test]
    fn bank_feeds_default_to_the_sandboxes() {
        let c = HostedConfig::from_env(env(&[
            ("PAGES_DOMAIN", "example.link"),
            ("APP_HOST", "app.example.link"),
            ("BILLING_PROVIDERS", "bank-transfer"),
            ("BANK_TRANSFER_SCHEME", "faster-payments"),
            ("BANK_TRANSFER_PAYEE", "Example Ltd"),
            ("BANK_TRANSFER_SORT_CODE", "12-34-56"),
            ("BANK_TRANSFER_ACCOUNT_NUMBER", "12345678"),
            ("BANK_FEEDS", "wise, bunq,revolut"),
            ("WISE_TOKEN_FILE", "/s/wise"),
            ("WISE_PROFILE_ID", "12345"),
            ("BUNQ_API_KEY_FILE", "/s/bunq"),
            ("BUNQ_KEY_FILE", "/s/bunq.pem"),
            ("REVOLUT_CLIENT_ID", "c"),
            ("REVOLUT_ISSUER", "example.org"),
            ("REVOLUT_KEY_FILE", "/s/rev.pem"),
            ("REVOLUT_REFRESH_TOKEN_FILE", "/s/rev.token"),
        ]))
        .unwrap();
        let bases: Vec<String> = c
            .bank_feeds
            .iter()
            .map(|f| match f {
                BankFeedEnv::Wise { api_base, .. }
                | BankFeedEnv::Bunq { api_base, .. }
                | BankFeedEnv::Revolut { api_base, .. } => api_base.clone(),
            })
            .collect();
        assert_eq!(
            bases,
            vec![
                "https://public-api.sandbox.bunq.com/v1",
                "https://sandbox-b2b.revolut.com/api/1.0",
                "https://api.wise-sandbox.com"
            ]
        );
        assert_eq!(c.bank_feed_poll_secs, 900);
    }

    /// Doubtful values are refused: unknown modes and providers, a provider without its settings, feeds without bank transfer, values past a hard stop, an http identity address and a pages domain with no dot.
    #[test]
    fn refuses_doubtful_values() {
        let base = [("PAGES_DOMAIN", "example.link"), ("APP_HOST", "app.example.link")];
        let with = |extra: (&'static str, &'static str)| {
            let mut v = base.to_vec();
            v.push(extra);
            HostedConfig::from_env(env(&v))
        };
        assert!(with(("SIGNUP_MODE", "everyone")).is_err());
        assert!(with(("THIRD_PARTY_PAGES", "yes")).is_err());
        assert!(with(("BILLING_PROVIDERS", "stripe")).is_err());
        assert!(with(("BILLING_PROVIDERS", "chain-payments")).is_err(), "needs its settings");
        for p in ["square", "gocardless", "paddle", "bank-transfer", "open-payments"] {
            assert!(with(("BILLING_PROVIDERS", p)).is_err(), "{p} needs its settings");
        }
        assert!(with(("BANK_FEEDS", "wise")).is_err(), "bank feeds need bank transfer");
        assert!(with(("CUSTOM_HOSTNAME_CAP", "101")).is_err(), "hard stop at 100");
        assert!(with(("WEB_RISK_MONTHLY_CAP", "100001")).is_err(), "a hard stop at 100 000");
        assert!(with(("WEB_RISK_CONFIRM_MONTHLY_CAP", "100")).is_err(), "lookup mode never confirms");
        assert!(with(("WEB_RISK_MODE", "both")).is_err());
        assert!(with(("WEB_RISK_MONTHLY_CAP", "50")).is_ok());
        assert!(with(("WEB_RISK_MAX_ENTRIES", "300000")).is_err(), "a power of two");
        assert!(with(("ACCOUNT_LIMITS", "unlimited")).is_err());
        let access = |team: &'static str| {
            let mut v = base.to_vec();
            v.extend([
                ("ACCESS_TEAM_DOMAIN", team),
                ("ACCESS_AUD", "aud"),
                ("KETO_READ_URL", "http://keto.auth.svc.cluster.local:4466"),
                ("ADMIN_ORIGIN", "https://admin.example.org"),
            ]);
            HostedConfig::from_env(env(&v))
        };
        assert!(access("http://team.cloudflareaccess.com").is_err(), "the identity keys come over https only");
        let ok = access("https://team.cloudflareaccess.com/").unwrap().access.unwrap();
        assert_eq!(ok.team_domain, "https://team.cloudflareaccess.com");
        assert!(HostedConfig::from_env(env(&[("PAGES_DOMAIN", "x"), ("APP_HOST", "app.example.link")])).is_err());
    }

    /// A preset sets the limits, each can be overridden (zero means none), and confirmations may not exceed the monthly cap.
    #[test]
    fn account_limits_are_a_preset_with_each_value_overridable() {
        let base = [("PAGES_DOMAIN", "example.link"), ("APP_HOST", "app.example.link")];
        let limits = |extra: &[(&'static str, &'static str)]| {
            let mut v = base.to_vec();
            v.extend_from_slice(extra);
            HostedConfig::from_env(env(&v)).unwrap().account_limits
        };
        let g = limits(&[("ACCOUNT_LIMITS", "generous")]);
        assert_eq!((g.changes_per_hour, g.new_links_per_day), (300, 1200));
        let o = limits(&[("ACCOUNT_LIMITS", "generous"), ("NEW_LINKS_PER_ACCOUNT_DAY", "0")]);
        assert_eq!((o.preset, o.changes_per_hour, o.new_links_per_day), (LimitsPreset::Generous, 300, 0));
        assert_eq!(limits(&[("CHANGES_PER_ACCOUNT_HOUR", "5")]).changes_per_hour, 5);
        let mut both = base.to_vec();
        both.extend([("WEB_RISK_MONTHLY_CAP", "10"), ("WEB_RISK_CONFIRM_MONTHLY_CAP", "11")]);
        assert!(HostedConfig::from_env(env(&both)).is_err(), "confirmations are part of the monthly cap");
    }

    /// Lookup mode takes paid calls and refuses confirmations; update mode takes confirmations and refuses paid calls; the free allowance is at most 100 000.
    #[test]
    fn each_web_risk_mode_takes_only_its_own_budget() {
        let base = [("PAGES_DOMAIN", "example.link"), ("APP_HOST", "app.example.link")];
        let with = |extra: &[(&'static str, &'static str)]| {
            let mut v = base.to_vec();
            v.extend_from_slice(extra);
            HostedConfig::from_env(env(&v))
        };
        let l = with(&[("WEB_RISK_PAID_MONTHLY_CALLS", "20000")]).unwrap();
        assert_eq!(
            (l.web_risk_mode, l.web_risk_monthly_cap, l.web_risk_paid_monthly_calls),
            (WebRiskMode::Lookup, 90_000, 20_000)
        );
        let u = with(&[("WEB_RISK_MODE", "update"), ("WEB_RISK_CONFIRM_MONTHLY_CAP", "50")]).unwrap();
        assert_eq!((u.web_risk_mode, u.web_risk_confirm_monthly_cap), (WebRiskMode::Update, 50));
        assert!(with(&[("WEB_RISK_MODE", "update"), ("WEB_RISK_PAID_MONTHLY_CALLS", "1")]).is_err());
        assert!(with(&[("WEB_RISK_MONTHLY_CAP", "100001")]).is_err(), "the free allowance is 100 000");
    }

    /// A non-ASCII display name needs an explicit ASCII form for the signed statements; a plain ASCII name serves as both.
    #[test]
    fn a_non_ascii_product_name_needs_its_ascii_form() {
        let base = [("PAGES_DOMAIN", "example.link"), ("APP_HOST", "app.example.link")];
        let with = |extra: &[(&'static str, &'static str)]| {
            let mut v = base.to_vec();
            v.extend_from_slice(extra);
            HostedConfig::from_env(env(&v))
        };
        let plain = with(&[("PRODUCT_NAME", "uProfile")]).unwrap();
        assert_eq!((plain.product_name.as_str(), plain.product_name_ascii.as_str()), ("uProfile", "uProfile"));
        let micro = with(&[("PRODUCT_NAME", "µProfile"), ("PRODUCT_NAME_ASCII", "uProfile")]).unwrap();
        assert_eq!((micro.product_name.as_str(), micro.product_name_ascii.as_str()), ("µProfile", "uProfile"));
        assert!(with(&[("PRODUCT_NAME", "µProfile")]).is_err(), "no ASCII form given");
        assert!(
            with(&[("PRODUCT_NAME", "µProfile"), ("PRODUCT_NAME_ASCII", "µProfile")]).is_err(),
            "the ASCII form is not ASCII"
        );
    }
}
