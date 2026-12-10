//! The hosted service end to end, against a real PostgreSQL over TLS (`scripts/test-postgres.sh`): the switches fail
//! closed, an operator-issued invite, sign-up with a software passkey and with a Sui wallet key, CSRF, publishing,
//! what a tenant host serves (third-party pages off, the operator's own page, suspension within the cache time,
//! federation documents), the account-free report reaching the operator, a Chain Payments checkout paid by a signed
//! webhook (applied once), and the OpenAPI documents matching the route tables.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http_body_util::BodyExt;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use tower::ServiceExt;
use url::Url;
use webauthn_authenticator_rs::WebauthnAuthenticator;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;

use super::access::{AccessConfig, Admins, JwksSource, RoleSource};
use super::{App, HostedConfig, Shared};
use link_in_bio_store::Store;
use link_in_bio_store::config::{Access, DatabaseSettings};

/// The app's origin in the tests.
const APP: &str = "https://app.example.link";
/// The console's origin in the tests.
const ADMIN: &str = "https://admin.example.co.uk";
/// The Access team domain the tests configure.
const ISS: &str = "https://team.cloudflareaccess.com";
/// The audience tag the tests configure.
const AUD: &str = "aud-tag";

/// A store on a fresh migrated database made for this test, or `None` (a logged skip) when no test database is configured; with `REQUIRE_TEST_DATABASE=1` a missing one is a failure.
async fn store() -> Option<Store> {
    let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
        assert!(std::env::var("REQUIRE_TEST_DATABASE").as_deref() != Ok("1"), "TEST_DATABASE_URL is required");
        eprintln!("SKIPPED: no TEST_DATABASE_URL");
        return None;
    };
    let admin = DatabaseSettings::parse(&url, false).unwrap().lazy_pool(2, Access::ReadWrite).unwrap();
    let name = format!("lib_hosted_{}", uuid::Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&admin).await.unwrap();
    let pool = DatabaseSettings::parse(&url.replacen("/postgres?", &format!("/{name}?"), 1), false)
        .unwrap()
        .lazy_pool(6, Access::ReadWrite)
        .unwrap();
    let s = Store::new(pool);
    s.migrate().await.unwrap();
    Some(s)
}

/// A hosted configuration with the three required settings (and the current terms) plus any extra ones.
fn config(extra: &[(&str, String)]) -> HostedConfig {
    let mut env: Vec<(String, String)> = vec![
        ("PAGES_DOMAIN".into(), "example.link".into()),
        ("APP_HOST".into(), "app.example.link".into()),
        ("TERMS_VERSION".into(), "2026-11".into()),
    ];
    env.extend(extra.iter().map(|(k, v)| (k.to_string(), v.clone())));
    HostedConfig::from_env(move |k| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())).unwrap()
}

/// An application state over a store, with a short page-cache time and a fixed Access key set and operator, so the console can be called without a network.
fn app(store: Store, c: HostedConfig) -> Shared {
    let mut a = App::new(store, c, Duration::from_millis(200)).unwrap();
    a.access = Some(Admins::new(AccessConfig {
        issuer: ISS.into(),
        audience: AUD.into(),
        jwks: JwksSource::Static(super::jwt::testing::jwks("k1")),
        roles: RoleSource::Static(BTreeSet::from(["op-1".to_string()])),
        admin_origin: ADMIN.into(),
    }));
    Arc::new(a)
}

/// A valid operator token for the test key, signed now and good for ten minutes.
fn operator_token() -> String {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    super::jwt::testing::sign(
        &json!({ "alg": "RS256", "kid": "k1", "typ": "JWT" }),
        &json!({ "iss": ISS, "aud": [AUD], "sub": "op-1", "email": "op@example.org", "exp": now + 600, "nbf": now - 10 }),
    )
}

/// An answer collected from a router: status, headers and body.
struct Resp {
    /// The status.
    status: StatusCode,
    /// The headers.
    headers: axum::http::HeaderMap,
    /// The body bytes.
    body: Vec<u8>,
}

impl Resp {
    /// The body as JSON, or null if it is not JSON.
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    /// The body as text.
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    /// The session cookie's name and value, if the answer sets one.
    fn cookie(&self) -> Option<String> {
        self.headers.get(header::SET_COOKIE)?.to_str().ok()?.split(';').next().map(String::from)
    }
}

/// Send a request through a router and collect the answer.
async fn send(router: &Router, req: Request<Body>) -> Resp {
    let r = router.clone().oneshot(req).await.unwrap();
    let (p, b) = r.into_parts();
    Resp { status: p.status, headers: p.headers, body: b.collect().await.unwrap().to_bytes().to_vec() }
}

/// A request from the app (Origin + the CSRF header), with a session cookie when given.
fn call(method: &str, path: &str, body: Option<Value>, cookie: Option<&str>) -> Request<Body> {
    let mut b = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "app.example.link")
        .header(header::ORIGIN, APP)
        .header("x-link-in-bio-request", "1")
        .header("cf-ipcountry", "GB");
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    match body {
        Some(v) => b.header(header::CONTENT_TYPE, "application/json").body(Body::from(v.to_string())).unwrap(),
        None => b.body(Body::empty()).unwrap(),
    }
}

/// A request to the console: the admin origin, the app header and a valid operator token.
fn admin_call(method: &str, path: &str, body: Option<Value>) -> Request<Body> {
    let b = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, ADMIN)
        .header("x-link-in-bio-request", "1")
        .header("cf-access-jwt-assertion", operator_token());
    match body {
        Some(v) => b.header(header::CONTENT_TYPE, "application/json").body(Body::from(v.to_string())).unwrap(),
        None => b.body(Body::empty()).unwrap(),
    }
}

/// A GET for a tenant page on a host.
fn page_get(host: &str, path: &str) -> Request<Body> {
    Request::get(path).header(header::HOST, host).body(Body::empty()).unwrap()
}

/// What a Sui wallet does for an ed25519 key.
fn wallet_sign(seed: &[u8; 32], message: &[u8]) -> (String, String) {
    let kp = Ed25519KeyPair::from_seed_unchecked(seed).unwrap();
    let pk = kp.public_key().as_ref().to_vec();
    let address = access_gate_like_address(&pk);
    let digest = link_in_bio_auth_digest(message);
    let mut raw = vec![0u8];
    raw.extend_from_slice(kp.sign(&digest).as_ref());
    raw.extend_from_slice(&pk);
    (address, STANDARD.encode(raw))
}

/// The Sui address of an ed25519 key, as the access gate derives it.
fn access_gate_like_address(pk: &[u8]) -> String {
    access_gate_gateway_core::sig::derive_address(0, pk)
}

/// The digest a wallet signs for a personal message.
fn link_in_bio_auth_digest(message: &[u8]) -> [u8; 32] {
    access_gate_gateway_core::sig::signing_digest(message)
}

/// Sign up with a software passkey through both steps and return the final answer.
async fn signup_with_passkey(app_r: &Router, device: &mut SoftPasskey, handle: &str, invite: Option<&str>) -> Resp {
    let start = send(
        app_r,
        call(
            "POST",
            "/api/v1/signup/start",
            Some(json!({ "handle": handle, "ageConfirmed": true, "termsAccepted": true, "termsVersion": "2026-11",
                         "country": "GB", "invite": invite, "method": "passkey" })),
            None,
        ),
    )
    .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.text());
    let s = start.json();
    let cred = device
        .do_registration(Url::parse(APP).unwrap(), serde_json::from_value(s["options"].clone()).unwrap())
        .unwrap();
    send(
        app_r,
        call(
            "POST",
            "/api/v1/signup/finish",
            Some(json!({ "challenge": s["challenge"], "credential": cred, "passkeyName": "Test" })),
            None,
        ),
    )
    .await
}

/// The instance names the operator once the site template does (`footer.operator`), with the disclosure sentence built from it.
#[tokio::test]
async fn instance_names_the_operator_when_the_template_does() {
    let Some(s) = store().await else { return };
    let mut c = config(&[]);
    c.operator = Some(link_in_bio_core::notice::Operator::from_notice());
    let r = super::app::router(app(s, c));
    let i = send(&r, call("GET", "/api/v1/instance", None, None)).await.json();
    assert_eq!(
        (i["operator"]["number"].as_str(), i["operator"]["abuse"].as_str()),
        (Some("17599393"), Some("abuse@meddleware.co.uk"))
    );
    assert!(
        i["operator"]["disclosure"].as_str().unwrap().starts_with("Meddleware is a trading name of Meddleware Ltd")
    );
}

/// With a non-ASCII display name, the signed wallet message uses the ASCII form, while the instance shows the display name.
#[tokio::test]
async fn the_signed_message_uses_the_ascii_product_name() {
    let Some(s) = store().await else { return };
    let c = config(&[("PRODUCT_NAME", "µProfile".into()), ("PRODUCT_NAME_ASCII", "uProfile".into())]);
    let r = super::app::router(app(s, c));
    assert_eq!(send(&r, call("GET", "/api/v1/instance", None, None)).await.json()["product"], json!("µProfile"));
    let (address, _) = wallet_sign(&[7u8; 32], b"");
    let w =
        send(&r, call("POST", "/api/v1/login/wallet/start", Some(json!({ "address": address })), None)).await.json();
    let msg = w["message"].as_str().unwrap();
    assert!(msg.contains("Sign in to uProfile."), "{msg}");
    assert!(msg.is_ascii(), "the signed message is ASCII");
}

/// Switches fail closed.
#[tokio::test]
async fn switches_fail_closed() {
    // Each test makes its own database; without a test server it is skipped.
    let Some(s) = store().await else { return };
    // An application with every switch at its default.
    let a = app(s, config(&[]));
    // The app's router.
    let r = super::app::router(a.clone());
    // The public instance answer shows everything closed.
    let i = send(&r, call("GET", "/api/v1/instance", None, None)).await.json();
    assert_eq!((i["signup"].as_str(), i["thirdPartyPages"].as_bool()), (Some("closed"), Some(false)));
    assert_eq!(i["billingProviders"], json!(["manual"]));
    // No operator is named until the site template says who runs the service.
    assert!(i["operator"].is_null());
    let start = send(&r, call("POST", "/api/v1/signup/start", Some(json!({ "handle": "x", "ageConfirmed": true, "termsAccepted": true, "termsVersion": "2026-11", "method": "passkey" })), None)).await;
    assert_eq!(start.status, StatusCode::FORBIDDEN, "sign-up is closed by default");
    // CSRF: no Origin, a foreign Origin, or no header.
    let no_origin =
        Request::post("/api/v1/logout").header(header::HOST, "app.example.link").body(Body::empty()).unwrap();
    assert_eq!(send(&r, no_origin).await.status, StatusCode::FORBIDDEN);
    let foreign = Request::post("/api/v1/logout")
        .header(header::ORIGIN, "https://alice.example.link")
        .header("x-link-in-bio-request", "1")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&r, foreign).await.status, StatusCode::FORBIDDEN);
    let unmarked = Request::post("/api/v1/logout").header(header::ORIGIN, APP).body(Body::empty()).unwrap();
    assert_eq!(send(&r, unmarked).await.status, StatusCode::FORBIDDEN);
    // The console refuses without an Access token, and without the role.
    // The console's router.
    let admin = super::admin::router(a);
    let bare = Request::get("/api/v1/admin/overview").body(Body::empty()).unwrap();
    assert_eq!(send(&admin, bare).await.status, StatusCode::UNAUTHORIZED);
    let overview = send(&admin, admin_call("GET", "/api/v1/admin/overview", None)).await;
    assert_eq!(overview.status, StatusCode::OK);
    // Console answers hold personal data: never cached, never sniffed (refusals included).
    for h in
        [&overview.headers, &send(&admin, Request::get("/api/v1/admin/me").body(Body::empty()).unwrap()).await.headers]
    {
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
        assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(h[header::REFERRER_POLICY], "no-referrer");
    }
    // An unknown method is configured nowhere.
    assert!(
        HostedConfig::from_env(|k| match k {
            "PAGES_DOMAIN" => Some("example.link".into()),
            "APP_HOST" => Some("app.example.link".into()),
            "BILLING_PROVIDERS" => Some("stripe".into()),
            _ => None,
        })
        .is_err()
    );
}

/// Invite signup publish serve suspend report.
#[tokio::test]
async fn invite_signup_publish_serve_suspend_report() {
    // The wallet sign-up and the Chain Payments checkout need a database of their own.
    // Each test makes its own database; without a test server it is skipped.
    let Some(s) = store().await else { return };
    let a = app(s.clone(), config(&[("SIGNUP_MODE", "invite".into())]));
    let app_r = super::app::router(a.clone());
    let admin = super::admin::router(a.clone());
    let pages = super::pages::router(a.clone());

    // Without an invite, invite mode refuses.
    let mut device = SoftPasskey::new(true);
    let r = send(&app_r, call("POST", "/api/v1/signup/start", Some(json!({ "handle": "alice", "ageConfirmed": true, "termsAccepted": true, "termsVersion": "2026-11", "method": "passkey" })), None)).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    // Under 18 or without the terms: refused.
    let r = send(&app_r, call("POST", "/api/v1/signup/start", Some(json!({ "handle": "alice", "ageConfirmed": false, "termsAccepted": true, "termsVersion": "2026-11", "invite": "x", "method": "passkey" })), None)).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);

    // The operator issues a code (shown once) and alice signs up with it and a passkey.
    let issued =
        send(&admin, admin_call("POST", "/api/v1/admin/invites", Some(json!({ "count": 1, "note": "first" })))).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.text());
    let code = issued.json()["codes"][0].as_str().unwrap().to_string();
    let done = signup_with_passkey(&app_r, &mut device, "alice", Some(&code)).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.text());
    assert_eq!(done.json()["recoveryCodes"].as_array().unwrap().len(), 10);
    assert_eq!(done.json()["account"]["free"], true);
    let cookie = done.cookie().unwrap();
    assert!(done.headers[header::SET_COOKIE].to_str().unwrap().contains("__Host-lib_session="));
    // The code was single-use.
    let again = send(&app_r, call("POST", "/api/v1/signup/start", Some(json!({ "handle": "bobby", "ageConfirmed": true, "termsAccepted": true, "termsVersion": "2026-11", "invite": code, "method": "passkey" })), None)).await;
    let finish = if again.status == StatusCode::OK {
        let s2 = again.json();
        let mut d2 = SoftPasskey::new(true);
        let c2 = d2
            .do_registration(Url::parse(APP).unwrap(), serde_json::from_value(s2["options"].clone()).unwrap())
            .unwrap();
        send(
            &app_r,
            call(
                "POST",
                "/api/v1/signup/finish",
                Some(json!({ "challenge": s2["challenge"], "credential": c2 })),
                None,
            ),
        )
        .await
        .status
    } else {
        again.status
    };
    assert_eq!(finish, StatusCode::UNPROCESSABLE_ENTITY);
    // A look-alike of a reserved handle is refused.
    let r = send(&app_r, call("POST", "/api/v1/signup/start", Some(json!({ "handle": "adrnin", "ageConfirmed": true, "termsAccepted": true, "termsVersion": "2026-11", "invite": "0000-0000-0000-0000", "method": "passkey" })), None)).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);

    // Sign in again with the passkey, by handle.
    let st = send(&app_r, call("POST", "/api/v1/login/passkey/start", Some(json!({ "handle": "alice" })), None))
        .await
        .json();
    let assertion = device
        .do_authentication(Url::parse(APP).unwrap(), serde_json::from_value(st["options"].clone()).unwrap())
        .unwrap();
    let signed_in = send(
        &app_r,
        call(
            "POST",
            "/api/v1/login/passkey/finish",
            Some(json!({ "challenge": st["challenge"], "credential": assertion })),
            None,
        ),
    )
    .await;
    assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.text());

    // Edit and publish.
    let doc = json!({ "schema": 1, "identity": { "displayName": "Alice", "handle": "alice", "bio": "Hello" },
        "items": [ { "kind": "link", "id": "gh", "title": "GitHub", "url": "https://github.com/alice", "identity": true },
                   { "kind": "link", "id": "short", "title": "Short", "url": "https://bit.ly/abc" } ] });
    let saved = send(&app_r, call("PUT", "/api/v1/page", Some(doc.clone()), Some(&cookie))).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.text());
    let mut wrong = doc.clone();
    wrong["identity"]["handle"] = json!("mallory");
    assert_eq!(
        send(&app_r, call("PUT", "/api/v1/page", Some(wrong), Some(&cookie))).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let preview = send(&app_r, call("GET", "/api/v1/page/preview", None, Some(&cookie))).await;
    assert_eq!(preview.status, StatusCode::OK);
    assert!(preview.text().contains("Alice"));
    let csp = preview.headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
    assert!(csp.contains(&format!("frame-ancestors {APP}")));
    // The draft never runs as the app's origin, even opened outside the editor's sandboxed frame.
    assert!(csp.split(';').any(|d| d.trim() == "sandbox"), "{csp}");
    let published = send(&app_r, call("POST", "/api/v1/page/publish", None, Some(&cookie))).await;
    assert_eq!(published.status, StatusCode::OK, "{}", published.text());
    assert_eq!(published.json()["hidden"].as_array().unwrap().len(), 1, "the shortener is hidden");
    assert_eq!(published.json()["online"], false, "third-party pages are off");

    // Third-party pages off: alice's host is a 404.
    assert_eq!(send(&pages, page_get("alice.example.link", "/")).await.status, StatusCode::NOT_FOUND);
    // The operator marks alice as one of their own accounts: served (with federation documents).
    let id = s.account_by_handle("alice").await.unwrap().unwrap().id;
    assert_eq!(
        send(
            &admin,
            admin_call(
                "PUT",
                &format!("/api/v1/admin/accounts/{id}/flags"),
                Some(json!({ "operator": true, "free": true, "maySharInvites": true }))
            )
        )
        .await
        .status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "unknown field"
    );
    assert_eq!(
        send(
            &admin,
            admin_call(
                "PUT",
                &format!("/api/v1/admin/accounts/{id}/flags"),
                Some(json!({ "operator": true, "free": true, "mayShareInvites": true }))
            )
        )
        .await
        .status,
        StatusCode::NO_CONTENT
    );
    let page = send(&pages, page_get("alice.example.link", "/")).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let html = page.text();
    assert!(html.contains("https://github.com/alice") && !html.contains("bit.ly"));
    assert!(html.contains("https://app.example.link/report?page=alice"), "every tenant page links to the report form");
    assert!(page.headers.get(header::SET_COOKIE).is_none());
    assert!(page.headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap().starts_with("default-src 'none'"));
    assert_eq!(
        send(&pages, page_get("alice.example.link", "/.well-known/webfinger?resource=acct:alice@alice.example.link"))
            .await
            .status,
        StatusCode::OK
    );
    let actor = send(&pages, page_get("alice.example.link", "/actor")).await.json();
    assert_eq!(actor["type"], "Person");
    assert!(send(&pages, page_get("alice.example.link", "/links.json")).await.text().contains("github.com/alice"));
    assert_eq!(send(&pages, page_get("nobody.example.link", "/")).await.status, StatusCode::NOT_FOUND);
    assert_eq!(
        send(&pages, page_get("example.link", "/")).await.status,
        StatusCode::NOT_FOUND,
        "the apex is the operator's static page, not here"
    );

    // A report without an account reaches the operator's queue.
    let rep = send(&app_r, call("POST", "/api/v1/reports", Some(json!({ "page": "alice", "url": "https://github.com/alice", "reason": "impersonation", "details": "Not the real Alice." })), None)).await;
    assert_eq!(rep.status, StatusCode::CREATED, "{}", rep.text());
    let queue = send(&admin, admin_call("GET", "/api/v1/admin/reports", None)).await.json();
    let report_id = queue["reports"][0]["id"].as_str().unwrap().to_string();

    // Suspension shows within one cache time (200 ms here); the statement of reasons reaches the account.
    let sus = send(&admin, admin_call("POST", &format!("/api/v1/admin/accounts/{id}/suspend"), Some(json!({ "kind": "policy", "reason": "impersonation", "report": report_id, "statement": "The page impersonated someone." })))).await;
    assert_eq!(sus.status, StatusCode::NO_CONTENT, "{}", sus.text());
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(send(&pages, page_get("alice.example.link", "/")).await.status, StatusCode::GONE);
    assert_eq!(
        send(&app_r, call("GET", "/api/v1/me", None, Some(&cookie))).await.status,
        StatusCode::UNAUTHORIZED,
        "suspension ends sessions"
    );
    assert_eq!(s.statements_for(id).await.unwrap().len(), 1);
    // Legal: 451.
    send(&admin, admin_call("POST", &format!("/api/v1/admin/accounts/{id}/unsuspend"), None)).await;
    send(
        &admin,
        admin_call(
            "POST",
            &format!("/api/v1/admin/accounts/{id}/suspend"),
            Some(json!({ "kind": "legal", "reason": "court order", "statement": "Withheld on a court order." })),
        ),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        send(&pages, page_get("alice.example.link", "/")).await.status,
        StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS
    );
    let audit = send(&admin, admin_call("GET", &format!("/api/v1/admin/audit?subject={id}"), None)).await.json();
    assert!(
        audit["entries"].as_array().unwrap().iter().any(|e| e["action"] == "suspend" && e["actor"] == "operator:op-1")
    );
}

/// Wallet signup recovery and chain payments checkout.
#[tokio::test]
async fn wallet_signup_recovery_and_chain_payments_checkout() {
    // Each test makes its own database; without a test server it is skipped.
    let Some(s) = store().await else { return };
    // A stand-in for the Chain Payments merchant API that signs its webhooks with a known key.
    let kp = Ed25519KeyPair::from_seed_unchecked(&[5u8; 32]).unwrap();
    let mock = axum::Router::new().route(
        "/v1/merchant/sessions",
        axum::routing::post(|axum::Json(b): axum::Json<Value>| async move {
            assert_eq!(b["units"], 3);
            (StatusCode::CREATED, axum::Json(json!({ "id": "ab".repeat(16) })))
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, mock).await.unwrap() });
    let dir = std::env::temp_dir().join(format!("lib-hosted-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("cp.key"), "cpk_test_000000000000000000000000000000").unwrap();
    let a = app(
        s.clone(),
        config(&[
            ("SIGNUP_MODE", "open".into()),
            ("BILLING_PROVIDERS", "chain-payments".into()),
            ("CHAIN_PAYMENTS_MERCHANT_API", base.clone()),
            ("CHAIN_PAYMENTS_PUBLIC_API", base.clone()),
            ("CHAIN_PAYMENTS_ORIGIN", "https://chain-payments.example.dev".into()),
            ("CHAIN_PAYMENTS_KEY_FILE", dir.join("cp.key").display().to_string()),
            ("CHAIN_PAYMENTS_METHODS", "sui-testnet:SUI=SUI".into()),
            ("CHAIN_PAYMENTS_WEBHOOK_KEY", hex::encode(kp.public_key().as_ref())),
        ]),
    );
    let app_r = super::app::router(a.clone());
    let internal = super::internal::router(a.clone());

    // Sign up with a wallet: the message is signed, not a transaction.
    let seed = [9u8; 32];
    let (address, _) = wallet_sign(&seed, b"");
    let st = send(&app_r, call("POST", "/api/v1/signup/start", Some(json!({ "handle": "carol", "ageConfirmed": true, "termsAccepted": true, "termsVersion": "2026-11", "country": "GB", "method": "sui-wallet", "address": address })), None)).await;
    assert_eq!(st.status, StatusCode::OK, "{}", st.text());
    let msg = st.json()["message"].as_str().unwrap().to_string();
    assert!(msg.contains("Chain ID: sui:testnet"));
    let (_, wrong_sig) = wallet_sign(&[1u8; 32], msg.as_bytes());
    let bad = send(
        &app_r,
        call(
            "POST",
            "/api/v1/signup/finish",
            Some(json!({ "challenge": st.json()["challenge"], "signature": wrong_sig })),
            None,
        ),
    )
    .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);
    // The challenge was used up by the failed attempt; start again and sign properly.
    let st = send(&app_r, call("POST", "/api/v1/signup/start", Some(json!({ "handle": "carol", "ageConfirmed": true, "termsAccepted": true, "termsVersion": "2026-11", "country": "GB", "method": "sui-wallet", "address": address })), None)).await.json();
    let (_, sig) = wallet_sign(&seed, st["message"].as_str().unwrap().as_bytes());
    let done = send(
        &app_r,
        call("POST", "/api/v1/signup/finish", Some(json!({ "challenge": st["challenge"], "signature": sig })), None),
    )
    .await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.text());
    assert_eq!(done.json()["account"]["free"], false, "open sign-up without an invite: a paid account");
    let codes = done.json()["recoveryCodes"].clone();
    let cookie = done.cookie().unwrap();

    // Not paid: publishing is refused.
    assert_eq!(
        send(&app_r, call("POST", "/api/v1/page/publish", None, Some(&cookie))).await.status,
        StatusCode::CONFLICT
    );

    // Wallet sign-in, and a recovery code (once).
    let w = send(&app_r, call("POST", "/api/v1/login/wallet/start", Some(json!({ "address": address })), None))
        .await
        .json();
    let (_, sig) = wallet_sign(&seed, w["message"].as_str().unwrap().as_bytes());
    assert_eq!(
        send(
            &app_r,
            call(
                "POST",
                "/api/v1/login/wallet/finish",
                Some(json!({ "challenge": w["challenge"], "signature": sig })),
                None
            )
        )
        .await
        .status,
        StatusCode::OK
    );
    let code = codes[0].as_str().unwrap().to_uppercase();
    assert_eq!(
        send(&app_r, call("POST", "/api/v1/login/recovery", Some(json!({ "handle": "carol", "code": code })), None))
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        send(&app_r, call("POST", "/api/v1/login/recovery", Some(json!({ "handle": "carol", "code": code })), None))
            .await
            .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // Billing: GB declared and GB request → Chain Payments offered from 1 month.
    let b = send(&app_r, call("GET", "/api/v1/billing", None, Some(&cookie))).await.json();
    assert_eq!(b["offers"][0]["id"], "chain-payments:sui-testnet:SUI");
    assert_eq!(b["offers"][0]["minMonths"], 1);
    // From another country (the request says FR): not offered.
    let fr = Request::get("/api/v1/billing")
        .header(header::COOKIE, &cookie)
        .header("cf-ipcountry", "FR")
        .body(Body::empty())
        .unwrap();
    assert!(send(&app_r, fr).await.json()["offers"].as_array().unwrap().is_empty());
    let co = send(
        &app_r,
        call(
            "POST",
            "/api/v1/billing/checkouts",
            Some(json!({ "method": "chain-payments:sui-testnet:SUI", "months": 3 })),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(co.status, StatusCode::OK, "{}", co.text());
    assert_eq!(co.json()["client"]["baseUrl"], "https://chain-payments.example.dev");
    assert_eq!(co.json()["amountPence"], 900);
    let checkout = co.json()["checkout"].as_str().unwrap().to_string();

    // The signed webhook pays it; a second delivery changes nothing; a forged one is refused.
    let body = serde_json::to_vec(&json!({ "id": uuid::Uuid::new_v4().to_string(), "event": "session.paid",
        "data": { "sessionId": "ab".repeat(16), "units": 3, "amountPence": 900, "method": "sui-testnet:SUI", "digest": "D1", "payer": "0x1" } })).unwrap();
    let t = time::OffsetDateTime::now_utc().unix_timestamp();
    let mut m = format!("{t}.").into_bytes();
    m.extend_from_slice(&body);
    let sig = format!("t={t},ed25519={}", STANDARD.encode(kp.sign(&m)));
    let hook = |sig: String, body: Vec<u8>| {
        Request::post("/internal/v1/payments/chain-payments")
            .header("chain-payments-signature", sig)
            .body(Body::from(body))
            .unwrap()
    };
    assert_eq!(send(&internal, hook(sig.clone(), body.clone())).await.status, StatusCode::NO_CONTENT);
    let after = s.account_by_handle("carol").await.unwrap().unwrap().paid_until.unwrap();
    assert_eq!(send(&internal, hook(sig, body.clone())).await.status, StatusCode::NO_CONTENT);
    assert_eq!(s.account_by_handle("carol").await.unwrap().unwrap().paid_until.unwrap(), after, "applied once");
    assert_eq!(send(&internal, hook(format!("t={t},ed25519=AAAA"), body)).await.status, StatusCode::BAD_REQUEST);
    let state =
        send(&app_r, call("GET", &format!("/api/v1/billing/checkouts/{checkout}"), None, Some(&cookie))).await.json();
    assert_eq!(state["status"], "paid");
    let events = s.billing_events(s.account_by_handle("carol").await.unwrap().unwrap().id).await.unwrap();
    assert_eq!(events.len(), 1);

    // A second payment of the same session (two tabs) arrives as payment.unapplied: credited as the quote's months,
    // once however often it is delivered, and the checkout stays paid.
    let late = serde_json::to_vec(&json!({ "id": uuid::Uuid::new_v4().to_string(), "event": "payment.unapplied",
        "data": { "sessionId": "ab".repeat(16), "sessionStatus": "paid", "units": 3, "amountPence": 900, "digest": "D2", "payer": "0x2" } })).unwrap();
    let mut m = format!("{t}.").into_bytes();
    m.extend_from_slice(&late);
    let late_sig = format!("t={t},ed25519={}", STANDARD.encode(kp.sign(&m)));
    assert_eq!(send(&internal, hook(late_sig.clone(), late.clone())).await.status, StatusCode::NO_CONTENT);
    assert_eq!(send(&internal, hook(late_sig, late)).await.status, StatusCode::NO_CONTENT);
    let credited = s.account_by_handle("carol").await.unwrap().unwrap().paid_until.unwrap();
    let months = (credited - after).whole_days();
    assert!((88..=93).contains(&months), "three more months, once: {months} days");
    let events = s.billing_events(s.account_by_handle("carol").await.unwrap().unwrap().id).await.unwrap();
    assert_eq!(events.len(), 2);
    let state =
        send(&app_r, call("GET", &format!("/api/v1/billing/checkouts/{checkout}"), None, Some(&cookie))).await.json();
    assert_eq!(state["status"], "paid");
    // Now publishing works.
    assert_eq!(send(&app_r, call("POST", "/api/v1/page/publish", None, Some(&cookie))).await.status, StatusCode::OK);
    // Metrics answer on the internal port.
    let metrics = send(&internal, Request::get("/metrics").body(Body::empty()).unwrap()).await.text();
    assert!(metrics.contains("link_in_bio_payments_total 2"));
    assert!(metrics.contains("link_in_bio_accounts_paid 1"));
    std::fs::remove_dir_all(dir).ok();
}

/// Every route in the tables exists.
#[tokio::test]
async fn every_route_in_the_tables_exists() {
    // Each test makes its own database; without a test server it is skipped.
    let Some(s) = store().await else { return };
    let a = app(s, config(&[]));
    let app_r = super::app::router(a.clone());
    let admin = super::admin::router(a);
    let concrete = |p: &str| {
        p.replace("{id}", "00000000-0000-0000-0000-000000000000")
            .replace("{address}", "0x1")
            .replace("{version}", "1")
            .replace("{hostname}", "example.org")
            .replace("{file}", "x.png")
    };
    for r in super::routes::APP_ROUTES {
        let resp =
            send(&app_r, call(&r.method.as_str().to_uppercase(), &concrete(r.path), Some(json!({})), None)).await;
        assert_ne!(resp.json()["code"], "no_route", "{} {}", r.method.as_str(), r.path);
    }
    for r in super::routes::ADMIN_ROUTES {
        let resp =
            send(&admin, admin_call(&r.method.as_str().to_uppercase(), &concrete(r.path), Some(json!({})))).await;
        assert_ne!(resp.json()["code"], "no_route", "{} {}", r.method.as_str(), r.path);
    }
    assert_eq!(send(&app_r, call("GET", "/api/v1/nope", None, None)).await.json()["code"], "no_route");
    // The OpenAPI documents are checked without a database: `openapi::tests::the_committed_documents_match`.
}

/// Bank transfer paid by an imported statement.
#[tokio::test]
async fn bank_transfer_paid_by_an_imported_statement() {
    // Each test makes its own database; without a test server it is skipped.
    let Some(s) = store().await else { return };
    let a = app(
        s.clone(),
        config(&[
            ("BILLING_PROVIDERS", "bank-transfer".into()),
            ("BANK_TRANSFER_SCHEME", "faster-payments".into()),
            ("BANK_TRANSFER_PAYEE", "Example Ltd".into()),
            ("BANK_TRANSFER_SORT_CODE", "12-34-56".into()),
            ("BANK_TRANSFER_ACCOUNT_NUMBER", "12345678".into()),
        ]),
    );
    let app_r = super::app::router(a.clone());
    let admin = super::admin::router(a.clone());
    // An operator account (sign-up is closed) with a session.
    let id = uuid::Uuid::new_v4();
    s.create_account(
        &link_in_bio_store::NewAccount {
            id,
            handle: "dora",
            handle_skeleton: "dora",
            terms_version: "2026-11",
            country_declared: Some("GB"),
            billing_ref: "ref-dora-0000000001",
            operator: false,
            draft: r#"{"schema":1,"identity":{"displayName":"Dora","handle":"dora"},"items":[]}"#,
            invite_hash: None,
        },
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let (value, hash) = link_in_bio_auth::session::new_token();
    s.create_session(&hash, id, time::OffsetDateTime::now_utc() + time::Duration::days(1)).await.unwrap();
    let cookie = format!("{}={value}", link_in_bio_auth::session::COOKIE);

    let b = send(&app_r, call("GET", "/api/v1/billing", None, Some(&cookie))).await.json();
    assert_eq!(b["offers"][0]["id"], "bank-transfer:faster-payments");
    let co = send(
        &app_r,
        call(
            "POST",
            "/api/v1/billing/checkouts",
            Some(json!({ "method": "bank-transfer:faster-payments", "months": 2 })),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(co.status, StatusCode::OK, "{}", co.text());
    let client = co.json()["client"].clone();
    assert_eq!((client["kind"].as_str(), client["amount"].as_str()), (Some("bank-transfer"), Some("6.00")));
    let reference = client["reference"].as_str().unwrap().to_string();

    let statement = |amount: &str| {
        format!(
            r#"<Document><BkToCstmrDbtCdtNtfctn><Ntfctn><Ntry><Amt Ccy="GBP">{amount}</Amt><CdtDbtInd>CRDT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts><AcctSvcrRef>B{amount}</AcctSvcrRef>
            <NtryDtls><TxDtls><RmtInf><Ustrd>{reference}</Ustrd></RmtInf></TxDtls></NtryDtls></Ntry></Ntfctn></BkToCstmrDbtCdtNtfctn></Document>"#
        )
    };
    let post = |xml: String| {
        Request::post("/api/v1/admin/bank-statements")
            .header(header::ORIGIN, ADMIN)
            .header("x-link-in-bio-request", "1")
            .header("cf-access-jwt-assertion", operator_token())
            .body(Body::from(xml))
            .unwrap()
    };
    let short = send(&admin, post(statement("5.00"))).await.json();
    assert_eq!(short["short"].as_array().unwrap().len(), 1, "an underpayment is reported, not applied");
    assert!(s.account(id).await.unwrap().unwrap().paid_until.is_none());
    let ok = send(&admin, post(statement("6.00"))).await.json();
    assert_eq!(ok["paid"].as_array().unwrap().len(), 1, "{ok}");
    let until = s.account(id).await.unwrap().unwrap().paid_until.unwrap();
    send(&admin, post(statement("6.00"))).await;
    assert_eq!(
        s.account(id).await.unwrap().unwrap().paid_until.unwrap(),
        until,
        "a statement imported twice pays once"
    );

    // The public webhook route takes only the internet-facing providers, without the app's CSRF rule.
    let hook = |p: &str| Request::post(format!("/api/v1/webhooks/{p}")).body(Body::from("{}")).unwrap();
    assert_eq!(send(&app_r, hook("chain-payments")).await.status, StatusCode::NOT_FOUND);
    assert_eq!(send(&app_r, hook("square")).await.status, StatusCode::NOT_FOUND, "square is not switched on here");
}

/// An operator account with a reserved handle is served.
#[tokio::test]
async fn an_operator_account_with_a_reserved_handle_is_served() {
    // The operator's own account may use a reserved handle (created by the operator's CLI). The app publishes its page,
    // and the page server must parse it by the same rules and serve it (2026-11-17: it re-checked the reserved list and
    // answered 404 for a page the app had published).
    // Each test makes its own database; without a test server it is skipped.
    let Some(s) = store().await else { return };
    let a = app(s.clone(), config(&[]));
    let app_r = super::app::router(a.clone());
    let pages = super::pages::router(a.clone());
    let id = uuid::Uuid::new_v4();
    s.create_account(
        &link_in_bio_store::NewAccount {
            id,
            handle: "meddleware",
            handle_skeleton: &link_in_bio_core::limits::handle_skeleton("meddleware"),
            terms_version: "2026-11",
            country_declared: None,
            billing_ref: "ref-operator-00000001",
            operator: true,
            draft: r#"{"schema":1,"identity":{"displayName":"meddleware","handle":"meddleware"},"items":[]}"#,
            invite_hash: None,
        },
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let (value, hash) = link_in_bio_auth::session::new_token();
    s.create_session(&hash, id, time::OffsetDateTime::now_utc() + time::Duration::days(1)).await.unwrap();
    let cookie = format!("{}={value}", link_in_bio_auth::session::COOKIE);
    let published = send(&app_r, call("POST", "/api/v1/page/publish", None, Some(&cookie))).await;
    assert_eq!(published.status, StatusCode::OK, "{}", published.text());
    let page = send(&pages, page_get("meddleware.example.link", "/")).await;
    assert_eq!(page.status, StatusCode::OK, "third-party pages are off, but this is the operator's own account");
    assert!(page.text().contains("meddleware"));
}

/// An account made directly in the store (sign-up is closed), with a session cookie.
async fn account_with_session(s: &Store, handle: &str) -> (uuid::Uuid, String) {
    let id = uuid::Uuid::new_v4();
    let draft = format!(r#"{{"schema":1,"identity":{{"displayName":"{handle}","handle":"{handle}"}},"items":[]}}"#);
    let billing_ref = format!("ref-{handle}-{}", &id.simple().to_string()[..8]);
    s.create_account(
        &link_in_bio_store::NewAccount {
            id,
            handle,
            handle_skeleton: &link_in_bio_core::limits::handle_skeleton(handle),
            terms_version: "2026-11",
            country_declared: Some("GB"),
            billing_ref: &billing_ref,
            operator: false,
            draft: &draft,
            invite_hash: None,
        },
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let (value, hash) = link_in_bio_auth::session::new_token();
    s.create_session(&hash, id, time::OffsetDateTime::now_utc() + time::Duration::days(1)).await.unwrap();
    (id, format!("{}={value}", link_in_bio_auth::session::COOKIE))
}

/// The export carries every kept version's document and where to fetch each picture, and the draft in it can be put into a fresh account (FU-0206).
#[tokio::test]
async fn the_export_carries_every_version_and_each_picture_and_the_draft_round_trips() {
    // Each test makes its own database; without a test server it is skipped.
    let Some(s) = store().await else { return };
    let a = app(s.clone(), config(&[]));
    let app_r = super::app::router(a.clone());
    let (id, cookie) = account_with_session(&s, "frida").await;
    // Publishing is not limited here: the budgets are the subject of another test.
    s.set_flags(id, false, true, true, &[]).await.unwrap();
    // One picture of the account's own, named by its hash.
    let hash = "ab".repeat(32);
    s.put_asset(
        id,
        &link_in_bio_store::AssetRow {
            sha256: hash.clone(),
            mime: "image/png".into(),
            ext: "png".into(),
            width: 8,
            height: 8,
            bytes: vec![1, 2, 3],
        },
    )
    .await
    .unwrap();
    // Two published versions: the second names the picture and changes a title.
    let doc = |title: &str, avatar: Option<&str>| {
        let mut identity = json!({ "displayName": "frida", "handle": "frida" });
        if let Some(av) = avatar {
            identity["avatar"] = json!(av);
        }
        json!({ "schema": 1, "identity": identity, "items": [{ "kind": "link", "id": "one", "title": title, "url": "https://one.example/" }] })
    };
    for d in [doc("First", None), doc("Second", Some(&format!("sha256:{hash}")))] {
        assert_eq!(send(&app_r, call("PUT", "/api/v1/page", Some(d), Some(&cookie))).await.status, StatusCode::OK);
        assert_eq!(
            send(&app_r, call("POST", "/api/v1/page/publish", None, Some(&cookie))).await.status,
            StatusCode::OK
        );
    }
    let export = send(&app_r, call("GET", "/api/v1/me/export", None, Some(&cookie))).await;
    assert_eq!(export.status, StatusCode::OK, "{}", export.text());
    let body = export.json();
    // Every version has its document, oldest title first.
    let versions = body["versions"].as_array().unwrap();
    assert_eq!(versions.len(), 2, "{body}");
    let titles: Vec<&str> = versions.iter().map(|v| v["document"]["items"][0]["title"].as_str().unwrap()).collect();
    assert!(titles.contains(&"First") && titles.contains(&"Second"), "{titles:?}");
    // The picture is listed with the path that serves it, and only once.
    let pictures = body["pictures"].as_array().unwrap();
    assert_eq!(pictures.len(), 1);
    assert_eq!(pictures[0]["hash"], format!("sha256:{hash}"));
    assert_eq!(pictures[0]["path"], format!("/api/v1/assets/{hash}.png"));
    assert_eq!(pictures[0]["mime"], "image/png");
    // The path serves the picture without a session.
    let served = send(&app_r, call("GET", pictures[0]["path"].as_str().unwrap(), None, None)).await;
    assert_eq!(served.status, StatusCode::OK);
    // Round trip: the exported draft is accepted by a fresh account with the same handle rules (its own handle and no picture it does not own).
    let (_, other) = account_with_session(&s, "frida2").await;
    let mut draft = body["page"]["draft"].clone();
    draft["identity"]["handle"] = json!("frida2");
    draft["identity"].as_object_mut().unwrap().remove("avatar");
    assert_eq!(
        send(&app_r, call("PUT", "/api/v1/page", Some(draft.clone()), Some(&other))).await.status,
        StatusCode::OK
    );
    let back = send(&app_r, call("GET", "/api/v1/page", None, Some(&other))).await.json();
    assert_eq!(back["draft"]["items"], body["page"]["draft"]["items"], "the items survive the round trip");
}

/// The Open Payments stand-in, shared with the billing conformance tests.
#[path = "../../../billing/tests/support/open_payments.rs"]
mod op_stand_in;

/// Open payments checkout paid from a wallet.
#[tokio::test]
async fn open_payments_checkout_paid_from_a_wallet() {
    // The bank feeds need a database of its own.
    // Each test makes its own database; without a test server it is skipped.
    let Some(s) = store().await else { return };
    let public = link_in_bio_billing::keys::ed25519_from_pem(&op_stand_in::test_key_pem())
        .unwrap()
        .public_key()
        .as_ref()
        .to_vec();
    let ase = op_stand_in::Ase::start(&public, "test-key-ed25519", ("GBP", 2)).await;
    let dir = std::env::temp_dir().join(format!("lib-hosted-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("op.pem"), op_stand_in::test_key_pem()).unwrap();
    let a = app(
        s.clone(),
        config(&[
            ("BILLING_PROVIDERS", "open-payments".into()),
            ("OPEN_PAYMENTS_WALLET_ADDRESS", ase.operator()),
            ("OPEN_PAYMENTS_KEY_ID", "test-key-ed25519".into()),
            ("OPEN_PAYMENTS_KEY_FILE", dir.join("op.pem").display().to_string()),
        ]),
    );
    let app_r = super::app::router(a.clone());
    let (id, cookie) = account_with_session(&s, "erin").await;

    let b = send(&app_r, call("GET", "/api/v1/billing", None, Some(&cookie))).await.json();
    assert_eq!(
        (b["offers"][0]["id"].as_str(), b["offers"][0]["minMonths"].as_u64()),
        (Some("open-payments:wallet"), Some(1))
    );
    let co = send(
        &app_r,
        call(
            "POST",
            "/api/v1/billing/checkouts",
            Some(json!({ "method": "open-payments:wallet", "months": 2 })),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(co.status, StatusCode::OK, "{}", co.text());
    let client = co.json()["client"].clone();
    assert_eq!(
        (client["kind"].as_str(), client["step"].as_str(), client["amount"].as_str()),
        (Some("open-payments"), Some("wallet-address"), Some("6.00"))
    );
    let checkout = co.json()["checkout"].as_str().unwrap().to_string();
    let path = |p: &str| format!("/api/v1/billing/checkouts/{checkout}/open-payments{p}");

    // Finishing before any wallet was given: nothing waits.
    let early =
        send(&app_r, call("POST", &path("/finish"), Some(json!({ "hash": "x", "interactRef": "y" })), Some(&cookie)))
            .await;
    assert_eq!(early.status, StatusCode::CONFLICT);
    // A wallet the service will not call.
    let bad = send(
        &app_r,
        call("POST", &path(""), Some(json!({ "walletAddress": "https://10.0.0.1/alice" })), Some(&cookie)),
    )
    .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", bad.text());
    // The buyer's wallet: a redirect to approve there.
    let st = send(&app_r, call("POST", &path(""), Some(json!({ "walletAddress": ase.buyer() })), Some(&cookie))).await;
    assert_eq!(st.status, StatusCode::OK, "{}", st.text());
    assert_eq!(st.json()["step"], "redirect");
    assert_eq!(st.json()["redirect"], format!("{}/interact/1", ase.base));
    let (back, hash, interact_ref) = ase.approve();
    assert!(back.starts_with(&format!("{APP}/billing?checkout={checkout}&openPayments=finish&hash=")), "{back}");

    // A wrong hash changes nothing; the right one pays, once.
    let wrong = send(
        &app_r,
        call("POST", &path("/finish"), Some(json!({ "hash": "AAAA", "interactRef": interact_ref })), Some(&cookie)),
    )
    .await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST);
    assert!(s.account(id).await.unwrap().unwrap().paid_until.is_none());
    let done = send(
        &app_r,
        call("POST", &path("/finish"), Some(json!({ "hash": hash, "interactRef": interact_ref })), Some(&cookie)),
    )
    .await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.text());
    assert_eq!(done.json()["status"], "paid");
    let until = s.account(id).await.unwrap().unwrap().paid_until.unwrap();
    let days = (until - time::OffsetDateTime::now_utc()).whole_days();
    assert!((59..=61).contains(&days), "two months: {days} days");
    let again = send(
        &app_r,
        call("POST", &path("/finish"), Some(json!({ "hash": hash, "interactRef": interact_ref })), Some(&cookie)),
    )
    .await;
    assert_eq!(again.status, StatusCode::CONFLICT, "the checkout is paid");
    let state =
        send(&app_r, call("GET", &format!("/api/v1/billing/checkouts/{checkout}"), None, Some(&cookie))).await.json();
    assert_eq!(state["status"], "paid");
    let events = s.billing_events(id).await.unwrap();
    assert_eq!((events.len(), events[0].provider.as_str()), (1, "open-payments"));

    // A wallet that sends less than asked: the checkout stays open, polling and reconciliation do not pay it.
    ase.set_underpay(true);
    let co = send(
        &app_r,
        call(
            "POST",
            "/api/v1/billing/checkouts",
            Some(json!({ "method": "open-payments:wallet", "months": 1 })),
            Some(&cookie),
        ),
    )
    .await
    .json();
    let short = co["checkout"].as_str().unwrap().to_string();
    let p2 = |p: &str| format!("/api/v1/billing/checkouts/{short}/open-payments{p}");
    send(&app_r, call("POST", &p2(""), Some(json!({ "walletAddress": ase.buyer() })), Some(&cookie))).await;
    let (_, hash, interact_ref) = ase.approve();
    let r = send(
        &app_r,
        call("POST", &p2("/finish"), Some(json!({ "hash": hash, "interactRef": interact_ref })), Some(&cookie)),
    )
    .await;
    assert_eq!(r.json()["status"], "open", "{}", r.text());
    let state =
        send(&app_r, call("GET", &format!("/api/v1/billing/checkouts/{short}"), None, Some(&cookie))).await.json();
    assert_eq!(state["status"], "open");
    assert_eq!(s.account(id).await.unwrap().unwrap().paid_until.unwrap(), until);
    // Another account cannot touch this checkout.
    let (_, other) = account_with_session(&s, "fred").await;
    assert_eq!(
        send(&app_r, call("POST", &p2(""), Some(json!({ "walletAddress": ase.buyer() })), Some(&other))).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(ase.signatures().0, 0, "every request the service made was signed and verified");
    std::fs::remove_dir_all(dir).ok();
}

/// The bank stand-ins, shared with the billing conformance tests.
#[path = "../../../billing/tests/support/bank_feeds.rs"]
mod banks;

/// Bank feeds pay bank transfer checkouts.
#[tokio::test]
async fn bank_feeds_pay_bank_transfer_checkouts() {
    // The refund requests for late payments need a database of their own.
    // Each test makes its own database; without a test server it is skipped.
    let Some(s) = store().await else { return };
    let (wise, bunq, revolut) = (
        banks::WiseBank::start().await,
        banks::BunqBank::start().await,
        banks::RevolutBank::start("oa_sand_refresh_9").await,
    );
    let dir = std::env::temp_dir().join(format!("lib-hosted-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = |name: &str, content: &str| {
        std::fs::write(dir.join(name), content).unwrap();
        dir.join(name).display().to_string()
    };
    let key = file("operator.pem", &banks::operator_key_pem());
    let c = config(&[
        ("BILLING_PROVIDERS", "bank-transfer".into()),
        ("BANK_TRANSFER_SCHEME", "sepa".into()),
        ("BANK_TRANSFER_PAYEE", "Example Ltd".into()),
        ("BANK_TRANSFER_IBAN", "DE89370400440532013000".into()),
        ("BANK_TRANSFER_EUR_CENTS_PER_MONTH", "350".into()),
        ("BANK_FEEDS", "wise,bunq,revolut".into()),
        ("WISE_API_BASE", wise.base.clone()),
        ("WISE_TOKEN_FILE", file("wise.token", banks::WISE_TOKEN)),
        ("WISE_PROFILE_ID", banks::WISE_PROFILE.to_string()),
        ("WISE_SCA_KEY_FILE", key.clone()),
        ("BUNQ_API_BASE", bunq.base.clone()),
        ("BUNQ_API_KEY_FILE", file("bunq.key", banks::BUNQ_API_KEY)),
        ("BUNQ_KEY_FILE", key.clone()),
        ("REVOLUT_API_BASE", revolut.base.clone()),
        ("REVOLUT_CLIENT_ID", banks::REVOLUT_CLIENT.into()),
        ("REVOLUT_ISSUER", banks::REVOLUT_ISSUER.into()),
        ("REVOLUT_KEY_FILE", key),
        ("REVOLUT_REFRESH_TOKEN_FILE", file("revolut.token", "oa_sand_refresh_9")),
    ]);
    let feeds = super::jobs::bank_feeds(&c).unwrap();
    assert_eq!(feeds.iter().map(|f| f.id()).collect::<Vec<_>>(), vec!["bunq", "revolut", "wise"]);
    let a = app(s.clone(), c);
    let app_r = super::app::router(a.clone());

    // Four accounts, each with a one-month SEPA checkout (EUR 3.50).
    let mut checkouts = Vec::new();
    for h in ["gwen", "hugo", "ines", "jack"] {
        let (id, cookie) = account_with_session(&s, h).await;
        let co = send(
            &app_r,
            call(
                "POST",
                "/api/v1/billing/checkouts",
                Some(json!({ "method": "bank-transfer:sepa", "months": 1 })),
                Some(&cookie),
            ),
        )
        .await
        .json();
        checkouts.push((id, co["client"]["reference"].as_str().unwrap().to_string()));
    }
    // Paid through Wise, bunq and Revolut; the fourth underpaid.
    wise.credit("WS1", "EUR", "3.50", &format!("Link in Bio {}", checkouts[0].1));
    bunq.pay(501, "3.50", "EUR", &checkouts[1].1);
    revolut.incoming("rv-1", 3.5, "EUR", &checkouts[2].1);
    revolut.incoming("rv-2", 2.0, "EUR", &checkouts[3].1);

    super::jobs::poll_bank_feeds(&a, &feeds).await;
    for (id, _) in &checkouts[..3] {
        assert!(s.account(*id).await.unwrap().unwrap().paid_until.is_some(), "paid from a feed");
    }
    assert!(s.account(checkouts[3].0).await.unwrap().unwrap().paid_until.is_none(), "an underpayment is not applied");
    let paid = s.account(checkouts[0].0).await.unwrap().unwrap().paid_until;
    // A second poll sees the same credits again (overlapping windows) and changes nothing.
    super::jobs::poll_bank_feeds(&a, &feeds).await;
    assert_eq!(s.account(checkouts[0].0).await.unwrap().unwrap().paid_until, paid, "applied once");
    for (id, _) in &checkouts[..3] {
        assert_eq!(s.billing_events(*id).await.unwrap().len(), 1);
    }
    for f in ["wise", "bunq", "revolut"] {
        let row = s.bank_feed(f).await.unwrap().unwrap();
        assert!(row.cursor.is_some() && row.last_error.is_none(), "{f}");
    }
    assert!(s.bank_feed("bunq").await.unwrap().unwrap().state["installationToken"].is_string());
    let audit = s.audit_log(Some("bank-transfer"), 50).await.unwrap();
    assert!(
        audit
            .iter()
            .any(|e| e.actor == "worker:bank-feed:revolut" && e.details["short"].as_array().unwrap().len() == 1)
    );
    // A failing feed keeps its cursor and reports why; the console shows that, never the feed's stored state.
    bunq.forge(true);
    super::jobs::poll_bank_feeds(&a, &feeds).await;
    assert!(s.bank_feed("bunq").await.unwrap().unwrap().last_error.is_some());
    let admin = super::admin::router(a.clone());
    let o = send(&admin, admin_call("GET", "/api/v1/admin/overview", None)).await.json();
    let rows = o["bankFeeds"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().all(|r| r.get("state").is_none() && r.get("cursor").is_none()));
    assert_eq!(o["switches"]["bankFeeds"], json!(["bunq", "revolut", "wise"]));
    std::fs::remove_dir_all(dir).ok();
}

/// Refund requests for unapplied payments.
#[tokio::test]
async fn refund_requests_for_unapplied_payments() {
    // The card payments and refunds need a database of their own.
    // Each test makes its own database; without a test server it is skipped.
    let Some(s) = store().await else { return };
    let a = app(s.clone(), config(&[]));
    let app_r = super::app::router(a.clone());
    let admin = super::admin::router(a.clone());
    let (id, cookie) = account_with_session(&s, "kate").await;
    let now = time::OffsetDateTime::now_utc();
    let credit = |event: &'static str, unapplied: bool| link_in_bio_store::PeriodChange {
        account_id: id,
        provider: "chain-payments",
        provider_event: event,
        kind: "purchase",
        months: 3,
        amount_pence: 900,
        evidence: json!({ "unapplied": unapplied, "digest": format!("D-{event}"), "payer": "0x2", "coinType": "0x2::sui::SUI", "amount": "5500000000" }),
        checkout: None,
        checkout_id: None,
        refund_of: None,
    };
    s.change_period(&credit("paid:s1", false), now).await.unwrap();
    s.change_period(&credit("unapplied:w1", true), now).await.unwrap().unwrap();
    let credited = s.change_period(&credit("unapplied:w-old", true), now).await.unwrap().unwrap();
    let events = s.billing_events(id).await.unwrap();
    let find = |key: &str| events.iter().find(|e| e.provider_event == key).unwrap().id;
    let (paid, late, old) = (find("paid:s1"), find("unapplied:w1"), find("unapplied:w-old"));
    sqlx::query("UPDATE lib.billing_events SET created_at = now() - interval '31 days' WHERE id = $1")
        .bind(old)
        .execute(s.pool())
        .await
        .unwrap();

    let b = send(&app_r, call("GET", "/api/v1/billing", None, Some(&cookie))).await.json();
    let ev = |b: &Value, e: uuid::Uuid| {
        b["events"].as_array().unwrap().iter().find(|x| x["id"] == json!(e)).unwrap().clone()
    };
    assert_eq!(ev(&b, late)["unapplied"], true);
    assert!(ev(&b, late)["refundableUntil"].is_string());
    assert!(ev(&b, paid)["refundableUntil"].is_null(), "a payment that bought its checkout is not refundable here");
    assert!(ev(&b, old)["refundableUntil"].is_null(), "past 30 days");

    let ask = |e: uuid::Uuid, body: Option<Value>, cookie: &str| {
        call("POST", &format!("/api/v1/billing/events/{e}/refund-request"), body, Some(cookie)).into_parts()
    };
    let req = |e: uuid::Uuid, body: Option<Value>, cookie: &str| {
        let (p, b) = ask(e, body, cookie);
        Request::from_parts(p, b)
    };
    assert_eq!(send(&app_r, req(paid, None, &cookie)).await.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(send(&app_r, req(old, None, &cookie)).await.status, StatusCode::UNPROCESSABLE_ENTITY);
    let (_, other) = account_with_session(&s, "liam").await;
    assert_eq!(send(&app_r, req(late, None, &other)).await.status, StatusCode::NOT_FOUND, "only the account's own");
    let made = send(&app_r, req(late, Some(json!({ "reason": "I paid twice in two tabs" })), &cookie)).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
    let request = made.json()["refundRequest"].as_str().unwrap().to_string();
    assert_eq!(send(&app_r, req(late, None, &cookie)).await.status, StatusCode::CONFLICT, "one open request");
    let b = send(&app_r, call("GET", "/api/v1/billing", None, Some(&cookie))).await.json();
    assert_eq!(ev(&b, late)["refundRequest"]["status"], "open");
    assert!(ev(&b, late)["refundableUntil"].is_null());

    // The console's queue shows what the refund must match; recording it takes the months back once.
    let q = send(&admin, admin_call("GET", "/api/v1/admin/refund-requests", None)).await.json();
    let rows = q["requests"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    let line = &rows[0]["lines"][0];
    assert_eq!(
        (rows[0]["handle"].as_str(), rows[0]["kind"].as_str(), line["months"].as_i64()),
        (Some("kate"), Some("unapplied"), Some(3))
    );
    // The same coin and the whole amount, back to the payer.
    assert_eq!((line["amountMinor"].as_i64(), line["unit"].as_str()), (Some(5_500_000_000), Some("0x2::sui::SUI")));
    assert_eq!(
        (line["destination"]["digest"].as_str(), line["destination"]["payer"].as_str()),
        (Some("D-unapplied:w1"), Some("0x2"))
    );
    let path = format!("/api/v1/admin/refund-requests/{request}/refunded");
    assert_eq!(
        send(&admin, admin_call("POST", &path, Some(json!({ "reference": " " })))).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let done = send(
        &admin,
        admin_call("POST", &path, Some(json!({ "reference": "9xRefundDigest", "note": "sent from the recipient" }))),
    )
    .await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.text());
    assert_eq!(done.json()["request"]["status"], "refunded");
    let until = s.account(id).await.unwrap().unwrap().paid_until.unwrap();
    assert_eq!(until, credited - link_in_bio_store::MONTH * 3, "three months taken back");
    assert_eq!(
        send(&admin, admin_call("POST", &path, Some(json!({ "reference": "again" })))).await.status,
        StatusCode::CONFLICT
    );
    assert_eq!(s.account(id).await.unwrap().unwrap().paid_until.unwrap(), until, "once");
    let refunds: Vec<_> = s.billing_events(id).await.unwrap().into_iter().filter(|e| e.kind == "refund").collect();
    assert_eq!((refunds.len(), refunds[0].months, refunds[0].amount_pence), (1, -3, -900));
    let b = send(&app_r, call("GET", "/api/v1/billing", None, Some(&cookie))).await.json();
    assert_eq!(ev(&b, late)["refundRequest"]["refundReference"], "9xRefundDigest");
    assert!(
        send(&admin, admin_call("GET", "/api/v1/admin/refund-requests", None)).await.json()["requests"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        send(&admin, admin_call("GET", "/api/v1/admin/refund-requests?status=refunded", None)).await.json()["requests"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    // Every step is in the audit log.
    let audit: Vec<String> =
        s.audit_log(Some(&id.to_string()), 50).await.unwrap().into_iter().map(|e| e.action).collect();
    assert!(
        audit.contains(&"refund-requested".to_string()) && audit.contains(&"refund-recorded".to_string()),
        "{audit:?}"
    );
}

/// A Square notification signed as Square signs it (for the app's registered notification URL).
fn square_hook(key: &str, body: &Value) -> Request<Body> {
    let bytes = serde_json::to_vec(body).unwrap();
    let sig = link_in_bio_billing::square::signature(key, &format!("{APP}/api/v1/webhooks/square"), &bytes);
    Request::post("/api/v1/webhooks/square")
        .header(link_in_bio_billing::square::SIGNATURE_HEADER, sig)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(bytes))
        .unwrap()
}

/// A Square payment notification body for an order.
fn square_payment(event: &str, order: &str, amount: u64) -> Value {
    json!({ "type": "payment.updated", "event_id": event, "data": { "object": { "payment": {
        "id": format!("P-{event}"), "order_id": order, "status": "COMPLETED", "amount_money": { "amount": amount, "currency": "GBP" } } } } })
}

/// A Square refund notification body for an order.
fn square_refund(id: &str, order: &str, amount: u64) -> Value {
    json!({ "type": "refund.updated", "event_id": format!("E-{id}"), "data": { "object": { "refund": {
        "id": id, "order_id": order, "status": "COMPLETED", "amount_money": { "amount": amount, "currency": "GBP" } } } } })
}

/// Card payments apply only when they cover the checkout and refunds take months pro rata.
#[tokio::test]
async fn card_payments_apply_only_when_they_cover_the_checkout_and_refunds_take_months_pro_rata() {
    // The account budgets need a database of their own.
    // Each test makes its own database; without a test server it is skipped.
    let Some(s) = store().await else { return };
    let dir = std::env::temp_dir().join(format!("lib-square-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("token"), "t").unwrap();
    std::fs::write(dir.join("sig"), "sk").unwrap();
    let a = app(
        s.clone(),
        config(&[
            ("BILLING_PROVIDERS", "square".into()),
            ("SQUARE_LOCATION_ID", "L1".into()),
            ("SQUARE_ACCESS_TOKEN_FILE", dir.join("token").display().to_string()),
            ("SQUARE_SIGNATURE_KEY_FILE", dir.join("sig").display().to_string()),
        ]),
    );
    let app_r = super::app::router(a.clone());
    let (id, _) = account_with_session(&s, "dora").await;
    let checkout = uuid::Uuid::new_v4();
    let n = time::OffsetDateTime::now_utc();
    s.create_checkout(&link_in_bio_store::Checkout {
        id: checkout,
        account_id: id,
        provider: "square".into(),
        provider_ref: "ORD12".into(),
        method: "square:card".into(),
        months: 12,
        amount_pence: 3600,
        status: "open".into(),
        country_declared: Some("GB".into()),
        country_request: Some("GB".into()),
        created_at: n,
        completed_at: None,
        fee_fixed_pence: None,
        fee_percent_bps: None,
    })
    .await
    .unwrap();
    let not_covering = |s: Store| async move {
        s.audit_log(Some(&id.to_string()), 50)
            .await
            .unwrap()
            .iter()
            .filter(|e| e.action == "payment-not-covering")
            .count()
    };

    // A genuine notification that paid less than the checkout: acknowledged, not applied, audited once.
    for _ in 0..2 {
        let r = send(&app_r, square_hook("sk", &square_payment("E1", "ORD12", 1200))).await;
        assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    }
    assert_eq!(s.checkout(checkout).await.unwrap().unwrap().status, "open");
    assert!(s.account(id).await.unwrap().unwrap().paid_until.is_none());
    assert_eq!(not_covering(s.clone()).await, 1, "audited once, however often it is sent");

    // The whole amount: paid for 12 months.
    assert_eq!(
        send(&app_r, square_hook("sk", &square_payment("E2", "ORD12", 3600))).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(s.checkout(checkout).await.unwrap().unwrap().status, "paid");
    let months_left = |s: Store| async move {
        let until = s.account(id).await.unwrap().unwrap().paid_until.unwrap();
        ((until - time::OffsetDateTime::now_utc()).whole_milliseconds() as f64 / 2_629_800_000.0).round() as i64
    };
    assert_eq!(months_left(s.clone()).await, 12);

    // Refunds, pro rata and rounded down over the running total: 1000 of 3600 takes 3 months; another 2600 (the whole
    // amount together) takes the other 9; the same refund again changes nothing; more than was paid takes nothing more.
    send(&app_r, square_hook("sk", &square_refund("R1", "ORD12", 1000))).await;
    assert_eq!(months_left(s.clone()).await, 9);
    send(&app_r, square_hook("sk", &square_refund("R1", "ORD12", 1000))).await;
    assert_eq!(months_left(s.clone()).await, 9, "one refund applies once");
    send(&app_r, square_hook("sk", &square_refund("R2", "ORD12", 2600))).await;
    let a_row = s.account(id).await.unwrap().unwrap();
    assert!(a_row.paid_until.unwrap() <= time::OffsetDateTime::now_utc() + time::Duration::minutes(1), "all 12 back");
    send(&app_r, square_hook("sk", &square_refund("R3", "ORD12", 500))).await;
    let events = s.billing_events(id).await.unwrap();
    let taken: i32 = events.iter().filter(|e| e.kind == "refund").map(|e| -e.months).sum();
    assert_eq!(taken, 12, "never more than the purchase bought");
    assert_eq!(events.iter().filter(|e| e.kind == "refund").count(), 3);
    let _ = std::fs::remove_dir_all(dir);
}

/// An account has change budgets but can always remove links.
#[tokio::test]
async fn an_account_has_change_budgets_but_can_always_remove_links() {
    // Each test makes its own database; without a test server it is skipped.
    let Some(s) = store().await else { return };
    let a =
        app(s.clone(), config(&[("CHANGES_PER_ACCOUNT_HOUR", "3".into()), ("NEW_LINKS_PER_ACCOUNT_DAY", "4".into())]));
    let app_r = super::app::router(a.clone());
    let (id, cookie) = account_with_session(&s, "erin").await;
    s.set_flags(id, false, true, true, &[]).await.unwrap();
    let publish = |urls: &[&str], title: &str| {
        let items: Vec<Value> = urls
            .iter()
            .map(|u| json!({ "kind": "link", "id": u.trim_start_matches("https://").trim_end_matches(".example/"), "title": title, "url": u }))
            .collect();
        let doc = json!({ "schema": 1, "identity": { "displayName": "erin", "handle": "erin" }, "items": items });
        let app_r = app_r.clone();
        let cookie = cookie.clone();
        async move {
            assert_eq!(
                send(&app_r, call("PUT", "/api/v1/page", Some(doc), Some(&cookie))).await.status,
                StatusCode::OK
            );
            send(&app_r, call("POST", "/api/v1/page/publish", None, Some(&cookie))).await
        }
    };
    let (one, two, three, four, five) = (
        "https://one.example/",
        "https://two.example/",
        "https://three.example/",
        "https://four.example/",
        "https://five.example/",
    );
    // Three new links: within the day's four, one publish of the hour's three.
    assert_eq!(publish(&[one, two, three], "L").await.status, StatusCode::OK);
    // Two more would make five new links today: refused with the limit and when it resets; the draft is kept.
    let r = publish(&[one, two, three, four, five], "L").await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.text());
    assert!(r.json()["error"].as_str().unwrap().contains("NEW_LINKS_PER_ACCOUNT_DAY"), "{}", r.text());
    assert!(r.headers.get(header::RETRY_AFTER).is_some());
    let page = send(&app_r, call("GET", "/api/v1/page", None, Some(&cookie))).await.json();
    assert_eq!(page["changed"], true, "the draft is kept");
    assert_eq!(page["draft"]["items"].as_array().unwrap().len(), 5);
    // Removing a link is always possible (and is not counted).
    assert_eq!(publish(&[one, three], "L").await.status, StatusCode::OK);
    // One new link: the fourth of the day, the second publish of the hour.
    assert_eq!(publish(&[one, three, four], "L").await.status, StatusCode::OK);
    // A changed title adds no link: the third publish.
    assert_eq!(publish(&[one, three, four], "M").await.status, StatusCode::OK);
    // A fourth publish this hour is refused; picture uploads count with publishes.
    let r = publish(&[one, three, four], "N").await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(r.json()["error"].as_str().unwrap().contains("CHANGES_PER_ACCOUNT_HOUR"), "{}", r.text());
    let up = Request::post("/api/v1/page/avatar")
        .header(header::HOST, "app.example.link")
        .header(header::ORIGIN, APP)
        .header("x-link-in-bio-request", "1")
        .header(header::COOKIE, &cookie)
        .body(Body::from(vec![0u8; 16]))
        .unwrap();
    let r = send(&app_r, up).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.text());
    assert!(r.json()["error"].as_str().unwrap().contains("changes (publishes and picture uploads)"));
    // Hiding a link, and then unpublishing, still work past every budget.
    let hidden = json!({ "schema": 1, "identity": { "displayName": "erin", "handle": "erin" }, "items": [
        { "kind": "link", "id": "one", "title": "M", "url": one },
        { "kind": "link", "id": "three", "title": "M", "url": three, "hidden": true },
        { "kind": "link", "id": "four", "title": "M", "url": four },
    ] });
    assert_eq!(send(&app_r, call("PUT", "/api/v1/page", Some(hidden), Some(&cookie))).await.status, StatusCode::OK);
    let r = send(&app_r, call("POST", "/api/v1/page/publish", None, Some(&cookie))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(
        send(&app_r, call("POST", "/api/v1/page/unpublish", None, Some(&cookie))).await.status,
        StatusCode::NO_CONTENT
    );
    let audit: Vec<String> =
        s.audit_log(Some(&id.to_string()), 50).await.unwrap().into_iter().map(|e| e.action).collect();
    assert!(audit.contains(&"unpublish".to_string()), "an unpublish is in the audit log: {audit:?}");
    // The console shows the preset and the values in effect.
    let o = send(&super::admin::router(a), admin_call("GET", "/api/v1/admin/overview", None)).await.json();
    assert_eq!(o["accountLimits"], json!({ "preset": "standard", "changesPerHour": 3, "newLinksPerDay": 4 }));
}

/// Lookup mode never updates lists and rechecks only links on published pages.
#[tokio::test]
async fn lookup_mode_never_updates_lists_and_rechecks_only_links_on_published_pages() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    // The refunds on request need a database of their own.
    // Each test makes its own database; without a test server it is skipped.
    let Some(s) = store().await else { return };
    // A Web Risk stand-in counting lookups and list updates.
    let lookups = Arc::new(AtomicUsize::new(0));
    let diffs = Arc::new(AtomicUsize::new(0));
    let (l2, d2) = (lookups.clone(), diffs.clone());
    let stub = Router::new()
        .route(
            "/v1/uris:search",
            axum::routing::get(move || {
                let l = l2.clone();
                async move {
                    l.fetch_add(1, Ordering::SeqCst);
                    axum::Json(json!({}))
                }
            }),
        )
        .route(
            "/v1/threatLists:computeDiff",
            axum::routing::get(move || {
                let d = d2.clone();
                async move {
                    d.fetch_add(1, Ordering::SeqCst);
                    axum::Json(json!({}))
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, stub).await.unwrap() });
    let key = std::env::temp_dir().join(format!("lib-webrisk-{}", uuid::Uuid::new_v4().simple()));
    std::fs::write(&key, "test-key").unwrap();
    let c = config(&[("WEB_RISK_KEY_FILE", key.display().to_string())]);
    assert_eq!(c.web_risk_mode, super::WebRiskMode::Lookup, "lookup is the default");
    let mut a = App::new(s.clone(), c, Duration::from_millis(200)).unwrap();
    assert!(a.screener.update.is_none(), "no list is built in lookup mode");
    a.screener.lookup.as_mut().unwrap().endpoint = format!("http://{addr}/v1/uris:search");
    let a: Shared = Arc::new(a);
    let app_r = super::app::router(a.clone());

    // A published page shows one link and hides another; a third is in the draft only.
    let (id, cookie) = account_with_session(&s, "hana").await;
    s.set_flags(id, false, true, true, &[]).await.unwrap();
    let doc =
        |items: Value| json!({ "schema": 1, "identity": { "displayName": "hana", "handle": "hana" }, "items": items });
    let shown = json!({ "kind": "link", "id": "a", "title": "A", "url": "https://shown.example/" });
    let hidden = json!({ "kind": "link", "id": "b", "title": "B", "url": "https://hidden.example/", "hidden": true });
    assert_eq!(
        send(&app_r, call("PUT", "/api/v1/page", Some(doc(json!([shown, hidden]))), Some(&cookie))).await.status,
        StatusCode::OK
    );
    assert_eq!(send(&app_r, call("POST", "/api/v1/page/publish", None, Some(&cookie))).await.status, StatusCode::OK);
    assert_eq!(lookups.load(Ordering::SeqCst), 1, "the shown link was looked up at publish time");
    let draft_only = json!({ "kind": "link", "id": "c", "title": "C", "url": "https://draft.example/" });
    assert_eq!(
        send(&app_r, call("PUT", "/api/v1/page", Some(doc(json!([shown, hidden, draft_only]))), Some(&cookie)))
            .await
            .status,
        StatusCode::OK
    );
    for u in ["https://hidden.example/", "https://draft.example/"] {
        s.put_screen(u, "clean", "webrisk", "", time::OffsetDateTime::now_utc(), time::OffsetDateTime::now_utc())
            .await
            .unwrap();
    }
    // Everything is due: the worker rechecks the shown link only, and asks for no list.
    sqlx::query("UPDATE lib.link_screens SET next_check_at = now() - interval '1 minute'")
        .execute(s.pool())
        .await
        .unwrap();
    let mut schedule = super::jobs::Schedule::default();
    super::jobs::update_web_risk(&a, &mut schedule).await;
    super::jobs::rescreen(&a, 100).await;
    assert_eq!(lookups.load(Ordering::SeqCst), 2, "one recheck: the link a published page shows");
    assert_eq!(diffs.load(Ordering::SeqCst), 0, "no computeDiff call in lookup mode");
    let screens = s
        .screens(
            &["https://shown.example/", "https://hidden.example/", "https://draft.example/"]
                .map(|u| link_in_bio_store::sha256(u.as_bytes())),
        )
        .await
        .unwrap();
    let week = time::OffsetDateTime::now_utc() + time::Duration::days(6);
    assert!(screens.iter().all(|x| x.next_check_at > week), "rechecked weekly, the others deferred a week");
    let _ = std::fs::remove_file(key);
}

/// Refunds on request net of fees matched or recorded exactly.
#[tokio::test]
async fn refunds_on_request_net_of_fees_matched_or_recorded_exactly() {
    // Each test makes its own database; without a test server it is skipped.
    let Some(s) = store().await else { return };
    let dir = std::env::temp_dir().join(format!("lib-square-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("token"), "t").unwrap();
    std::fs::write(dir.join("sig"), "sk").unwrap();
    let a = app(
        s.clone(),
        config(&[
            ("BILLING_PROVIDERS", "square".into()),
            ("SQUARE_LOCATION_ID", "L1".into()),
            ("SQUARE_ACCESS_TOKEN_FILE", dir.join("token").display().to_string()),
            ("SQUARE_SIGNATURE_KEY_FILE", dir.join("sig").display().to_string()),
            // Square's fees are configured as nothing now; the checkouts recorded 25p + 1.4 % when they were made, and
            // those are what a refund's fee share uses.
            ("SQUARE_FIXED_PENCE", "0".into()),
            ("SQUARE_PERCENT_BPS", "0".into()),
        ]),
    );
    let app_r = super::app::router(a.clone());
    let admin = super::admin::router(a.clone());
    let (id, cookie) = account_with_session(&s, "gwen").await;
    let checkout = |order: &'static str| {
        let s = s.clone();
        async move {
            let c = uuid::Uuid::new_v4();
            s.create_checkout(&link_in_bio_store::Checkout {
                id: c,
                account_id: id,
                provider: "square".into(),
                provider_ref: order.into(),
                method: "square:card".into(),
                months: 12,
                amount_pence: 3600,
                status: "open".into(),
                country_declared: Some("GB".into()),
                country_request: Some("GB".into()),
                created_at: time::OffsetDateTime::now_utc(),
                completed_at: None,
                fee_fixed_pence: Some(25),
                fee_percent_bps: Some(140),
            })
            .await
            .unwrap();
            c
        }
    };
    let months_left = |s: Store| async move {
        let until = s.account(id).await.unwrap().unwrap().paid_until.unwrap();
        ((until - time::OffsetDateTime::now_utc()).whole_milliseconds() as f64 / 2_629_800_000.0).round() as i64
    };
    let actions = |s: Store| async move {
        s.audit_log(None, 200).await.unwrap().into_iter().map(|e| e.action).collect::<Vec<_>>()
    };

    // (a) Cancel within 14 days: £36 back less the day begun (10p) and Square's fee share (25p + 1.4 %: 76p).
    checkout("ORD20").await;
    send(&app_r, square_hook("sk", &square_payment("P20", "ORD20", 3600))).await;
    assert_eq!(months_left(s.clone()).await, 12);
    let r = send(&app_r, call("GET", "/api/v1/billing/refunds", None, Some(&cookie))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let offer = &r.json()["cancel"][0];
    let line = &offer["offer"]["lines"][0];
    assert_eq!(
        (line["months"].as_u64(), line["daysUsed"].as_u64(), line["feeMinor"].as_u64()),
        (Some(12), Some(1), Some(76))
    );
    assert_eq!(
        (line["amountMinor"].as_u64(), line["amount"].as_str(), line["unit"].as_str()),
        (Some(3514), Some("35.14"), Some("GBP"))
    );
    let purchase = offer["purchase"].clone();
    let ask = |body: Value| {
        let app_r = app_r.clone();
        let cookie = cookie.clone();
        async move { send(&app_r, call("POST", "/api/v1/billing/refund-requests", Some(body), Some(&cookie))).await }
    };
    let r = ask(json!({ "kind": "cancel", "purchase": purchase, "reason": "changed my mind" })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let first = r.json()["refundRequest"].as_str().unwrap().to_string();
    assert_eq!(
        ask(json!({ "kind": "cancel", "purchase": purchase })).await.status,
        StatusCode::CONFLICT,
        "one open request"
    );
    // The console shows exactly what to send and where; nothing is taken back yet.
    let q = send(&admin, admin_call("GET", "/api/v1/admin/refund-requests", None)).await.json();
    let row = &q["requests"][0];
    assert_eq!((row["kind"].as_str(), row["lines"][0]["amountMinor"].as_i64()), (Some("cancel"), Some(3514)));
    assert!(row["lines"][0]["destination"]["how"].as_str().unwrap().contains("Square"));
    assert_eq!(months_left(s.clone()).await, 12);
    // The operator refunds exactly that in Square: the notification closes the request and takes back the 12 months.
    send(&app_r, square_hook("sk", &square_refund("R20", "ORD20", 3514))).await;
    let rr = s.refund_request(first.parse().unwrap()).await.unwrap().unwrap();
    assert_eq!(rr.status, "refunded");
    assert!(
        s.account(id).await.unwrap().unwrap().paid_until.unwrap()
            <= time::OffsetDateTime::now_utc() + time::Duration::minutes(1)
    );
    assert!(actions(s.clone()).await.contains(&"refund-matched".to_string()));

    // (b) Later, unstarted months: a new 12-month purchase has 11 that have not begun; 2 of them come back at what
    // it paid per month (£6) less their fee share (13p), and the operator records the refund by hand.
    checkout("ORD21").await;
    send(&app_r, square_hook("sk", &square_payment("P21", "ORD21", 3600))).await;
    let r = send(&app_r, call("GET", "/api/v1/billing/refunds", None, Some(&cookie))).await.json();
    assert_eq!(r["unstarted"]["months"], 11);
    let r = ask(json!({ "kind": "unstarted", "months": 2 })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    assert_eq!(r.json()["offer"]["lines"][0]["amountMinor"], 587);
    let second = r.json()["refundRequest"].as_str().unwrap().to_string();
    let rec = send(
        &admin,
        admin_call(
            "POST",
            &format!("/api/v1/admin/refund-requests/{second}/refunded"),
            Some(json!({ "reference": "sq-refund-9" })),
        ),
    )
    .await;
    assert_eq!(rec.status, StatusCode::OK, "{}", rec.text());
    assert_eq!(rec.json()["request"]["status"], "refunded");
    assert_eq!(months_left(s.clone()).await, 10, "exactly the two months on the request");

    // A refund no request names (the operator's own £18 in Square): pro rata over everything refunded of the
    // purchase so far, 587 + 1800 of 3600 → 7 months in all, 2 already taken: 5 more.
    send(&app_r, square_hook("sk", &square_refund("R22", "ORD21", 1800))).await;
    assert_eq!(months_left(s.clone()).await, 5);
    // With a request open, a refund of another amount does not close it: it is audited and taken pro rata.
    let r = ask(json!({ "kind": "unstarted", "months": 1 })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let third = r.json()["refundRequest"].as_str().unwrap().to_string();
    send(&app_r, square_hook("sk", &square_refund("R23", "ORD21", 100))).await;
    assert!(actions(s.clone()).await.contains(&"refund-not-matching-request".to_string()));
    assert_eq!(s.refund_request(third.parse().unwrap()).await.unwrap().unwrap().status, "open");
    assert_eq!(months_left(s.clone()).await, 4, "2487 of 3600 is 8 months in all: one more");
    // The account holder withdraws it; the operator may decline another.
    let w =
        send(&app_r, call("POST", &format!("/api/v1/billing/refund-requests/{third}/withdraw"), None, Some(&cookie)))
            .await;
    assert_eq!(w.status, StatusCode::NO_CONTENT, "{}", w.text());
    let r = ask(json!({ "kind": "unstarted", "months": 1 })).await;
    let fourth = r.json()["refundRequest"].as_str().unwrap().to_string();
    let d = send(
        &admin,
        admin_call(
            "POST",
            &format!("/api/v1/admin/refund-requests/{fourth}/declined"),
            Some(json!({ "reason": "test" })),
        ),
    )
    .await;
    assert_eq!(d.status, StatusCode::OK, "{}", d.text());
    assert_eq!(months_left(s.clone()).await, 4, "nothing taken back for a request withdrawn or declined");
    let all = actions(s.clone()).await;
    for step in ["refund-requested", "refund-recorded", "refund-withdrawn", "refund-declined"] {
        assert!(all.contains(&step.to_string()), "{step} is audited");
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// The console starts without any key and shows the switches.
#[tokio::test]
async fn the_console_starts_without_any_key_and_shows_the_switches() {
    // Each test makes its own database; without a test server it is skipped.
    let Some(s) = store().await else { return };
    let env: Vec<(&str, &str)> = vec![
        ("PAGES_DOMAIN", "example.link"),
        ("APP_HOST", "app.example.link"),
        ("BILLING_PROVIDERS", "chain-payments,square"),
        ("CHAIN_PAYMENTS_METHODS", "sui-testnet:SUI=SUI"),
        ("CHAIN_PAYMENTS_ORIGIN", "https://cp.example.org"),
        ("CHAIN_PAYMENTS_MERCHANT_API", "http://cp.invalid"),
        ("CHAIN_PAYMENTS_PUBLIC_API", "http://cp.invalid"),
        ("SQUARE_LOCATION_ID", "L1"),
        ("WEB_RISK_KEY_FILE", "/nonexistent/web-risk"),
    ];
    let get = |k: &str| env.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string());
    // No key file exists, and none is named for the providers: the console builds anyway, and builds no provider.
    let c = HostedConfig::from_env_with(get, super::Keys::DisplayOnly).unwrap();
    let a = app(s, c);
    assert!(a.billing.provider("chain-payments").is_none() && a.billing.provider("square").is_none());
    assert!(a.screener.lookup.is_none() && a.screener.update.is_none());
    let admin = super::admin::router(a);
    let o = send(&admin, admin_call("GET", "/api/v1/admin/overview", None)).await;
    assert_eq!(o.status, StatusCode::OK, "{}", o.text());
    let sw = &o.json()["switches"];
    assert_eq!(sw["webRisk"], true);
    assert_eq!(o.json()["webRisk"]["confirmMonthlyCap"], 0, "no billed Web Risk call by default");
    assert_eq!(sw["billingProviders"], json!(["chain-payments", "manual", "square"]));
}
