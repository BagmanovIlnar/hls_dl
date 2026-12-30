// HLS (m3u8) downloader for signed-URL streams (h=/e= token params): master+media
// playlists, relative-URL resolution keeps per-segment tokens, fMP4 init+segments
// concat = playable mp4 (TS segments concat = playable .ts).
// ponytail: AES-128 (#EXT-X-KEY) / live playlists unsupported — add key fetch +
// AES-128-CTR decrypt per segment if such a stream ever shows up.
use axum::{
    extract::Extension,
    body::Body,
    extract::{Path as AxumPath, Query, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::{any, get, post},
    Json, Router,
};
use std::path::Path;
use futures::StreamExt;
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, LazyLock, Mutex,
    },
    time::Duration,
};
use tokio::io::AsyncWriteExt;
use url::Url;

const UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

enum JobState {
    Queued,
    Running,
    Done(String), // finished filename
    Failed(String),
}

struct Job {
    done: AtomicU64,  // segments written
    total: AtomicU64, // segments total
    bytes: AtomicU64,
    cancel: AtomicBool,
    paused: AtomicBool, // пауза одного задания
    child: Mutex<Option<tokio::process::Child>>, // youtube: yt-dlp, отменяется киллом
    quality: AtomicU64, // 0 = авто
    url: Mutex<String>,
    st: Mutex<JobState>,
    req: Mutex<Option<NewJob>>,
}

#[derive(Clone)]
struct App {
    auth: Arc<Auth>,
    client: reqwest::Client,
    jobs: Arc<Mutex<HashMap<u64, Arc<Job>>>>,
    parallel: Arc<AtomicUsize>, // одновременных загрузок (настройка)
    paused_all: Arc<AtomicBool>, // глобальная пауза всех загрузок
    db: Arc<Mutex<rusqlite::Connection>>,
    out: PathBuf,
}

#[derive(Deserialize)]
struct ProbeReq {
    url: String,
    #[serde(default)]
    referer: String,
    #[serde(default)]
    cookie: String,
}

#[derive(Deserialize, Clone)]
struct NewJob {
    url: String,
    #[serde(default)]
    referer: String, // hotlink protection: defaults to playlist origin
    #[serde(default)]
    quality: Option<u64>, // e.g. 720; None = best available
    #[serde(default)]
    format: Option<String>, // "mp4"/"mkv"/"ts"/"mp3"; None = как есть
    #[serde(default)]
    dir: Option<String>, // подкаталог в downloads/ (WebDAV)
    #[serde(default)]
    cookie: String,
    #[serde(default)]
    name: Option<String>, // итоговое имя файла; расширение подставится от контейнера
}

// итоговое имя из запроса: чистим мусор, расширение берём от фактического контейнера
// откуда скачано: таблица sources file→url (последняя запись выигрывает)
fn record_source(app: &App, file: &str, url: &str) {
    let _ = app.db.lock().unwrap().execute("INSERT OR REPLACE INTO sources(file, url) VALUES (?1, ?2)", (file, url));
}

#[derive(Deserialize)]
struct SetSource {
    path: String,
    url: String,
}

async fn source_set(State(app): State<App>, Extension(ctx): Extension<UserCtx>, Json(req): Json<SetSource>) -> Response {
    match safe_rel(&req.path) {
        Ok(rel) => {
            let f = rel.to_string_lossy().to_string();
            if let Some(r) = scope_err(&ctx, &rel) { return r; }
            if !app.out.join(&rel).is_file() {
                return (StatusCode::NOT_FOUND, "нет такого файла").into_response();
            }
            record_source(&app, &f, req.url.trim());
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
    }
}

// ближайший «привычный» ярлык качества: ABR-варианты бывают 486/1078 и т.п.
fn res_label(h: u64) -> String {
    for b in [144u64, 240, 360, 480, 576, 720, 1080, 1440, 2160, 4320] {
        let next: u64 = match b { 144 => 240, 240 => 360, 360 => 480, 480 => 576, 576 => 720, 720 => 1080, 1080 => 1440, 1440 => 2160, _ => 4320 };
        let mid = b + (next.saturating_sub(b)) / 2;
        if h < mid { return format!("{b}p"); }
    }
    "4320p".into()
}

async fn source_info(State(app): State<App>, Extension(ctx): Extension<UserCtx>, axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>) -> Response {
    let Ok(rel) = safe_rel(q.get("path").map(String::as_str).unwrap_or("")) else {
        return (StatusCode::BAD_REQUEST, "bad path").into_response();
    };
    if let Some(r) = scope_err(&ctx, &rel) { return r; }
    let target = rel.to_string_lossy().to_string();
    let url = app
        .db
        .lock()
        .unwrap()
        .query_row("SELECT url FROM sources WHERE file = ?1", [&target], |r| r.get::<_, String>(0))
        .unwrap_or_default();
    // разрешение — из самого файла (ffprobe видеопотока), чтобы отображалась
    // правда о скачанном, а не запрос пользователя
    let mut res = String::new();
    if let Ok(out) = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tokio::process::Command::new("ffprobe")
            .args(["-v", "error", "-select_streams", "v:0", "-show_entries", "stream=width,height", "-of", "csv=p=0"])
            .arg(app.out.join(&rel))
            .output(),
    ).await
    {
        let Ok(out) = out else { return Json(json!({ "url": url, "res": res })).into_response() };
        let t = String::from_utf8_lossy(&out.stdout);
        // контейнерный ffprobe на mpeg-ts может напечатать строку дважды — берём первую
        let mut it = t.lines().next().unwrap_or("").trim().split(',');
        match (it.next(), it.next().and_then(|h| h.trim().parse::<u64>().ok())) {
            (Some(_w), Some(h)) => res = res_label(h),
            _ => eprintln!(
                "source res: ffprobe rc={} out={:?} err={:?}",
                out.status.code().unwrap_or(-1),
                &t.chars().take(60).collect::<String>(),
                String::from_utf8_lossy(&out.stderr).chars().take(160).collect::<String>()
            ),
        }
    }
    Json(json!({ "url": url, "res": res })).into_response()
}

fn apply_name(app: &App, filename: &str, want: &Option<String>) -> Result<String, String> {
    let Some(want) = want.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(filename.to_string());
    };
    let path = Path::new(filename);
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
    let dir = path.parent().unwrap_or(Path::new("")).to_path_buf();
    // пользователь мог ввести со своим расширением — выкидываем известные контейнеры
    let mut base: String = want.chars().take(120).collect();
    if let Some((stem, tail)) = base.rsplit_once('.') {
        if matches!(tail.to_lowercase().as_str(), "mp4" | "mkv" | "ts" | "mp3" | "m4v" | "mov" | "webm") {
            base = stem.to_string();
        }
    }
    base.retain(|c| !"/\\\0:*?\"<>|".contains(c)); // путь/запрещённое в именах файлов
    if base.is_empty() {
        return Ok(filename.to_string());
    }
    let mut name = if ext.is_empty() { base.clone() } else { format!("{base}.{ext}") };
    let mut n = 2;
    while app.out.join(&dir).join(&name).exists() {
        name = if ext.is_empty() { format!("{base}-{n}") } else { format!("{base}-{n}.{ext}") };
        n += 1;
    }
    let dst = dir.join(&name).to_string_lossy().to_string();
    std::fs::rename(app.out.join(filename), app.out.join(&dst)).map_err(|e| format!("rename: {e}"))?;
    Ok(dst)
}

// ── auth: HTTP Basic на всё; режимы AUTH_MODE=local (users.json+argon2+админка) или ad (LDAP-bind к Samba AD) ──
// AD-логин из формы → (имя для каталога downloads/<имя>, bind DN). Формы — как в LDAP Manager:
// «ilnar», «ilnar@home.arpa», «HOME\ilnar», «CN=ilnar,CN=Users,…» — Samba принимает все, голому имени добавляем @домен
fn ad_login(login: &str, domain: &str) -> (String, String) {
    if !login.contains(['\\', '@', '=']) {
        return (login.to_string(), format!("{login}@{domain}"));
    }
    // ponytail: для DN имя каталога = значение RDN (CN); при CN ≠ sAMAccountName каталог будет другим
    let name = login.rsplit_once('\\').map_or(login, |(_, u)| u); // после «HOME\»
    let name = name.split('@').next().unwrap_or(name); // до «@домена»
    let name = name.split(',').next().unwrap_or(name); // первый RDN
    let name = name.split_once('=').map_or(name, |(_, v)| v); // значение «CN=»
    (name.to_string(), login.to_string())
}

/// HOME.ARPA → DC=HOME,DC=arpa: база поиска в AD по имени домена
fn domain_base(domain: &str) -> String {
    domain.split('.').filter(|l| !l.is_empty()).map(|l| format!("DC={l}")).collect::<Vec<_>>().join(",")
}

/// член ли записи (её memberOf) группы с таким именем: группа сравнивается по первому RDN («CN=Domain Admins,CN=Users,…»), без учёта регистра
fn in_group(member_of: &[String], group: &str) -> bool {
    let cn = format!("cn={}", group.trim().to_ascii_lowercase());
    member_of.iter().any(|g| g.split(',').next().unwrap_or("").trim().to_ascii_lowercase() == cn)
}

/// пользователь с таким учётным именем — член группы? запись ищем по sAMAccountName от базы домена (вход бывает по UPN, своего DN мы не знаем)
fn ad_in_group(c: &mut ldap3::LdapConn, name: &str, group: &str) -> bool {
    use ldap3::{Scope, SearchEntry};
    if name.is_empty() || name.contains(['*', '(', ')', '\\', '\0']) {
        return false; // странное имя — фильтр не строим
    }
    let Ok(rs) = c.search(&domain_base(&std::env::var("AD_DOMAIN").unwrap_or_default()), Scope::Subtree, &format!("(sAMAccountName={name})"), vec!["memberOf"]) else {
        return false;
    };
    // своей записи может не быть или memberOf пуст — это «не админ», а не сбой
    let groups = rs.success().map(|(es, _)| es.into_iter().next().map(|e| SearchEntry::construct(e).attrs.remove("memberOf").unwrap_or_default()).unwrap_or_default()).unwrap_or_default();
    in_group(&groups, group)
}

#[cfg(test)]
mod ad_login_tests {
    use super::ad_login;
    #[test]
    fn forms() {
        let d = "HOME.ARPA";
        assert_eq!(ad_login("ilnar", d), ("ilnar".into(), "ilnar@HOME.ARPA".into()));
        assert_eq!(ad_login("ilnar@home.arpa", d), ("ilnar".into(), "ilnar@home.arpa".into()));
        assert_eq!(ad_login("HOME\\ilnar", d), ("ilnar".into(), "HOME\\ilnar".into()));
        assert_eq!(ad_login("CN=ilnar,CN=Users,DC=home,DC=arpa", d), ("ilnar".into(), "CN=ilnar,CN=Users,DC=home,DC=arpa".into()));
    }
}
#[derive(Clone, PartialEq)]
enum AuthMode {
    Local,
    Ad,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct UserRec {
    login: String,
    #[serde(default)] // старые файлы без хэша чинятся на старте (ниже)
    hash: String,
    #[serde(default)]
    admin: bool,
}

#[derive(Clone)]
struct Auth {
    mode: AuthMode,
    users: Arc<Mutex<Vec<UserRec>>>,
    db: Arc<Mutex<rusqlite::Connection>>,
    cache: Arc<Mutex<HashMap<String, (std::time::Instant, bool)>>>, // ad: sha256(login:pass) → (время ок-проверки, администратор), TTL
    sessions: Arc<Mutex<HashMap<String, (UserCtx, std::time::Instant)>>>, // sid → (кто, последний визит), TTL 7 дней
}

const SESSION_TTL: std::time::Duration = std::time::Duration::from_secs(7 * 24 * 3600);

// sid из Cookie-заголовка (без cookie-крейта, одна кука)
fn req_sid(headers: &axum::http::HeaderMap) -> Option<String> {
    let c = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    c.split(';').find_map(|p| p.trim().strip_prefix("sid=").map(|v| v.to_string()))
}

fn new_sid() -> String {
    use argon2::password_hash::rand_core::{OsRng, RngCore};
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[derive(Clone)]
struct UserCtx {
    login: String,
    admin: bool,
}

fn hash_pass(p: &str) -> String {
    use argon2::{password_hash::SaltString, Argon2, PasswordHasher};
    use argon2::password_hash::rand_core::OsRng;
    Argon2::default()
        .hash_password(p.as_bytes(), &SaltString::generate(&mut OsRng))
        .unwrap()
        .to_string()
}

fn verify_pass(hash: &str, p: &str) -> bool {
    use argon2::{Argon2, PasswordHash, PasswordVerifier};
    PasswordHash::new(hash).ok().and_then(|h| Argon2::default().verify_password(p.as_bytes(), &h).ok()).is_some()
}

fn load_users(conn: &rusqlite::Connection) -> Vec<UserRec> {
    let mut st = match conn.prepare("SELECT login, hash, admin FROM users ORDER BY login") {
        Ok(s) => s,
        Err(_) => return vec![],
    };
    st.query_map([], |r| Ok(UserRec { login: r.get(0)?, hash: r.get(1)?, admin: r.get::<_, i64>(2)? != 0 }))
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
}

fn save_users(conn: &rusqlite::Connection, users: &[UserRec]) {
    if let Ok(tx) = conn.unchecked_transaction() {
        let _ = tx.execute("DELETE FROM users", []);
        for u in users {
            let _ = tx.execute("INSERT INTO users(login, hash, admin) VALUES (?1, ?2, ?3)", (&u.login, &u.hash, u.admin as i64));
        }
        let _ = tx.commit();
    }
}

// Basic-заголовок → (логин, пароль); двоеточие в пароле выживает (split_once)
fn parse_basic(header: &str) -> Option<(String, String)> {
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(header.strip_prefix("Basic ")?.trim()).ok()?;
    let cred = String::from_utf8(raw).ok()?;
    let (l, p) = cred.split_once(':')?;
    Some((l.to_string(), p.to_string()))
}

impl Auth {
    async fn check(&self, login: &str, pass: &str) -> Option<UserCtx> {
        if login.is_empty() || pass.is_empty() {
            return None; // пустой пароль в LDAP = анонимный бинд «успех»
        }
        match self.mode {
            AuthMode::Local => {
                // кандидатов клонируем и замок отпускаем ДО argon2 — проверка ~100мс,
                // под замком она бы выстраивала очередь из всех параллельных входов и WebDAV-Basic
                let cands: Vec<_> = {
                    let users = self.users.lock().unwrap();
                    users.iter().filter(|u| u.login == login).map(|u| (u.login.clone(), u.hash.clone(), u.admin)).collect()
                };
                cands
                    .into_iter()
                    .find(|(_, hash, _)| verify_pass(hash, pass))
                    .map(|(l, _, admin)| UserCtx { login: l, admin })
            }
            AuthMode::Ad => {
                use sha2::{Digest, Sha256};
                let (name, dn) = ad_login(login, &std::env::var("AD_DOMAIN").unwrap_or_default());
                let key: String = Sha256::new_with_prefix(format!("{login}:{pass}")).finalize().iter().map(|b| format!("{b:02x}")).collect();
                if let Some((at, admin)) = self.cache.lock().unwrap().get(&key) {
                    if at.elapsed() < std::time::Duration::from_secs(600) {
                        return Some(UserCtx { login: name, admin: *admin });
                    }
                }
                // bind от лица пользователя; администратор — член группы ADMIN_GROUP (по умолчанию «Domain Admins»), как в LDAP Manager
                let group = std::env::var("ADMIN_GROUP").unwrap_or_else(|_| "Domain Admins".into());
                let url = std::env::var("AD_URL").unwrap_or_default();
                let (p, n) = (pass.to_string(), name.clone());
                let (ok, admin) = tokio::task::spawn_blocking(move || match ldap3::LdapConn::new(&url) {
                    Ok(mut c) => {
                        let ok = c.simple_bind(&dn, &p).map(|r| r.rc).unwrap_or(u32::MAX) == 0; // 0 = ок, 49 = неверные данные
                        (ok, ok && ad_in_group(&mut c, &n, &group))
                    }
                    Err(_) => (false, false),
                })
                .await
                .unwrap_or((false, false));
                if ok {
                    self.cache.lock().unwrap().insert(key, (std::time::Instant::now(), admin));
                    Some(UserCtx { login: name, admin })
                } else {
                    None
                }
            }
        }
    }

    // жива ли сессия; каждый визит продлевает
    fn session(&self, sid: &str) -> Option<UserCtx> {
        let mut ss = self.sessions.lock().unwrap();
        match ss.get(sid) {
            Some((ctx, at)) if at.elapsed() < SESSION_TTL => {
                let ctx = ctx.clone();
                ss.insert(sid.to_string(), (ctx.clone(), std::time::Instant::now()));
                Some(ctx)
            }
            Some(_) => {
                ss.remove(sid);
                None
            }
            None => None,
        }
    }

    // сессии переживают перезапуск (кнопка «Обновить», рестарт контейнера): строка settings k = sid:<sid>, v = login|admin|unix-конец
    fn sid_save(&self, sid: &str, ctx: &UserCtx) {
        let exp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() + SESSION_TTL.as_secs()).unwrap_or(0);
        let _ = self.db.lock().unwrap().execute("INSERT OR REPLACE INTO settings(k, v) VALUES (?1, ?2)", (format!("sid:{sid}"), format!("{}|{}|{exp}", ctx.login, ctx.admin as u8)));
    }

    fn sid_del(&self, sid: &str) {
        let _ = self.db.lock().unwrap().execute("DELETE FROM settings WHERE k = ?1", [format!("sid:{sid}")]);
    }

    // при старте: живые — в память, просроченные строки — удалить
    fn sid_restore(&self) {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let rows: Vec<(String, String)> = {
            let db = self.db.lock().unwrap();
            let Ok(mut st) = db.prepare("SELECT k, v FROM settings WHERE k LIKE 'sid:%'") else { return };
            st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).map(|it| it.filter_map(|x| x.ok()).collect()).unwrap_or_default()
        };
        let mut ss = self.sessions.lock().unwrap();
        for (k, v) in rows {
            let mut p = v.rsplitn(3, '|'); // exp | admin | login (логин может содержать '|')
            let (Some(exp), Some(admin), Some(login)) = (p.next().and_then(|x| x.parse::<u64>().ok()), p.next().map(|a| a == "1"), p.next()) else { continue };
            if exp > now {
                ss.insert(k[4..].to_string(), (UserCtx { login: login.to_string(), admin }, std::time::Instant::now()));
            } else {
                let _ = self.db.lock().unwrap().execute("DELETE FROM settings WHERE k = ?1", [&k]);
            }
        }
    }

    fn is_local(&self) -> bool {
        self.mode == AuthMode::Local
    }
}

async fn auth_mw(State(app): State<App>, mut req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    use axum::http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
    // без входа: страницы SPA (HTML без API бесполезен, логин-оверлей рисует клиент) и сам логин
    let p = req.uri().path();
    let spa = req.method() == axum::http::Method::GET && !p.starts_with("/api") && !p.starts_with("/dav");
    // /api/version — без входа: там только sha/время сборки (не секрет), а его опрашивает UI после «Обновить», когда процесс уже перезапустился и сессии в памяти погасли
    let public = spa || (req.method() == axum::http::Method::GET && p == "/api/version");
    if public || (req.method() == axum::http::Method::POST && p == "/api/login") {
        return next.run(req).await;
    }
    if let Some(sid) = req_sid(req.headers()) {
        if let Some(ctx) = app.auth.session(&sid) {
            req.extensions_mut().insert(ctx);
            return next.run(req).await;
        }
    }
    // Basic остаётся для WebDAV/VLC/curl
    let user = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_basic);
    let user = match user {
        Some((l, p)) => app.auth.check(&l, &p).await,
        None => None,
    };
    match user {
        Some(ctx) => {
            req.extensions_mut().insert(ctx);
            next.run(req).await
        }
        // WWW-Authenticate только для /dav (VLC/вебдав-клиенты просят нативный диалог);
        // без него браузер не лезет со своей формой, вход рисует наша модалка
        None if req.uri().path().starts_with("/dav") => {
            (StatusCode::UNAUTHORIZED, [(WWW_AUTHENTICATE, "Basic realm=\"hls-dl\"")]).into_response()
        }
        None => (StatusCode::UNAUTHORIZED, "нужен вход").into_response(),
    }
}

async fn login(State(app): State<App>, Json(req): Json<NewUser>) -> Response {
    match app.auth.check(&req.login, &req.password).await {
        Some(ctx) => {
            if !ctx.admin {
                let _ = tokio::fs::create_dir_all(app.out.join(&ctx.login)).await; // персональный каталог
            }
            let sid = new_sid();
            // подрезаем просроченные, пока держим замок
            app.auth.sessions.lock().unwrap().retain(|_, (_, at)| at.elapsed() < SESSION_TTL);
            app.auth.sessions.lock().unwrap().insert(sid.clone(), (ctx.clone(), std::time::Instant::now()));
            app.auth.sid_save(&sid, &ctx);
            (
                StatusCode::OK,
                [("Set-Cookie", format!("sid={sid}; Path=/; HttpOnly; Max-Age=604800; SameSite=Lax"))],
                Json(json!({ "login": ctx.login, "admin": ctx.admin, "mode": std::env::var("AUTH_MODE").unwrap_or_else(|_| "local".into()) })),
            )
                .into_response()
        }
        None => (StatusCode::UNAUTHORIZED, "неверный логин или пароль").into_response(),
    }
}

async fn logout(State(app): State<App>, headers: axum::http::HeaderMap) -> Response {
    if let Some(sid) = req_sid(&headers) {
        app.auth.sessions.lock().unwrap().remove(&sid);
        app.auth.sid_del(&sid);
    }
    (StatusCode::NO_CONTENT, [("Set-Cookie", "sid=; Path=/; HttpOnly; Max-Age=0")]).into_response()
}

// изоляция: не-админ заперт в downloads/<свой логин>/ (starts_with у Path — по компонентам, "admin2" не пройдёт за "admin")
fn scope_err(ctx: &UserCtx, rel: &Path) -> Option<Response> {
    (!ctx.admin && !rel.starts_with(Path::new(&ctx.login))).then(|| (StatusCode::FORBIDDEN, "чужой каталог").into_response())
}

async fn me(Extension(ctx): Extension<UserCtx>) -> Response {
    Json(json!({ "login": ctx.login, "admin": ctx.admin, "mode": std::env::var("AUTH_MODE").unwrap_or_else(|_| "local".into()) })).into_response()
}

#[derive(Deserialize)]
struct NewUser {
    login: String,
    password: String,
    #[serde(default)]
    admin: bool,
}

fn need_admin(ctx: &UserCtx) -> Result<(), Response> {
    if !ctx.admin {
        return Err((StatusCode::FORBIDDEN, "только администратору").into_response());
    }
    Ok(())
}

async fn users_list(State(app): State<App>, Extension(ctx): Extension<UserCtx>) -> Response {
    if need_admin(&ctx).is_err() || !app.auth.is_local() {
        return (StatusCode::NOT_FOUND, "админка есть только в режиме local").into_response();
    }
    let users = app.auth.users.lock().unwrap();
    Json(json!(users.iter().map(|u| json!({ "login": u.login, "admin": u.admin })).collect::<Vec<_>>())).into_response()
}

async fn users_add(State(app): State<App>, Extension(ctx): Extension<UserCtx>, Json(req): Json<NewUser>) -> Response {
    if let Err(r) = need_admin(&ctx) {
        return r;
    }
    if !app.auth.is_local() {
        return (StatusCode::NOT_FOUND, "админка есть только в режиме local").into_response();
    }
    let login = req.login.trim().to_string();
    if login.is_empty() || !login.chars().all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c)) || req.password.is_empty() {
        return (StatusCode::UNPROCESSABLE_ENTITY, "логин: латиница/цифры/_-.; пароль не пустой").into_response();
    }
    let rec = UserRec { login: login.clone(), hash: hash_pass(&req.password), admin: req.admin };
    let mut users = app.auth.users.lock().unwrap();
    if users.iter().any(|u| u.login == login) {
        return (StatusCode::CONFLICT, "такой логин уже есть").into_response();
    }
    users.push(rec);
    save_users(&app.auth.db.lock().unwrap(), &users);
    StatusCode::NO_CONTENT.into_response()
}

#[derive(serde::Deserialize)]
struct UserPatch {
    login: Option<String>, // новый логин (переименование)
    password: Option<String>,
    admin: Option<bool>,
}

// универсальное изменение: пароль и/или роль и/или переименование; отсутствующие поля не трогаются
async fn users_patch(State(app): State<App>, Extension(ctx): Extension<UserCtx>, axum::extract::Path(login): axum::extract::Path<String>, Json(p): Json<UserPatch>) -> Response {
    if let Err(r) = need_admin(&ctx) {
        return r;
    }
    if !app.auth.is_local() {
        return (StatusCode::NOT_FOUND, "админка есть только в режиме local").into_response();
    }
    if let Some(pw) = &p.password {
        if pw.is_empty() {
            return (StatusCode::UNPROCESSABLE_ENTITY, "пароль не пустой").into_response();
        }
    }
    let mut users = app.auth.users.lock().unwrap();
    if !users.iter().any(|u| u.login == login) {
        return (StatusCode::NOT_FOUND, "нет такого пользователя").into_response();
    }
    let mut cur = login.to_string(); // логин может измениться ниже — ищем по актуальному
    if let Some(nl) = p.login.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if nl != login {
            if !nl.chars().all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c)) {
                return (StatusCode::UNPROCESSABLE_ENTITY, "логин: латиница/цифры/_-.").into_response();
            }
            if users.iter().any(|u| u.login == nl) {
                return (StatusCode::CONFLICT, "такой логин уже есть").into_response();
            }
            users.iter_mut().find(|u| u.login == cur).unwrap().login = nl.to_string();
            cur = nl.to_string();
        }
    }
    if let Some(a) = p.admin {
        // последнего админа нельзя разжаловать
        let is_admin = users.iter().any(|u| u.login == cur && u.admin);
        if !a && is_admin && users.iter().filter(|u| u.admin).count() == 1 {
            return (StatusCode::CONFLICT, "нельзя разжаловать последнего администратора").into_response();
        }
        users.iter_mut().find(|u| u.login == cur).unwrap().admin = a;
    }
    if let Some(pw) = &p.password {
        users.iter_mut().find(|u| u.login == cur).unwrap().hash = hash_pass(pw);
    }
    save_users(&app.auth.db.lock().unwrap(), &users);
    StatusCode::NO_CONTENT.into_response()
}

async fn users_del(State(app): State<App>, Extension(ctx): Extension<UserCtx>, axum::extract::Path(login): axum::extract::Path<String>) -> Response {
    if let Err(r) = need_admin(&ctx) {
        return r;
    }
    let mut users = app.auth.users.lock().unwrap();
    let is_last_admin = users.iter().filter(|u| u.admin).count() == 1 && users.iter().any(|u| u.login == login && u.admin);
    if is_last_admin {
        return (StatusCode::CONFLICT, "нельзя удалить последнего администратора").into_response();
    }
    let n = users.len();
    users.retain(|u| u.login != login);
    if users.len() == n {
        return (StatusCode::NOT_FOUND, "нет такого пользователя").into_response();
    }
    save_users(&app.auth.db.lock().unwrap(), &users);
    StatusCode::NO_CONTENT.into_response()
}

fn origin(u: &Url) -> String {
    format!("{}://{}", u.scheme(), u.host_str().unwrap_or(""))
}

// best-bandwidth variant of a master playlist, else None
fn pick_variant(text: &str) -> Option<&str> {
    pick_variant_q(text, None)
}

// вариант из master-плейлиста; q=Some(h) — лучшая полоса НЕ ВЫШЕ этой высоты (как height<= в yt-dlp),
// иначе максимальная. None по q=Some — вариантов не выше запрошенного нет
fn pick_variant_q(text: &str, q: Option<u64>) -> Option<&str> {
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let mut best: Option<(u64, &str)> = None;
    for (i, l) in lines.iter().enumerate() {
        if l.starts_with("#EXT-X-STREAM-INF") {
            if let Some(want) = q {
                if resolution_height(l).map_or(true, |h| h > want) {
                    continue; // выше запрошенного или без RESOLUTION — высоту не угадать
                }
            }
            let bw = bandwidth(l);
            if let Some(uri) = lines[i + 1..].iter().find(|l| !l.is_empty() && !l.starts_with('#')) {
                if best.map_or(true, |(b, _)| bw > b) {
                    best = Some((bw, uri));
                }
            }
        }
    }
    best.map(|(_, u)| u)
}

// URI="..." attribute of e.g. #EXT-X-MAP
fn attr_uri(s: &str) -> Option<String> {
    let i = s.find("URI=\"")? + 5;
    let j = i + s[i..].find('"')?;
    Some(s[i..j].to_string())
}

async fn fetch_playlist(app: &App, url: &str, referer: &str, cookie: &str) -> Result<(Url, String), String> {
    // транспортный сбой (сеть/туннель рвут соединения) — повторяем; HTTP-статусы НЕ повторяем:
    // 403/410 у плейлиста — мёртвый токен, 403 страницы пережидается в fetch_page
    let mut attempt = 0;
    let res = loop {
        let mut req = app.client.get(url).header(reqwest::header::REFERER, referer);
        if !cookie.is_empty() {
            req = req.header(reqwest::header::COOKIE, cookie);
        }
        match req.send().await {
            Ok(r) => break r,
            Err(e) if attempt < 2 => {
                attempt += 1;
                eprintln!("fetch {}: транспортный сбой, повтор {attempt}: {}", url.chars().take(90).collect::<String>(), cause(&e));
                tokio::time::sleep(Duration::from_millis(500 * attempt)).await;
            }
            Err(e) => return Err(format!("fetch {url}: {e}")),
        }
    };
    if !res.status().is_success() {
        let c = res.status();
        let hint = if c.as_u16() == 403 || c.as_u16() == 410 {
            " — токен мёртв: вставьте адрес СТРАНИЦЫ видео, свежий m3u8 будет получен автоматически"
        } else {
            ""
        };
        return Err(format!("playlist {c} ({url}){hint}"));
    }
    let final_url = res.url().clone(); // after redirects
    let text = res.text().await.map_err(|e| e.to_string())?;
    Ok((final_url, text))
}

fn is_playlist_url(u: &Url) -> bool {
    let p = u.path().to_ascii_lowercase();
    p.ends_with(".m3u8") || p.ends_with(".m3u")
}

// BANDWIDTH value anywhere in a #EXT-X-STREAM-INF line
fn bandwidth(line: &str) -> u64 {
    line.find("BANDWIDTH=")
        .and_then(|i| line[i + 10..].split([',', ':']).next())
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

// max declared bandwidth of a playlist (0 for media playlists / unknown)
fn top_bandwidth(text: &str) -> u64 {
    text.lines()
        .filter(|l| l.starts_with("#EXT-X-STREAM-INF"))
        .map(bandwidth)
        .max()
        .unwrap_or(0)
}

// m3u8 URLs + optional quality label scraped from page HTML/JS (mediaDefinition);
// handles JSON escapes \/ \u0026 and HTML &amp;
fn extract_m3u8_urls(html: &str) -> Vec<(Option<u64>, String)> {
    let mut out: Vec<(Option<u64>, String)> = Vec::new();
    let mut i = 0;
    while let Some(p) = html[i..].find("m3u8") {
        let hit = i + p;
        let after = hit + 4;
        let Some(start) = html[..hit].rfind("http") else { i = after; continue };
        let stop = html[after..]
            .find(|c: char| c == '"' || c == '\'' || c == '<')
            .map(|x| after + x)
            .unwrap_or(html.len());
        let u = html[start..stop]
            .replace("\\\\/", "/") // двойное экранирование \\/ (вложенный JSON)
            .replace("\\/", "/")
            .replace("\\\\u0026", "&")
            .replace("\\u0026", "&")
            .replace("&amp;", "&");
        if u.starts_with("http") && !out.iter().any(|(_, x)| x == &u) {
            out.push((quality_near(html, stop), u));
        }
        i = stop;
    }
    out
}

// "quality":N label right after a mediaDefinition entry
fn quality_near(html: &str, from: usize) -> Option<u64> {
    let q = html[from..(from + 40).min(html.len())].find("quality")? + from + 8;
    let rest = &html[q..(q + 8).min(html.len())];
    let num: String = rest.chars().skip_while(|c| !c.is_ascii_digit()).take_while(|c| c.is_ascii_digit()).collect();
    num.parse().ok()
}

// корневая причина сбоя: Display у reqwest говорит лишь «error sending request», истина — в конце цепочки source
fn cause(e: &dyn std::error::Error) -> String {
    let mut cur = e;
    while let Some(c) = cur.source() {
        if c.to_string().is_empty() {
            break;
        }
        cur = c;
    }
    cur.to_string()
}

// сегмент с повторами: сеть/туннель рвут соединения (в больших пакетах это проценты запросов) —
// пережидаем, пауза растёт; мёртвый токен (403/410) повтором не лечится
const SEG_TRIES: u64 = 6;

async fn get_retry(app: &App, url: &Url, referer: &str, cookie: &str) -> Result<Vec<u8>, String> {
    for attempt in 0..SEG_TRIES {
        let mut req = app.client.get(url.clone()).header(reqwest::header::REFERER, referer);
        if !cookie.is_empty() {
            req = req.header(reqwest::header::COOKIE, cookie);
        }
        let fail = match req.send().await {
            Ok(res) if !res.status().is_success() => {
                let code = res.status();
                if matches!(code.as_u16(), 403 | 410) {
                    return Err(format!("segment HTTP {code} — token expired, get a fresh playlist URL")); // ponytail: no mid-download re-sign, tokens here live hours
                }
                format!("HTTP {code}")
            }
            Ok(res) => match res.bytes().await {
                Ok(b) => return Ok(b.to_vec()),
                Err(e) => cause(&e), // оборвалось посреди чтения
            },
            Err(e) => cause(&e),
        };
        eprintln!("seg {}: {fail}, повтор {attempt}/{}", url.as_str().chars().take(110).collect::<String>(), SEG_TRIES - 1);
        tokio::time::sleep(Duration::from_millis(500 * (attempt + 1))).await;
    }
    Err(format!("segment failed after {SEG_TRIES} tries: {url}"))
}

// качество из URL типа .../1080P_4000K_.../index.m3u8 или _720p_
fn quality_from_url(u: &str) -> Option<u64> {
    let b = u.as_bytes();
    for i in (3..b.len()).rev() {
        if b[i] != b'p' && b[i] != b'P' {
            continue;
        }
        let mut j = i;
        while j > 0 && b[j - 1].is_ascii_digit() {
            j -= 1;
        }
        if i - j >= 3 {
            if let Ok(n) = u[j..i].parse::<u64>() {
                if (240..=4320).contains(&n) {
                    return Some(n);
                }
            }
        }
    }
    None
}

// строка из страницы (JS) или None — контекст ещё не готов
async fn eval_str(page: &chromiumoxide::Page, js: &str) -> Option<String> {
    page.evaluate(js).await.ok().and_then(|v| v.into_value::<String>().ok())
}

// readyState=complete: страница тяжёлая, скрипты со ссылками парсятся не мгновенно
async fn wait_ready(page: &chromiumoxide::Page) {
    for _ in 0..15 {
        if eval_str(page, "document.readyState").await.as_deref() == Some("complete") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(700)).await;
    }
}

async fn reload_ready(page: &chromiumoxide::Page) {
    let _ = tokio::time::timeout(std::time::Duration::from_secs(20), page.reload()).await;
    wait_ready(page).await;
}

// ссылки из скриптов страницы, открытые в самой странице (TLS хрома): оставляем живые снаружи
async fn alive_outside(app: &App, page: &chromiumoxide::Page, js: &str, referer: &str) -> Vec<String> {
    let res = page.evaluate(js).await.map(|v| v.into_value::<serde_json::Value>().unwrap_or_default()).unwrap_or_default();
    let mut out = Vec::new();
    for e in res.as_array().into_iter().flatten() {
        let ok = e.get("ok").and_then(|x| x.as_bool()) == Some(true);
        if let (true, Some(fu)) = (ok, e.get("url").and_then(|x| x.as_str())) {
            if fetch_playlist(app, fu, referer, "").await.map_or(false, |(_, b)| b.contains("EXTM3U")) {
                out.push(fu.to_string());
            }
        }
    }
    out
}

// где chromium и с какими флагами. Стартовый URL идёт argv: хром сам открывает страницу — CDP-навигация
// не нужна (её и топит поток событий). user_data_dir уникальный на КАЖДЫЙ вызов (pid сервера один);
// вызывающий по завершении зовёт remove_profile
fn browser_config(start: &str) -> Result<(chromiumoxide::browser::BrowserConfig, std::path::PathBuf), String> {
    let bin = std::env::var("CHROME_BIN")
        .ok()
        .or_else(|| {
            ["/usr/bin/chromium", "/usr/bin/google-chrome",
             "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"]
                .iter().find(|p| std::path::Path::new(p).exists()).map(|p| p.to_string())
        })
        .ok_or("браузер не найден (CHROME_BIN / chromium)")?;
    let udd = std::env::temp_dir().join(format!(
        "hls-dl-chrome-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos()
    ));
    let cfg = chromiumoxide::browser::BrowserConfig::builder()
        .no_sandbox()
        .chrome_executable(bin)
        .launch_timeout(std::time::Duration::from_secs(15))
        .user_data_dir(&udd)
        .arg(format!("--user-agent={UA}"))
        .arg("--autoplay-policy=no-user-gesture-required".to_string())
        .arg(start.to_string())
        .build()
        .map_err(|e| format!("browser config: {e}"))?;
    Ok((cfg, udd))
}

// дважды с паузой: рендереры могут дописывать файлы ~сек после kill
async fn remove_profile(udd: &std::path::Path) {
    std::fs::remove_dir_all(udd).ok();
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    std::fs::remove_dir_all(udd).ok();
}

// страницы, которые сайт отдаёт только после JS-challenge (пустышка с кодом 200: скрипт кладёт куку KEY
// и перезагружает), дочитывает безголовый браузер — challenge он проходит сам. stop_after(html) = дальше читать
// незачем (страница за последней)
async fn browser_html(urls: &[String], stop_after: impl Fn(&str) -> bool) -> Result<Vec<String>, String> {
    use chromiumoxide::browser::Browser;
    use chromiumoxide::cdp::browser_protocol::page::NavigateParams;

    let (cfg, udd) = browser_config("about:blank")?;
    eprintln!("список: браузер дочитывает {} страниц с challenge", urls.len());
    let t0 = std::time::Instant::now();
    let run = async {
        let mut browser = match Browser::launch(cfg).await {
            Ok((b, mut h)) => {
                tokio::spawn(async move { while h.next().await.is_some() {} }); // CDP живёт, пока его поллят
                b
            }
            Err(e) => return Err(format!("chrome launch: {e}")),
        };
        let res = async {
            let mut out = Vec::new();
            for url in urls {
                let page = browser.new_page("about:blank").await.map_err(|e| format!("вкладка: {e}"))?;
                // зависшая навигация (сайт держит соединение) — не конец: страница может открыться позже, ждём в цикле
                if let Err(e) = page.goto(NavigateParams::new(url.clone())).await {
                    eprintln!("список: навигация {url}: {e} — жду страницу");
                }
                // пустышка перезагружается сама (body onload); «Service Unavailable» — лимит сайта, перезагружаем мы
                let until = tokio::time::Instant::now() + std::time::Duration::from_secs(45); // срок на страницу
                let mut html = Err(format!("страница не открылась в браузере: {url}"));
                while tokio::time::Instant::now() < until {
                    // ждём конца разбора документа (interactive): список уже в DOM, а complete тянет рекламу
                    for _ in 0..40 {
                        if eval_str(&page, "document.readyState").await.is_some_and(|s| s != "loading") {
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                    }
                    let text = page.content().await.unwrap_or_default();
                    if text.len() >= STUB_BYTES {
                        eprintln!("список: браузер отдал страницу {} КБ, роликов в списке: {}", text.len() / 1024, parse_video_list(&text).len());
                        html = Ok(text);
                        break;
                    }
                    if eval_str(&page, "document.title").await.as_deref() == Some("Service Unavailable") {
                        tokio::time::sleep(R403).await;
                        let _ = tokio::time::timeout(std::time::Duration::from_secs(20), page.reload()).await;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                }
                let _ = page.close().await;
                let text = html?;
                let stop = stop_after(&text);
                out.push(text);
                if stop {
                    break;
                }
            }
            Ok(out)
        }
        .await;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), browser.close()).await;
        let _ = browser.kill().await; // Drop библиотеки процесс НЕ убивает
        res
    };
    let secs = 30 + 30 * urls.len() as u64;
    let res = match tokio::time::timeout(std::time::Duration::from_secs(secs), run).await {
        Ok(r) => r,
        Err(_) => Err(format!("список: браузер не успел за {secs}с")), // процесс убьёт Drop библиотеки (kill_on_drop)
    };
    remove_profile(&udd).await;
    eprintln!("список: браузер закончил за {}с", t0.elapsed().as_secs());
    res
}

// ponytail: безголовый Chrome как универсальный запасной путь — сам грузит страницу,
// мы слушаем сетевые запросы и ловим .m3u8; потолок: нет прокси-настроек, куки не подставляются
async fn headless_m3u8(app: &App, url: &str, timeout_s: u64) -> Result<Vec<String>, String> {
    use chromiumoxide::browser::Browser;
    use chromiumoxide::cdp::browser_protocol::network::EventRequestWillBeSent;

    let (cfg, udd) = browser_config(url)?;
    eprintln!("headless: launch...");
    let headless_run = async {
        let mut browser = match Browser::launch(cfg).await {
            Ok((b, mut h)) => {
                tokio::spawn(async move { while h.next().await.is_some() {} }); // CDP живёт, пока его поллят
                b
            }
            Err(e) => return Err(format!("chrome launch: {e}")),
        };
        eprintln!("headless: chrome запущен, страница открывается сама");
        let work = async {
        // ждём вкладку со страницей (короткие таймауты: CDP на тяжёлой странице может тонуть)
        let mut page = None;
        for _ in 0..25 {
            match tokio::time::timeout(std::time::Duration::from_secs(2), browser.pages()).await {
                Ok(Ok(ps)) if !ps.is_empty() => { page = Some(ps[0].clone()); break; }
                _ => {}
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        let page = match page { Some(p) => p, None => return Err("вкладка не появилась".into()) };
        let referer = origin(&Url::parse(url).map_err(|e| e.to_string())?);
        // все .m3u8 из скриптов страницы фетчим в самой странице — TLS хрома их открывает;
        // финальный (r.url) адрес отдаём наружу, жив ли он там — проверяет alive_outside
        let js2 = r#"(() => {
          const t = [...document.querySelectorAll('script')].map(s => s.textContent || '').join('\n');
          const urls = [...new Set([...t.matchAll(/https:[^"'\s]+\.m3u8[^"'\s]*/g)].map(m => m[0].replace(/\\/g, '')))].slice(0, 8);
          return Promise.all(urls.map(x => fetch(x, { credentials: 'include' })
            .then(r => r.text().then(b => ({ url: r.url, ok: r.ok && b.includes('EXTM3U') })))
            .catch(() => ({ url: x, ok: false }))));
        })()"#;
        // та же жеребьёвка, что в page_candidates: плохой расклад снаружи даёт 410 — перезагружаем страницу,
        // пока её ссылки не оживут снаружи. Хороший расклад открывается без плеера: тогда реклама, клики
        // и ожидание не нужны вовсе
        let mut blocked = 0;
        for reload in 0..8 {
            if reload > 0 {
                reload_ready(&page).await;
            }
            wait_ready(&page).await;
            // «Service Unavailable» — не розыгрыш, а лимит запросов сайта: переживаем, попытку не тратим
            if eval_str(&page, "document.title").await.as_deref() == Some("Service Unavailable") {
                if blocked == R403_TRIES {
                    return Err("pornhub ограничил запросы (403) — подождите минуту и повторите".into()); // ждать плеер на заглушке бессмысленно
                }
                blocked += 1;
                eprintln!("headless: лимит запросов сайта — жду и перезагружаю ({blocked}/{R403_TRIES})");
                tokio::time::sleep(R403).await;
                reload_ready(&page).await;
            }
            let early = alive_outside(app, &page, js2, &referer).await;
            if !early.is_empty() {
                eprintln!("headless: ссылки из скриптов живы снаружи (розыгрыш {})", reload + 1);
                return Ok(early);
            }
        }
        eprintln!("headless: ссылки из скриптов мертвы снаружи — жду запросы плеера");
        let mut reqs = page
            .event_listener::<EventRequestWillBeSent>()
            .await
            .map_err(|e| format!("listener: {e}"))?;
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            page.execute(chromiumoxide::cdp::browser_protocol::network::EnableParams::default()),
        ).await; // best-effort: подписка выше уже включает домен
        tokio::time::sleep(std::time::Duration::from_secs(3)).await; // дать DOM/плееру появиться
        // дёргаем play каждые 5с: плеер тяжёлой страницы стартует не сразу и не с первого жеста
        let clicker_page = page.clone();
        let clicker = tokio::spawn(async move {
            loop {
                let r = tokio::time::timeout(
                    std::time::Duration::from_secs(3),
                    clicker_page.evaluate(r#"(() => {
                      // имитация пользователя: сначала закрываем модалки (возраст / cookie-consent), потом play
                      // запрет уходов со страницы: клики по ссылкам гасим в capture-фазе
                      if (!window.__hlsGuard) {
                        window.__hlsGuard = 1;
                        document.addEventListener('click', (e) => {
                          const a = e.target.closest && e.target.closest('a[href]');
                          if (a) { e.preventDefault(); e.stopPropagation(); }
                        }, true);
                      }
                      document.querySelectorAll('.buttonOver18, .js-closeAgeModal').forEach(b => b.click());
                      [...document.querySelectorAll('button')]
                        .filter(b => /^(мне 18|я соглас|принять|соглас|ок|accept|agree|allow|продолж|continue)/i.test((b.textContent || '').trim().slice(0, 40)))
                        .slice(0, 5).forEach(b => b.click());
                      document.querySelectorAll('video').forEach(v => {
                        // реклама: короткие (< 90с) ролики проматываем к концу — основной контент длиннее
                        if (isFinite(v.duration) && v.duration > 1 && v.duration < 90) { try { v.currentTime = v.duration - 0.3; } catch (e) {} }
                        v.muted = true; v.play().catch(()=>{});
                      });
                      document.querySelectorAll('[class*="skip" i], .mgp_componentSkip').forEach(b => b.click()); // пропустить рекламу
                      // только не-ссылки: широкие [class*=play] ловят playAllLink и уводят со страницы
                      document.querySelectorAll('#player, .mgp_player, .mgp_videoWrapper, .mgp_playBtn, button[class*="play" i], div[class*="play" i]:not([class*="playlist" i]):not([class*="playAll" i])').forEach(b => {
                        b.click();
                        for (const t of ['pointerdown', 'mouseup']) b.dispatchEvent(new MouseEvent(t, { bubbles: true }));
                      });
                      const vs = [...document.querySelectorAll('video')].map(v => `${v.paused ? 'paused' : 'playing'} ${(v.currentSrc || 'без-src').slice(0, 60)}`);
                      const pl = window.MGP && MGP.players && Object.values(MGP.players)[0]; return [...document.querySelectorAll('video')].map(v => (v.currentSrc || 'без-src').slice(0, 50)).join(' | ');
                    })()"#),
                ).await;
                if std::env::var("HLS_DEBUG").is_ok() { match r {
                    Ok(Ok(v)) => eprintln!("headless state: {}", v.into_value::<String>().unwrap_or_default()),
                    _ => eprintln!("headless state: CDP не отвечает"),
                } }
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            }
        });

        let mut found: Vec<String> = Vec::new();
        let mut deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(timeout_s);
        let mut ad_extra = false; // реклама до видео может быть длиннее базового окна — продлеваем один раз
        // ждём максимум качеств: выход по таймауту или 8с тишины после ≥2 находок
        // (плеер после клика по качеству догоняет вторым master-запросом)
        let mut last_add = tokio::time::Instant::now();
        while found.len() < 8 {
            if found.len() >= 2 && last_add.elapsed() > std::time::Duration::from_secs(8) {
                break;
            }
            let ev = match tokio::time::timeout_at(deadline, reqs.next()).await {
                Ok(Some(ev)) => ev,
                _ => break,
            };            let dbg = std::env::var("HLS_DEBUG").is_ok();
            let u = ev.request.url.clone();
            if !ad_extra && u.contains("preroll_type=json") {
                ad_extra = true;
                deadline += std::time::Duration::from_secs(30); // ждём конец рекламы
                eprintln!("headless: реклама перед видео — жду ещё 30с");
            }
            if dbg {
                let ext = u.split(['?', '#']).next().unwrap_or(&u).rsplit('.').next().unwrap_or("").to_ascii_lowercase();
                if !matches!(ext.as_str(), "js" | "css" | "png" | "jpg" | "jpeg" | "gif" | "svg" | "woff" | "woff2" | "ttf") {
                    eprintln!("headless req: {}", &u.chars().take(120).collect::<String>());
                }
                if u.contains(".m3u8") {
                    eprintln!("m3u8 headers: {:?}", ev.request.headers);
                }
            }
            if u.to_ascii_lowercase().contains(".m3u8") && !found.contains(&u) {
                eprintln!("headless caught: {u}");
                for round in 0..2 {
                    if round == 1 {
                        tokio::time::sleep(std::time::Duration::from_secs(3)).await; // второй круг: часть токенов оживает с задержкой
                    }
                    for fu in alive_outside(app, &page, js2, &referer).await {
                        if !found.contains(&fu) {
                            eprintln!("headless: активировано через хром: {}", &fu.chars().take(90).collect::<String>());
                            found.push(fu);
                            last_add = tokio::time::Instant::now();
                        }
                    }
                }
                // сам пойманный, если живой снаружи хрома (сессионные h=/e= дают 410 — отбрасываем)
                if let Ok((_, body)) = fetch_playlist(app, &u, &referer, "").await {
                    if body.contains("EXTM3U") {
                        found.push(u);
                        last_add = tokio::time::Instant::now();
                    }
                }
            }
        }
        clicker.abort(); // достаточно дёргать плеер
        Ok(found)
        };
        let res = work.await;
        // вкладку закрывать не нужно: гасим весь браузер (Drop библиотеки процесс НЕ убивает)
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), browser.close()).await;
        let _ = browser.kill().await; // страховка: SIGKILL выжившим
        res
    };
    // +20с на запуск/закрытие и +30с на возможную рекламу (продлевает сам слушатель)
    let res = tokio::time::timeout(std::time::Duration::from_secs(timeout_s + 55), headless_run)
        .await
        .map_err(|_| format!("headless: таймаут {timeout_s}+55с"))
        .and_then(|r| r);
    remove_profile(&udd).await;
    res
}

// HTML-сущности в тексте: именованные + числовые (&#039; — типичное в названиях на pornhub)
fn unesc(t: &str) -> String {
    let mut out = String::with_capacity(t.len());
    let mut rest = t;
    while let Some(p) = rest.find('&') {
        out.push_str(&rest[..p]);
        rest = &rest[p..];
        // ; не дальше 12 символов — иначе это просто &, а не сущность
        let Some(e) = rest.char_indices().take(12).find_map(|(i, c)| (c == ';').then_some(i)) else { break };
        let name = &rest[1..e];
        let c = match name {
            "amp" => Some('&'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "nbsp" => Some(' '),
            _ if name.starts_with("#x") || name.starts_with("#X") => u32::from_str_radix(&name[2..], 16).ok().and_then(char::from_u32),
            _ if name.starts_with('#') => name[1..].parse::<u32>().ok().and_then(char::from_u32),
            _ => None,
        };
        match c {
            Some(c) => {
                out.push(c);
                rest = &rest[e + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

// кандидаты со страницы: быстрый скрейпинг, при неудаче — безголовый браузер
// человекочитаемое имя видео из HTML: og:title → <title>, без хвоста « - Сайт»; std, без крейтов
fn page_title(html: &str) -> Option<String> {
    let low = html.to_ascii_lowercase();
    let mut got: Option<String> = None;
    if let Some(pos) = low.find("og:title") {
        let end = html[pos..].find('>')? + pos;
        let tag = &html[pos..end];
        for q in ['"', '\''] {
            let pat = format!("content={q}");
            if let Some(i) = tag.find(&pat) {
                let rest = &tag[i + pat.len()..];
                if let Some(j) = rest.find(q) {
                    got = Some(rest[..j].trim().to_string());
                    break;
                }
            }
        }
    }
    if got.is_none() {
        let i = low.find("<title")?;
        let i = html[i..].find('>')? + i;
        let j = low[i..].find("</title")? + i;
        got = Some(html[i + 1..j].trim().to_string());
    }
    let t = unesc(got?.as_str());
    let t = t.split(" - ").next().unwrap_or(&t).trim(); // «Название - Pornhub.com»
    let t: String = t.chars().take(120).collect();
    (!t.is_empty()).then_some(t)
}

// 403 у pornhub — не запрет, а лимит запросов («Service Unavailable»), снимается за несколько секунд
const R403: Duration = Duration::from_secs(4);
const R403_TRIES: u8 = 5;
// настоящая страница списка весит ≥ 1 МБ; пустышка защиты сайта — JS-challenge с кодом 200 весом ~1.5 КБ.
// reqwest её не пройдёт никогда (нужен JS), но под лёгкой нагрузкой она одиночная: один короткий повтор
// (дешевле запуска браузера), затем страница уходит браузеру (browser_html)
const STUB_BYTES: usize = 50_000;
const STUB_WAIT: Duration = Duration::from_secs(3);
const STUB_TRIES: u8 = 1;
// сколько раз переспрашивать страницу в поисках живых ссылок — см. page_candidates
// (розыгрыш ~1с против запуска Chrome, поэтому основную часть берём на себя без браузера)
const PAGE_DRAWS: u8 = 5;

// страница видео с переживанием 403 (после разбора списка актера лимит срабатывает именно тут)
async fn fetch_page(app: &App, url: &str, referer: &str, cookie: &str) -> Result<String, String> {
    let mut tries = 0;
    loop {
        match fetch_playlist(app, url, referer, cookie).await {
            Err(e) if e.starts_with("playlist 403") && tries < R403_TRIES => {
                tries += 1;
                eprintln!("pornhub: лимит запросов — жду и повторяю ({tries}/{R403_TRIES})");
                tokio::time::sleep(R403).await;
            }
            r => return r.map(|(_, html)| html),
        }
    }
}

async fn page_candidates(app: &App, url: &str, referer: &str, cookie: &str) -> Result<Vec<(Option<u64>, String)>, String> {
    // жеребьёвка ссылок: сайт при КАЖДОМ запросе страницы отдаёт один из двух шардов. Хороший (ev-h,
    // токен hash=) открывается откуда угодно; плохой (hv-h, токен h=/e=) — только из настоящего браузера,
    // снаружи 410. Хороший выпадает примерно трети запросов — не повезло, переспрашиваем
    let forced = std::env::var("HLS_FORCE_HEADLESS").is_ok();
    for draw in 1..=if forced { 1 } else { PAGE_DRAWS } {
        if draw > 1 {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        let cands = extract_m3u8_urls(&fetch_page(app, url, referer, cookie).await?);
        if forced {
            break; // режим HLS_FORCE_HEADLESS: страница — только проверка, дальше браузер
        }
        // успех = живой плейлист (EXTM3U) у одного из первых кандидатов
        for (_, u) in cands.iter().take(3) {
            if let Ok((_, body)) = fetch_playlist(app, u, referer, cookie).await {
                if body.contains("EXTM3U") {
                    if draw > 1 {
                        eprintln!("scrape: рабочий шард выпал с розыгрыша {draw}");
                    }
                    return Ok(cands);
                }
            }
        }
        eprintln!("scrape: шард страницы мёртв снаружи (розыгрыш {draw}/{PAGE_DRAWS})");
    }
    eprintln!("scrape пуст/мёртв для {url} — запуск безголового Chrome");
    // ponytail: до 2 попыток — клик по плееру может утонуть в CDP-потоке, со второй обычно прокатывает
    let mut urls = Vec::new();
    let mut err = String::new();
    for attempt in 1..=2 {
        match headless_m3u8(app, url, 20).await {
            Ok(u) if !u.is_empty() => { urls = u; break; }
            Ok(_) => err = "безголовый браузер не увидел ни одного .m3u8 (DRM-only или нужен вход?)".into(),
            Err(e) => err = e,
        }
        eprintln!("headless попытка {attempt} безрезультатна");
    }
    if urls.is_empty() {
        return Err(err);
    }
    Ok(urls.into_iter().map(|u| (quality_from_url(&u), u)).collect())
}

// живой ли прямой медиафайл (mp4): однобайтовый Range-запрос
async fn direct_ok(app: &App, url: &str, referer: &str) -> bool {
    app.client
        .get(url)
        .header(reqwest::header::REFERER, referer)
        .header(reqwest::header::RANGE, "bytes=0-0")
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false)
}

// пост-обработка: ремукс без перекодирования, mp3 — только звук; возвращает итоговое имя файла
async fn remux(app: &App, dir: &std::path::Path, id: u64, filename: String, format: Option<&str>) -> Result<String, String> {
    match format {
        Some(f) if ["mp4", "mkv", "ts", "mp3"].contains(&f) => {
            let dst_name = dir.join(format!("hls-{id}.{f}")).to_string_lossy().to_string();
            if dst_name == filename {
                return Ok(filename); // fMP4-источник уже hls-N.mp4 (TS → «ts» то же): ffmpeg не редактирует файл «на месте»
            }
            let (src, dst) = (app.out.join(&filename), app.out.join(&dst_name));
            // aac_adtstoasc: ffmpeg 5.1 без него не ремуксит TS->MP4 (ADTS-заголовки)
            let args: Vec<&str> = if f == "mp3" { vec!["-vn", "-q:a", "2"] } else { vec!["-c", "copy", "-bsf:a", "aac_adtstoasc", "-movflags", "+faststart"] };
            let st = tokio::process::Command::new("ffmpeg")
                .arg("-y")
                .arg("-i").arg(&src)
                .args(&args)
                .arg(&dst)
                .output()
                .await
                .map_err(|e| format!("ffmpeg: {e} (установлен в контейнере/системе?)"))?;
            if !st.status.success() {
                let tail: String = String::from_utf8_lossy(&st.stderr).chars().rev().take(300).collect::<String>().chars().rev().collect();
                return Err(format!("ffmpeg: {tail}"));
            }
            std::fs::remove_file(&src).ok();
            Ok(dst_name)
        }
        _ => Ok(filename),
    }
}

fn is_yt(u: &Url) -> bool {
    u.host_str().map_or(false, |h| h == "youtu.be" || h.ends_with(".youtube.com") || h == "youtube.com")
}

// ── youtube: yt-dlp ─────────────────────────────────────────────────────────
// сам YouTube отдаёт адаптивные потоки без прямых URL анонимам, а в браузере — с
// обфусцированной подписью n/s (расшифровка в меняющемся JS плеере) и poToken;
// SABR убил и браузерный путь: десктоп и m.youtube отдают медиа только POST-протоколом,
// InnerTube-клиенты без poToken — боту. Поэтому один статический yt-dlp.
async fn run_yt(app: &App, id: u64, req: &NewJob, job: &Arc<Job>) -> Result<(), String> {
    let _ = id;
    let dir = app.out.join(req.dir.as_deref().unwrap_or(""));
    std::fs::create_dir_all(&dir).map_err(|e| format!("каталог: {e}"))?;

    // имя: без мусора и расширения (подставит фактический контейнер), нет имени — название с YouTube
    let mut name = req.name.clone().unwrap_or_else(|| "%(title)s".into());
    name = name.chars().filter(|c| !"/\\:*?\"<>|".contains(*c)).take(120).collect();
    let stem = name.rsplit_once('.').map(|(a, b)| (a, b.to_ascii_lowercase()));
    if let Some((a, b)) = stem {
        if matches!(b.as_str(), "mp4" | "mkv" | "ts" | "mp3" | "m4v" | "mov" | "webm") && !a.is_empty() {
            name = a.to_string();
        }
    }

    // формат/качество → селектор потоков yt-dlp
    let fmt = req.format.as_deref().unwrap_or("");
    let cap = req.quality.map(|q| format!("[height<={q}]")).unwrap_or_default();
    let (fsel, merge, audio) = match fmt {
        "mp3" => (format!("ba{cap}/b{cap}"), None, true),
        "mp4" => (format!("bv*[ext=mp4]{cap}+ba/b[ext=mp4]{cap}/b{cap}"), Some("mp4"), false),
        _ => (format!("bv*{cap}+ba/b{cap}"), Some("mkv"), false), // «как есть» = лучшее, склеим в mkv
    };
    let mut args: Vec<String> = vec![
        "--no-playlist".into(),
        "--newline".into(), // прогресс построчно, не 
        "--no-mtime".into(),
        "-o".into(),
        dir.join(format!("{name}.%(ext)s")).to_string_lossy().into(),
        "-f".into(),
        fsel,
        "--print".into(),
        "after_move:filepath".into(), // финальный путь одним print-ом
        "--no-simulate".into(),       // print по умолчанию = симуляция, важно отключить
        "--check-formats".into(),      // перепроверить выбранные потоки маленьким запросом: YouTube бывает отдаёт 403/503 на «лучший» (AV1)
        //                               // формат, yt-dlp молча возьмёт следующий рабочий (напр. H.264 137) вместо ошибки
    ];
    if let Some(m) = merge {
        args.push("--merge-output-format".into());
        args.push(m.into());
    }
    if audio {
        args.extend(["-x", "--audio-format", "mp3"].map(String::from));
    }
    args.push(req.url.trim().to_string());

    let mut cmd = tokio::process::Command::new("yt-dlp");
    cmd.args(&args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd.spawn().map_err(|e| format!("yt-dlp не запустился: {e} (есть ли бинарник в образе?)"))?;
    let stderr = child.stderr.take();
    let errlog = Arc::new(std::sync::Mutex::new(String::new()));
    let el = errlog.clone();
    if let Some(e) = stderr {
        tokio::spawn(async move {
            use tokio::io::AsyncBufReadExt;
            let mut r = tokio::io::BufReader::new(e);
            let mut l = r.lines();
            while let Ok(Some(line)) = l.next_line().await {
                let mut g = el.lock().unwrap();
                if g.len() < 2000 {
                    g.push_str(&line);
                    g.push('\n');
                }
            }
        });
    }
    let stdout = child.stdout.take();
    *job.child.lock().unwrap() = Some(child);

    let mut final_path: Option<String> = None;
    if let Some(out) = stdout {
        use tokio::io::AsyncBufReadExt;
        let mut r = tokio::io::BufReader::new(out);
        let mut l = r.lines();
        while let Ok(Some(line)) = l.next_line().await {
            if job.cancel.load(Ordering::Relaxed) {
                break;
            }
            if let Some(rest) = line.strip_prefix("[download]") {
                // [download]  45.6% of ~ 12.34MiB at 1.2MiB/s ETA 00:12
                if let Some(pct) = rest.split('%').next().and_then(|x| x.trim().parse::<f64>().ok()) {
                    job.total.store(100_000, Ordering::Relaxed);
                    job.done.store((pct * 1000.0) as u64, Ordering::Relaxed);
                }
                if let Some(sz) = rest.split(" of ").nth(1).and_then(|x| parse_sz(x.trim_start_matches('~'))) {
                    job.bytes.store(sz, Ordering::Relaxed);
                }
            } else if line.starts_with("ERROR:") {
                let mut g = errlog.lock().unwrap();
                g.push_str(&line);
                g.push('\n');
            } else if line.starts_with('/') {
                final_path = Some(line.trim().to_string()); // after_move:filepath
            }
        }
    }

    let child = job.child.lock().unwrap().take();
    if let Some(mut c) = child {
        let _ = c.wait().await;
    }
    if parked(app, &job) {
        return Err("paused".into()); // килл ради паузы: задание вернётся в очередь и продолжит по .part
    }
    if job.cancel.load(Ordering::Relaxed) {
        return Err("cancelled".into());
    }
    let out_file = final_path
        .ok_or_else(|| format!("yt-dlp не отдал файл: {}", errlog.lock().unwrap().lines().last().unwrap_or("")))?;
    let root = app.out.canonicalize().unwrap_or_else(|_| app.out.clone()); // yt-dlp пишет абсолютный путь
    let rel = std::path::Path::new(&out_file)
        .strip_prefix(&root)
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or(out_file);
    record_source(app, &rel, &req.url);
    *job.st.lock().unwrap() = JobState::Done(rel);
    Ok(())
}


// «12.34MiB» / «1.00GiB» → байты
fn parse_sz(t: &str) -> Option<u64> {
    let (num_end, mult) = ['K', 'M', 'G', 'T'].iter().find_map(|u| {
        t.find(|c: char| c.eq_ignore_ascii_case(u)).map(|i| (i, u))
    })?;
    let n: f64 = t[..num_end].trim().parse().ok()?;
    let m = match mult.to_ascii_uppercase() {
        'K' => 1024.0,
        'M' => 1024f64.powi(2),
        'G' => 1024f64.powi(3),
        _ => 1024f64.powi(4),
    };
    Some((n * m) as u64)
}

async fn run_job(app: &App, id: u64, req: &NewJob, job: &Arc<Job>) -> Result<(), String> {
    let url = Url::parse(req.url.trim()).map_err(|e| format!("bad url: {e}"))?;
    if is_yt(&url) {
        return run_yt(app, id, req, job).await;
    }
    let referer = if req.referer.is_empty() { origin(&url) } else { req.referer.clone() };

    // direct playlist, or a video page -> scrape m3u8 candidates, keep the best quality
    let (base, text) = if is_playlist_url(&url) {
        fetch_playlist(app, url.as_str(), &referer, &req.cookie).await?
    } else {
        let mut cands = page_candidates(app, url.as_str(), &referer, &req.cookie).await?;
        if let Some(q) = req.quality {
            // не выше запрошенного, от лучшего: в гриде актера качество выбирается вслепую, до пробы
            let mut below: Vec<_> = cands.iter().filter(|(h, _)| h.map_or(false, |h| h <= q)).cloned().collect();
            below.sort_unstable_by(|a, b| b.0.cmp(&a.0));
            if below.is_empty() {
                let have: Vec<u64> = cands.iter().filter_map(|(h, _)| *h).collect();
                return Err(format!("quality ≤{q}p not found, available: {have:?}"));
            }
            cands = below;
        }
        // прямой файл (get_media tube-сайтов): один стримящийся GET вместо сегментов
        if let Some(file_url) = cands.iter().find(|(_, u)| !u.to_ascii_lowercase().contains(".m3u8")).map(|(_, u)| u.clone()) {
            return download_direct(app, job, id, req, &file_url, &referer).await;
        }
        // ponytail: пробуем первые 8 кандидатов, у tube-сайтов их 3-5
        let mut best: Option<(u64, Url, String)> = None;
        for (_, u) in cands.iter().take(8) {
            match fetch_playlist(app, u, &referer, &req.cookie).await {
                Ok((b, t)) => {
                    let bw = top_bandwidth(&t);
                    if best.as_ref().map_or(true, |(x, _, _)| bw > *x) {
                        best = Some((bw, b, t));
                    }
                }
                Err(e) => eprintln!("кандидат не открылся: {e}"),
            }
        }
        best.map(|(_, b, t)| (b, t)).ok_or("none of the m3u8 links opened")?
    };

    // master playlist -> best variant (base URL changes after redirect/variant)
    let (base, text) = match pick_variant_q(&text, req.quality) {
        Some(v) => {
            let vu = base.join(v).map_err(|e| e.to_string())?;
            fetch_playlist(app, vu.as_str(), &referer, &req.cookie).await?
        }
        // master без варианта ≤ запрошенного: без этой ветки скачали бы сущности вариантов вместо сегментов
        None if req.quality.is_some() && text.contains("#EXT-X-STREAM-INF") => {
            return Err(format!("quality ≤{}p not found in master playlist", req.quality.unwrap_or(0)));
        }
        None => (base, text),
    };

    let mut init_uri = None;
    let mut segs: Vec<String> = Vec::new();
    for l in text.lines().map(str::trim) {
        if let Some(rest) = l.strip_prefix("#EXT-X-MAP:") {
            init_uri = attr_uri(rest);
        } else if !l.is_empty() && !l.starts_with('#') {
            segs.push(l.to_string());
        }
    }
    if segs.is_empty() {
        return Err("no segments in playlist".into());
    }

    // resolve relative URIs against playlist URL — keeps each segment's own h=/e= tokens
    let init_url = init_uri.map(|u| base.join(&u)).transpose().map_err(|e| e.to_string())?;
    let seg_urls = Arc::new(
        segs.iter().map(|u| base.join(u).map_err(|e| e.to_string())).collect::<Result<Vec<Url>, _>>()?,
    );

    let ext = if init_url.is_some() { "mp4" } else { "ts" };
    // целевой каталог из запроса (WebDAV), создаём при необходимости
    let dir = match &req.dir {
        Some(d) => safe_rel(d)?,
        None => PathBuf::new(),
    };
    tokio::fs::create_dir_all(app.out.join(&dir)).await.map_err(|e| format!("mkdir: {e}"))?;
    let filename = dir.join(format!("hls-{id}.{ext}")).to_string_lossy().to_string();
    let mut f = tokio::fs::File::create(app.out.join(&filename))
        .await
        .map_err(|e| format!("create file: {e}"))?;

    job.total.store(seg_urls.len() as u64 + init_url.is_some() as u64, Ordering::Relaxed);

    if let Some(u) = &init_url {
        let b = get_retry(app, u, &referer, &req.cookie).await?;
        f.write_all(&b).await.map_err(|e| format!("write: {e}"))?;
        job.done.fetch_add(1, Ordering::Relaxed);
    }

    // ordered writes, 4 segments in flight
    let mut stream = futures::stream::iter(0..seg_urls.len())
        .map(|i| {
            let (app, segs, job) = (app.clone(), seg_urls.clone(), job.clone());
            let (referer, cookie) = (referer.clone(), req.cookie.clone());
            async move {
                if job.cancel.load(Ordering::Relaxed) {
                    Err("cancelled".into())
                } else {
                    while parked(&app, &job) {
                        // пауза: новые сегменты не запрашиваем, поток открыт
                        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    }
                    get_retry(&app, &segs[i], &referer, &cookie).await
                }
            }
        })
        .buffered(4);
    while let Some(r) = stream.next().await {
        let b = r?;
        if job.cancel.load(Ordering::Relaxed) {
            return Err("cancelled".into());
        }
        f.write_all(&b).await.map_err(|e| format!("write: {e}"))?;
        job.done.fetch_add(1, Ordering::Relaxed);
        job.bytes.fetch_add(b.len() as u64, Ordering::Relaxed);
    }
    f.flush().await.map_err(|e| e.to_string())?;

    let filename = remux(app, &dir, id, filename, req.format.as_deref()).await?;
    let filename = apply_name(app, &filename, &req.name)?;
    record_source(app, &filename, &req.url);

    *job.st.lock().unwrap() = JobState::Done(filename);
    Ok(())
}

// задание припарковано: своя пауза или глобальная
fn parked(app: &App, job: &Job) -> bool {
    job.paused.load(Ordering::Relaxed) || app.paused_all.load(Ordering::Relaxed)
}

// прямое скачивание одного файла (без сегментов): прогресс в байтах, ремукс тот же
async fn download_direct(
    app: &App,
    job: &Arc<Job>,
    id: u64,
    req: &NewJob,
    url_str: &str,
    referer: &str,
) -> Result<(), String> {
    let u = Url::parse(url_str).map_err(|e| format!("bad url: {e}"))?;
    let dir = match &req.dir {
        Some(d) => safe_rel(d)?,
        None => PathBuf::new(),
    };
    tokio::fs::create_dir_all(app.out.join(&dir)).await.map_err(|e| format!("mkdir: {e}"))?;
    let filename = dir.join(format!("hls-{id}.mp4")).to_string_lossy().to_string();
    let mut f = tokio::fs::File::create(app.out.join(&filename))
        .await
        .map_err(|e| format!("create file: {e}"))?;

    let mut resp = app.client.get(u.clone()).header(reqwest::header::REFERER, referer).send().await
        .map_err(|e| format!("file: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("file HTTP {} — токен мёртв", resp.status()));
    }
    job.total.store(resp.content_length().unwrap_or(0), Ordering::Relaxed);
    let mut got = 0u64;
    while let Some(chunk) = resp.chunk().await.map_err(|e| format!("read: {e}"))? {
        // ponytail: пауза держит соединение открытым; долгая пауза может убить его сервером — тогда задача упадёт
        while parked(app, job) {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        if job.cancel.load(Ordering::Relaxed) {
            return Err("cancelled".into());
        }
        f.write_all(&chunk).await.map_err(|e| format!("write: {e}"))?;
        got += chunk.len() as u64;
        job.done.store(got, Ordering::Relaxed);
        job.bytes.fetch_add(chunk.len() as u64, Ordering::Relaxed);
    }
    f.flush().await.map_err(|e| e.to_string())?;

    let filename = remux(app, &dir, id, filename, req.format.as_deref()).await?;
    let filename = apply_name(app, &filename, &req.name)?;
    record_source(app, &filename, &req.url);

    *job.st.lock().unwrap() = JobState::Done(filename);
    Ok(())
}

// RESOLUTION=WxH → «качество» = КОРОТКАЯ сторона: у вертикального видео 1080x1920 это 1080p (так его называет и сайт),
// а высота 1920 браковала бы единственный вариант с «quality ≤1080p not found in master playlist»
fn resolution_height(line: &str) -> Option<u64> {
    let i = line.find("RESOLUTION=")? + 11;
    let rest = &line[i..];
    let x = rest.find(['x', 'X'])?;
    let w: u64 = rest[..x].parse().ok()?;
    let h: String = rest[x + 1..].chars().take_while(|c| c.is_ascii_digit()).collect();
    Some(w.min(h.parse().ok()?))
}

// текст МЕДИА-плейлиста: если перед нами мастер — доходим до лучшего варианта
async fn media_text(app: &App, text: &str, base: &Url, referer: &str, cookie: &str) -> Result<String, String> {
    match pick_variant(text) {
        Some(v) => {
            let vu = base.join(v).map_err(|e| e.to_string())?;
            fetch_playlist(app, vu.as_str(), referer, cookie).await.map(|(_, t)| t)
        }
        None => Ok(text.to_string()),
    }
}

async fn probe(State(app): State<App>, Json(p): Json<ProbeReq>) -> Response {
    let url = match Url::parse(p.url.trim()) {
        Ok(u) => u,
        Err(e) => return (StatusCode::UNPROCESSABLE_ENTITY, format!("bad url: {e}")).into_response(),
    };
    if is_yt(&url) {
        return yt_probe(&url).await;
    }
    let referer = if p.referer.is_empty() { origin(&url) } else { p.referer.clone() };
    let base = match fetch_playlist(&app, url.as_str(), &referer, &p.cookie).await {
        Ok(v) => v,
        Err(e) => return (StatusCode::BAD_GATEWAY, e).into_response(),
    };
    let mut qualities: Vec<u64> = Vec::new();
    let mut title: Option<String> = None;
    // медиа-плейлист первого работающего кандидата — для определения контейнера
    let media = if is_playlist_url(&url) {
        let text = base.1;
        for l in text.lines().filter(|l| l.starts_with("#EXT-X-STREAM-INF")) {
            if let Some(h) = resolution_height(l) {
                if !qualities.contains(&h) {
                    qualities.push(h);
                }
            }
        }
        match media_text(&app, &text, &base.0, &referer, &p.cookie).await {
            Ok(t) => t,
            Err(e) => return (StatusCode::BAD_GATEWAY, e).into_response(),
        }
    } else {
        // имя видео: тянем страницу только если скрейп-путь и так её уже скачает — экономим запрос
        title = page_title(&base.1);
        let cands = match page_candidates(&app, url.as_str(), &referer, &p.cookie).await {
            Ok(c) => c,
            Err(e) => return (StatusCode::BAD_GATEWAY, e).into_response(),
        };
        for (q, _) in &cands {
            if let Some(q) = q {
                if !qualities.contains(q) {
                    qualities.push(*q);
                }
            }
        }
        let mut mt = None;
        for (_, u) in cands.iter().take(8) {
            if !u.to_ascii_lowercase().contains(".m3u8") {
                continue; // прямой файл — не плейлист
            }
            if let Ok((st, t)) = fetch_playlist(&app, u, &referer, &p.cookie).await {
                if t.contains("EXTM3U") {
                    if let Ok(t) = media_text(&app, &t, &st, &referer, &p.cookie).await {
                        mt = Some(t);
                        break;
                    }
                }
            }
        }
        let has_direct = cands.iter().any(|(_, u)| !u.to_ascii_lowercase().contains(".m3u8"));
        match mt {
            Some(t) => t,
            None if has_direct => String::new(), // качество есть, скачивание пойдёт прямым файлом
            None => return (StatusCode::BAD_GATEWAY, "ни один m3u8 не открылся").into_response(),
        }
    };
    qualities.sort_unstable_by(|a, b| b.cmp(a));
    let source = if media.contains("#EXT-X-MAP") || media.is_empty() { "mp4" } else { "ts" };
    Json(json!({ "qualities": qualities, "source": source, "title": title })).into_response()
}

// youtube: метаданные одним yt-dlp -J (без скачивания)
async fn yt_probe(url: &Url) -> Response {
    let out = tokio::process::Command::new("yt-dlp")
        .args(["-J", "--no-playlist", "--no-warnings", url.as_str()])
        .output()
        .await;
    let out = match out {
        Ok(o) if o.status.success() => o,
        Ok(o) => return (StatusCode::BAD_GATEWAY, format!("yt-dlp: {}", String::from_utf8_lossy(&o.stderr).lines().last().unwrap_or(""))).into_response(),
        Err(e) => return (StatusCode::BAD_GATEWAY, format!("yt-dlp не запустился: {e}")).into_response(),
    };
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or(serde_json::Value::Null);
    let mut hs: Vec<u64> = v["formats"]
        .as_array()
        .map(|fs| {
            fs.iter()
                .filter(|f| f["vcodec"].as_str().map_or(false, |c| c != "none"))
                .filter_map(|f| f["height"].as_u64())
                .collect()
        })
        .unwrap_or_default();
    hs.sort_unstable_by(|a, b| b.cmp(a));
    hs.dedup();
    Json(json!({ "qualities": hs, "source": "youtube", "title": v["title"].as_str() })).into_response()
}

// ── актер: все видео модели (pornhub /model/<имя>) ──────────────────────────
// имя модели из ссылки: любой поддомен pornhub.com (www/rt/de…), /model/<имя>[/…]; чужое не принимаем
fn model_name(u: &Url) -> Option<String> {
    if !u.host_str()?.ends_with("pornhub.com") {
        return None;
    }
    let n = u.path().trim_end_matches('/').strip_prefix("/model/")?.split('/').next()?;
    (!n.is_empty() && n != "." && n != ".." && n.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)))
        .then(|| n.to_string())
}

// (viewkey, название) из списка: <a href="/view_video.php?viewkey=…" title="…" class="… thumbnailTitle …">
// класс отличает ролики модели от «похожих» в шапке той же страницы
fn parse_video_list(html: &str) -> Vec<(String, String)> {
    const A: &str = "href=\"/view_video.php?viewkey=";
    let mut out: Vec<(String, String)> = Vec::new();
    let mut i = 0;
    while let Some(p) = html[i..].find(A) {
        let tag = i + p;
        i = tag + A.len();
        let Some(vk_end) = html[i..].find('"') else { break };
        let vk = &html[i..i + vk_end];
        i += vk_end;
        let Some(tag_end) = html[i..].find('>') else { break };
        i += tag_end;
        let attrs = &html[tag..i];
        let title = attrs.split("title=\"").nth(1).and_then(|t| t.split('"').next()).map_or_else(String::new, unesc);
        if attrs.contains("thumbnailTitle") && vk.chars().all(|c| c.is_ascii_alphanumeric()) && !out.iter().any(|(v, _)| v == vk) {
            out.push((vk.to_string(), if title.is_empty() { vk.to_string() } else { title }));
        }
    }
    out
}

// (viewkey, название) со всех страниц /model/<имя>/videos (40 роликов/стр.; страница за последней — 404;
// 403 — лимит запросов сайта, пережидаем). Страницу с challenge дочитывает браузер — иначе список
// молча обрезался бы. true в кортеже — уперлись в потолок страниц, на сайте есть ещё
// ponytail: потолок 50 страниц (2000 роликов), 4 страницы одновременно; лимит сайта пережидается повтором (до 5×4с на страницу)
enum Fetched {
    Html(String),
    End,       // страница за последней
    Challenge, // пустышка: ждёт браузера
}

async fn model_videos(app: &App, name: &str) -> Result<(Vec<(String, String)>, bool), String> {
    const MAX_PAGES: u32 = 50;
    let client = app.client.clone();
    let url_of = |p: u32| format!("https://www.pornhub.com/model/{name}/videos?page={p}");
    let mut pages = futures::stream::iter(1..=MAX_PAGES)
        .map(|p| {
            let client = client.clone();
            async move {
                let url = url_of(p);
                let (mut tries, mut stubs, mut net) = (0, 0, 0);
                let out: Result<Fetched, String> = loop {
                    // сайт/CDN рвут соединения (сброс, обрыв чтения) — пережидаем; статусы ниже не повторяем
                    let fetched = async {
                        let r = client.get(&url).send().await?;
                        let s = r.status();
                        Ok::<_, reqwest::Error>((s, r.text().await?))
                    }.await;
                    let (status, html) = match fetched {
                        Ok(x) => x,
                        Err(e) if net < 2 => {
                            net += 1;
                            eprintln!("pornhub: страница {p}: {} — повтор {net}/2", cause(&e));
                            tokio::time::sleep(Duration::from_millis(500 * net)).await;
                            continue;
                        }
                        Err(e) => break Err(format!("pornhub: {}", cause(&e))),
                    };
                    if status.is_success() {
                        if html.len() >= STUB_BYTES {
                            break Ok(Fetched::Html(html));
                        }
                        if stubs >= STUB_TRIES {
                            eprintln!("pornhub: страница {p} — challenge, дочитает браузер");
                            break Ok(Fetched::Challenge);
                        }
                        stubs += 1;
                        tokio::time::sleep(STUB_WAIT).await;
                        continue;
                    }
                    break match status.as_u16() {
                        404 => Ok(Fetched::End), // страница за последней
                        // лимит запросов сайта («Service Unavailable»): снимается через несколько секунд — ждём и повторяем
                        403 if tries < R403_TRIES => {
                            tries += 1;
                            eprintln!("pornhub: лимит запросов, страница {p} — жду и повторяю ({tries}/{R403_TRIES})");
                            tokio::time::sleep(R403).await;
                            continue;
                        }
                        403 => Err("pornhub ограничил запросы (403) — подождите минуту и повторите".into()),
                        s => Err(format!("pornhub: HTTP {s} (страница {p})")),
                    };
                };
                out
            }
        })
        .buffered(4);
    let mut parts: Vec<Option<String>> = Vec::new(); // индекс = страница − 1; None — challenge, ждёт браузера
    let mut done = 0;
    while let Some(r) = pages.next().await {
        done += 1;
        parts.push(match r? {
            Fetched::Html(h) => Some(h),
            Fetched::Challenge => None,
            Fetched::End => break,
        });
    }
    if parts.iter().any(Option::is_none) {
        // по порядку: первая страница без списка — за последней, остальные не читаем
        let challenged: Vec<usize> = parts.iter().enumerate().filter_map(|(i, p)| p.is_none().then_some(i)).collect();
        let urls: Vec<String> = challenged.iter().map(|i| url_of(*i as u32 + 1)).collect();
        for (i, html) in challenged.into_iter().zip(browser_html(&urls, |h| parse_video_list(h).is_empty()).await?) {
            parts[i] = Some(html);
        }
    }
    let mut list = Vec::new();
    for html in parts.iter().flatten() {
        let vids = parse_video_list(html);
        if vids.is_empty() {
            if list.is_empty() {
                return Err("на странице нет списка видео: разметка изменилась или модель не найдена".into());
            }
            break;
        }
        list.extend(vids);
    }
    Ok((list, done == MAX_PAGES as usize))
}

#[derive(Deserialize)]
struct ActorReq {
    url: String,
}

// реальные качества роликов (mediaDefinition в HTML страницы видео): один GET на видео без браузера и повторов,
// 4 одновременно. Сайт после нескольких десятков таких заходов отвечает 403/пустышкой — как только пошла серия
// отказов, дальше не долбим (иначе лимит держится дольше и мешает закачкам): у остальных в гриде останется «Авто»
const QUAL_T: Duration = Duration::from_secs(8); // одна страница видео
const QUAL_TOTAL: Duration = Duration::from_secs(60); // весь этап
const QUAL_FAILS: u32 = 8; // отказов подряд → стоп

async fn video_qualities(app: &App, list: &[(String, String)]) -> HashMap<String, Vec<u64>> {
    let client = app.client.clone();
    let mut pages = futures::stream::iter(list.iter().cloned())
        .map(|(vk, _)| {
            let client = client.clone();
            let url = format!("https://www.pornhub.com/view_video.php?viewkey={vk}");
            async move {
                let page = tokio::time::timeout(QUAL_T, async {
                    client.get(&url).header(reqwest::header::REFERER, "https://www.pornhub.com/").send().await?.text().await
                }).await;
                // пустышка (challenge, ~1.5 КБ) — то же отказ
                (vk, page.ok().and_then(|r| r.ok()).filter(|h| h.len() >= STUB_BYTES))
            }
        })
        .buffer_unordered(4);
    let deadline = tokio::time::Instant::now() + QUAL_TOTAL;
    let (mut got, mut fails) = (HashMap::new(), 0);
    while fails < QUAL_FAILS {
        let Ok(Some((vk, html))) = tokio::time::timeout_at(deadline, pages.next()).await else { break };
        let Some(html) = html else { fails += 1; continue };
        fails = 0;
        let mut q: Vec<u64> = Vec::new();
        for (h, _) in extract_m3u8_urls(&html) {
            if let Some(h) = h {
                if !q.contains(&h) {
                    q.push(h);
                }
            }
        }
        q.sort_unstable_by(|a, b| b.cmp(a));
        got.insert(vk, q);
    }
    got
}

async fn actor_videos(State(app): State<App>, Json(req): Json<ActorReq>) -> Response {
    let name = match Url::parse(req.url.trim()).ok().and_then(|u| model_name(&u)) {
        Some(n) => n,
        None => return (StatusCode::BAD_REQUEST, "нужна ссылка вида https://www.pornhub.com/model/…").into_response(),
    };
    let t0 = std::time::Instant::now();
    match model_videos(&app, &name).await {
        Ok((list, cut)) => {
            eprintln!("список: {} видео за {}с", list.len(), t0.elapsed().as_secs());
            let got = video_qualities(&app, &list).await;
            eprintln!("качества: найдены у {} из {} видео, еще {}с", got.len(), list.len(), t0.elapsed().as_secs());
            Json(json!({
                // порядок строк — как на сайте (новые сверху)
                "list": list.iter().map(|(vk, t)| json!({ "url": format!("https://www.pornhub.com/view_video.php?viewkey={vk}"), "title": t, "qualities": got.get(vk).cloned().unwrap_or_default() })).collect::<Vec<_>>(),
                "cut": cut,
            })).into_response()
        }
        Err(e) => (StatusCode::BAD_GATEWAY, e).into_response(),
    }
}

async fn index() -> Response {
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], include_str!("../index.html")).into_response()
}

async fn new_job(State(app): State<App>, Extension(ctx): Extension<UserCtx>, Json(mut req): Json<NewJob>) -> Response {
    // не-админ качает в свой каталог (явный dir тоже должен быть внутри него)
    if !ctx.admin {
        match req.dir.as_deref().map(str::trim).filter(|d| !d.is_empty()) {
            None => req.dir = Some(ctx.login.clone()),
            Some(d) => match safe_rel(d) {
                Ok(rel) => {
                    if let Some(r) = scope_err(&ctx, &rel) { return r; }
                }
                Err(e) => return (StatusCode::BAD_REQUEST, e).into_response(),
            },
        }
    }
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let job = Arc::new(Job {
        done: AtomicU64::new(0),
        total: AtomicU64::new(0),
        bytes: AtomicU64::new(0),
        cancel: AtomicBool::new(false),
        paused: AtomicBool::new(false),
        child: Mutex::new(None),
        quality: AtomicU64::new(req.quality.unwrap_or(0)),
        url: Mutex::new(req.url.chars().take(80).collect()),
        st: Mutex::new(JobState::Queued),
        req: Mutex::new(Some(req)),
    });
    app.jobs.lock().unwrap().insert(id, job.clone());
    Json(json!({ "id": id })).into_response()
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn lookup(app: &App, id: u64) -> Option<Arc<Job>> {
    app.jobs.lock().unwrap().get(&id).cloned()
}

async fn job_status(State(app): State<App>, AxumPath(id): AxumPath<u64>) -> Response {
    let Some(job) = lookup(&app, id) else {
        return (StatusCode::NOT_FOUND, "no such job").into_response();
    };
    let st = job.st.lock().unwrap();
    let body = match &*st {
        JobState::Queued => json!({ "state": "queued" }),
        JobState::Running => json!({
            "state": "running",
            "done": job.done.load(Ordering::Relaxed),
            "total": job.total.load(Ordering::Relaxed),
            "bytes": job.bytes.load(Ordering::Relaxed),
        }),
        JobState::Done(name) => json!({
            "state": "done",
            "name": name,
            "file": format!("/api/jobs/{id}/file"),
        }),
        JobState::Failed(e) => json!({ "state": "error", "error": e }),
    };
    Json(body).into_response()
}

// очередь: раз в секунду стартуем задачи, пока активных < parallel
// ponytail: поллинг-планировщик вместо семафора — позволяет менять лимит на ходу
async fn scheduler(app: App) {
    loop {
        let limit = app.parallel.load(Ordering::Relaxed);
        let mut running = 0;
        let mut queued: Vec<u64> = Vec::new();
        {
            let jobs = app.jobs.lock().unwrap();
            let mut ids: Vec<_> = jobs.keys().copied().collect();
            ids.sort_unstable();
            for id in ids {
                match &*jobs[&id].st.lock().unwrap() {
                    JobState::Running => running += 1,
                    // припаркованное (своя пауза или глобальная) в очередь старта не берём
                    JobState::Queued if !parked(&app, &jobs[&id]) => queued.push(id),
                    _ => {}
                }
            }
        }
        for id in queued.into_iter().take(limit.saturating_sub(running)) {
            let Some(job) = lookup(&app, id) else { continue };
            let req = job.req.lock().unwrap().take();
            let Some(req) = req else { continue };
            *job.st.lock().unwrap() = JobState::Running;
            let app2 = app.clone();
            tokio::spawn(async move {
                if let Err(e) = run_job(&app2, id, &req, &job).await {
                    // запрос оставляем: неудавшееся задание можно повторить («↻», yt-dlp продолжит по .part)
                    *job.req.lock().unwrap() = Some(req);
                    *job.st.lock().unwrap() = if e == "paused" { JobState::Queued } else { JobState::Failed(e) };
                }
            });
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}

async fn jobs_list(State(app): State<App>) -> Response {
    let all = app.paused_all.load(Ordering::Relaxed);
    let jobs = app.jobs.lock().unwrap();
    let mut ids: Vec<_> = jobs.keys().copied().collect();
    ids.sort_unstable();
    let list: Vec<_> = ids.iter().map(|id| {
        let j = &jobs[id];
        let st = j.st.lock().unwrap();
        let paused = j.paused.load(Ordering::Relaxed) || all;
        let (state, name, error) = match &*st {
            JobState::Queued => ("queued", None, None),
            JobState::Running => ("running", None, None),
            JobState::Done(n) => ("done", Some(n.clone()), None),
            JobState::Failed(e) => ("error", None, Some(e.clone())),
        };
        json!({
            "id": id,
            "url": j.url.lock().unwrap().clone(),
            "quality": j.quality.load(Ordering::Relaxed),
            "state": state,
            "done": j.done.load(Ordering::Relaxed),
            "total": j.total.load(Ordering::Relaxed),
            "bytes": j.bytes.load(Ordering::Relaxed),
            "name": name,
            "error": error,
            "paused": paused,
        })
    }).collect();
    Json(json!({ "jobs": list, "all": all })).into_response()
}

async fn job_delete(State(app): State<App>, AxumPath(id): AxumPath<u64>) -> Response {
    let Some(job) = app.jobs.lock().unwrap().remove(&id) else {
        return (StatusCode::NOT_FOUND, "no such job").into_response();
    };
    job.cancel.store(true, Ordering::Relaxed); // бегущую задачу останавливаем
    kill_child(&job);
    StatusCode::NO_CONTENT.into_response()
}

fn kill_child(job: &Arc<Job>) {
    if let Some(mut c) = job.child.lock().unwrap().take() {
        tokio::spawn(async move {
            let _ = c.kill().await;
        });
    }
}

// настройка «одновременных загрузок»: AtomicUsize + файл рядом с загрузками
// репозиторий «Обновления» — константа, а не настройка: «Обновить» ставит любой бинарник из указанного репозитория, и правом раздавать эту ссылку через интерфейс никто не должен обладать
const UPDATE_URL: &str = "https://github.com/BagmanovIlnar/hls_dl";
const UPDATE_ASSET: &str = "hls-dl-x86_64-unknown-linux-musl"; // единственная архитектура, под которую CI собирает статический бинарник

// https://github.com/<владелец>/<репозиторий>[.git][/…] → (владелец, репозиторий)
fn gh_repo(url: &str) -> Option<(String, String)> {
    let rest = url.trim().trim_end_matches('/').trim_end_matches(".git").strip_prefix("https://github.com/")?;
    let mut it = rest.split('/');
    Some((it.next()?.to_string(), it.next()?.to_string()))
}

async fn settings_get(State(app): State<App>) -> Response {
    Json(json!({ "parallel": app.parallel.load(Ordering::Relaxed) })).into_response()
}

async fn settings_set(State(app): State<App>, Json(req): Json<serde_json::Value>) -> Response {
    let mut resp = json!({});
    if let Some(n) = req.get("parallel").and_then(|v| v.as_u64()) {
        let n = n.clamp(1, 8) as usize;
        app.parallel.store(n, Ordering::Relaxed);
        let _ = app.db.lock().unwrap().execute("INSERT OR REPLACE INTO settings(k, v) VALUES ('parallel', ?1)", [n.to_string()]); // переживает рестарт
        resp["parallel"] = json!(n);
    }
    if resp.as_object().is_some_and(|o| o.is_empty()) {
        return (StatusCode::BAD_REQUEST, "нужно { 'parallel': N }").into_response();
    }
    Json(resp).into_response()
}

// ---------- обновление из браузера: последний релиз GitHub (CI собирает бинарник на каждый push в main) ----------
fn version_json() -> serde_json::Value {
    json!({ "built": env!("BUILD_TIME").parse::<u64>().unwrap_or(0), "sha": env!("BUILD_SHA"), "url": UPDATE_URL, "asset": UPDATE_ASSET })
}

async fn version() -> Response {
    Json(version_json()).into_response()
}

// последний релиз; ошибка GitHub → 502 с текстом (в интерфейсе видно причину)
async fn latest_release(client: &reqwest::Client, url: &str) -> Result<serde_json::Value, Response> {
    let Some((o, r)) = gh_repo(url) else {
        return Err((StatusCode::BAD_REQUEST, format!("не понял ссылку репозитория: {url}")).into_response());
    };
    let res = client
        .get(format!("https://api.github.com/repos/{o}/{r}/releases/latest"))
        .header(reqwest::header::USER_AGENT, "hls-dl")
        .timeout(std::time::Duration::from_secs(15))
        .send()
        .await
        // Display у reqwest обрезает цепочку причин (dns error / connection reset / tls handshake eof) — идём по source()
        .map_err(|e| {
            let mut why = e.to_string();
            for s in std::iter::successors(std::error::Error::source(&e), |x| std::error::Error::source(*x)) {
                why.push_str(": ");
                why.push_str(&s.to_string());
            }
            (StatusCode::BAD_GATEWAY, format!("GitHub недоступен: {why}")).into_response()
        })?;
    let st = res.status();
    if !st.is_success() {
        let t = res.text().await.unwrap_or_default();
        let t: String = t.chars().take(300).collect();
        return Err((StatusCode::BAD_GATEWAY, format!("GitHub {st}: {t}")).into_response());
    }
    let body = res.bytes().await.map_err(|e| (StatusCode::BAD_GATEWAY, format!("GitHub: {e}")).into_response())?;
    Ok(serde_json::from_slice(&body).unwrap_or_default())
}

async fn update_check(State(app): State<App>, Extension(ctx): Extension<UserCtx>) -> Response {
    if let Err(r) = need_admin(&ctx) {
        return r;
    }
    let url = UPDATE_URL;
    match latest_release(&app.client, url).await {
        Ok(j) => Json(json!({ "url": url, "version": version_json(), "release": {
            "tag": j["tag_name"], "name": j["name"], "published_at": j["published_at"], "page": j["html_url"],
            "assets": j["assets"].as_array().map(|a| a.iter().map(|x| json!({ "name": x["name"], "size": x["size"], "url": x["browser_download_url"] })).collect::<Vec<_>>()).unwrap_or_default() } })).into_response(),
        Err(r) => r,
    }
}

// скачивает бинарник последнего релиза, сверяет sha256, подменяет свой файл и через полторы секунды выходит — рестарт-политика контейнера поднимает новую версию
async fn update_apply(State(app): State<App>, Extension(ctx): Extension<UserCtx>) -> Response {
    if let Err(r) = need_admin(&ctx) {
        return r;
    }
    // релиз CI — только x86_64 (UPDATE_ASSET): на другой архитектуре кнопка поставила бы нерабочий бинарник
    if !cfg!(target_arch = "x86_64") {
        return (StatusCode::BAD_REQUEST, format!("самообновление только для x86_64, а здесь {} — обновите образ/бинарник вручную", std::env::consts::ARCH)).into_response();
    }
    let j = match latest_release(&app.client, UPDATE_URL).await {
        Ok(j) => j,
        Err(r) => return r,
    };
    let asset = |name: &str| j["assets"].as_array().and_then(|a| a.iter().find(|x| x["name"] == name)).map(|x| (x["browser_download_url"].as_str().unwrap_or("").to_string(), x["size"].as_u64().unwrap_or(0)));
    let Some((bin_url, bin_size)) = asset(UPDATE_ASSET) else {
        return (StatusCode::BAD_GATEWAY, format!("в последнем релизе нет {UPDATE_ASSET}")).into_response();
    };
    let Some((sum_url, _)) = asset(&format!("{UPDATE_ASSET}.sha256")) else {
        return (StatusCode::BAD_GATEWAY, format!("в последнем релизе нет {UPDATE_ASSET}.sha256")).into_response();
    };
    let get = |u: &str| app.client.get(u).header(reqwest::header::USER_AGENT, "hls-dl").timeout(std::time::Duration::from_secs(600)).send();
    let bin = match get(&bin_url).await {
        Ok(r) if r.status().is_success() => r.bytes().await.unwrap_or_default(),
        Ok(r) => return (StatusCode::BAD_GATEWAY, format!("файл {UPDATE_ASSET}: GitHub {}", r.status())).into_response(),
        Err(e) => return (StatusCode::BAD_GATEWAY, format!("файл {UPDATE_ASSET}: {e}")).into_response(),
    };
    if bin.len() as u64 != bin_size {
        return (StatusCode::BAD_GATEWAY, format!("файл {UPDATE_ASSET}: скачалось {} байт вместо {bin_size}", bin.len())).into_response();
    }
    let want = match get(&sum_url).await {
        Ok(r) if r.status().is_success() => r.text().await.unwrap_or_default(),
        _ => return (StatusCode::BAD_GATEWAY, "не получил sha256".to_string()).into_response(),
    };
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("путь к своему бинарнику: {e}")).into_response(),
    };
    if let Err(e) = install(bin.to_vec(), &want, &exe) {
        return (StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }
    println!("update: установлен релиз {} ({} байт) — перезапуск", j["tag_name"].as_str().unwrap_or("?"), bin_size);
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        std::process::exit(0);
    });
    Json(json!({ "ok": true, "tag": j["tag_name"] })).into_response()
}

// пишет <бинарник>.new, проверяет sha256 (файл вида «<hex>  <имя>»), переименовывает поверх работающего файла
fn install(bin: Vec<u8>, sha256_line: &str, exe: &std::path::Path) -> Result<(), String> {
    use sha2::{Digest, Sha256};
    let sum: String = Sha256::digest(&bin).iter().map(|b| format!("{b:02x}")).collect();
    let want = sha256_line.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
    if want != sum {
        return Err(format!("sha256 не совпал: ожидался {want}, получен {sum}"));
    }
    let tmp = exe.with_extension("new");
    std::fs::write(&tmp, &bin).map_err(|e| format!("запись {}: {e}", tmp.display()))?;
    let mut p = std::fs::metadata(&tmp).map_err(|e| e.to_string())?.permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        p.set_mode(0o755);
    }
    std::fs::set_permissions(&tmp, p).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &exe).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("заменить {}: {e}", exe.display())
    })
}

async fn job_cancel(State(app): State<App>, AxumPath(id): AxumPath<u64>) -> Response {
    match lookup(&app, id) {
        Some(j) => {
            j.cancel.store(true, Ordering::Relaxed);
            kill_child(&j);
            StatusCode::NO_CONTENT.into_response()
        }
        None => (StatusCode::NOT_FOUND, "no such job").into_response(),
    }
}

// «↻»: неудавшееся задание — обратно в очередь с тем же запросом (yt-dlp продолжит по .part, HLS качается заново)
fn requeue(job: &Job) -> bool {
    if job.req.lock().unwrap().is_none() {
        return false;
    }
    let mut st = job.st.lock().unwrap();
    if !matches!(&*st, JobState::Failed(_)) {
        return false;
    }
    for a in [&job.done, &job.total, &job.bytes] {
        a.store(0, Ordering::Relaxed);
    }
    job.cancel.store(false, Ordering::Relaxed);
    job.paused.store(false, Ordering::Relaxed);
    *st = JobState::Queued;
    true
}

async fn job_retry(State(app): State<App>, AxumPath(id): AxumPath<u64>) -> Response {
    match lookup(&app, id) {
        Some(j) if requeue(&j) => StatusCode::NO_CONTENT.into_response(),
        Some(_) => (StatusCode::CONFLICT, "повторить можно только неудавшееся задание").into_response(),
        None => (StatusCode::NOT_FOUND, "no such job").into_response(),
    }
}

// пауза/пуск одного задания: yt-задание киллится и возвращается в очередь (продолжит по .part)
async fn job_pause(State(app): State<App>, AxumPath(id): AxumPath<u64>) -> Response {
    match lookup(&app, id) {
        Some(j) => {
            if !matches!(&*j.st.lock().unwrap(), JobState::Queued | JobState::Running) {
                return (StatusCode::CONFLICT, "задание не активно").into_response();
            }
            let v = !j.paused.load(Ordering::Relaxed);
            j.paused.store(v, Ordering::Relaxed);
            if v {
                kill_child(&j);
            }
            StatusCode::NO_CONTENT.into_response()
        }
        None => (StatusCode::NOT_FOUND, "no such job").into_response(),
    }
}

// глобальная пауза/пуск всех загрузок
async fn pause_all(State(app): State<App>) -> Response {
    let v = !app.paused_all.load(Ordering::Relaxed);
    app.paused_all.store(v, Ordering::Relaxed);
    if v {
        // yt-процессы киллим (вернутся в очередь), HLS-задачи припаркуются сами на следующем сегменте
        let jobs: Vec<_> = app.jobs.lock().unwrap().values().cloned().collect();
        for j in jobs {
            if matches!(&*j.st.lock().unwrap(), JobState::Running) {
                kill_child(&j);
            }
        }
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn job_file(State(app): State<App>, AxumPath(id): AxumPath<u64>) -> Response {
    let Some(job) = lookup(&app, id) else {
        return (StatusCode::NOT_FOUND, "no such job").into_response();
    };
    let name = match &*job.st.lock().unwrap() {
        JobState::Done(n) => n.clone(),
        _ => return (StatusCode::CONFLICT, "job not finished").into_response(),
    };
    match tokio::fs::File::open(app.out.join(&name)).await {
        Ok(f) => {
            let mime = match name.rsplit('.').next().unwrap_or("") {
                "mp4" => "video/mp4",
                "mkv" => "video/x-matroska",
                "mp3" => "audio/mpeg",
                _ => "video/mp2t",
            };
            Response::builder()
                .header(header::CONTENT_TYPE, mime)
                .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}\"", name.replace('/', "_")))
                .body(Body::from_stream(tokio_util::io::ReaderStream::new(f)))
                .unwrap()
        }
        Err(_) => (StatusCode::NOT_FOUND, "file gone").into_response(),
    }
}

// ---------- WebDAV + браузер файлов поверх downloads/ ----------

// путь без выхода за корень: без .., \\, \0
fn safe_rel(p: &str) -> Result<PathBuf, String> {
    let mut out = PathBuf::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => return Err("no .. allowed".into()),
            s if s.contains('\\') || s.contains('\0') => return Err("bad name".into()),
            s => out.push(s),
        }
    }
    Ok(out)
}

fn xml_esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn pdecode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn copy_dir_all(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for e in std::fs::read_dir(src)? {
        let e = e?;
        let t = dst.join(e.file_name());
        if e.file_type()?.is_dir() {
            copy_dir_all(&e.path(), &t)?;
        } else {
            std::fs::copy(e.path(), t)?;
        }
    }
    Ok(())
}

fn ext_mime(name: &str) -> &'static str {
    match name.rsplit('.').next().unwrap_or("") {
        "mp4" | "m4v" => "video/mp4",
        "mkv" => "video/x-matroska",
        "mp3" => "audio/mpeg",
        "ts" => "video/mp2t",
        _ => "application/octet-stream",
    }
}

// %-кодирование пути для Location (urlencoding-crate ради одной строки не тащим)
fn pencode(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => o.push(b as char),
            _ => o.push_str(&format!("%{b:02X}")),
        }
    }
    o
}

// один <D:response> для PROPFIND
fn prop_xml(rel: &Path, full: &Path) -> String {
    let is_dir = full.is_dir();
    let name = rel.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let disp = rel.to_string_lossy().replace('/', "_");
    let mut href = if rel.as_os_str().is_empty() {
        "/dav".to_string()
    } else {
        format!("/dav/{}", rel.to_string_lossy())
    };
    if is_dir {
        href.push('/');
    }
    let meta = std::fs::metadata(full).ok();
    let len = if is_dir { "".into() } else { format!("<D:getcontentlength>{}</D:getcontentlength>", meta.as_ref().map_or(0, |m| m.len())) };
    let ct = if is_dir { "".into() } else { format!("<D:getcontenttype>{}</D:getcontenttype>", ext_mime(&name)) };
    format!(
        "<D:response><D:href>{}</D:href><D:propstat><D:prop><D:displayname>{}</D:displayname><D:resourcetype>{}</D:resourcetype>{}{}</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
        xml_esc(&href),
        xml_esc(&disp),
        if is_dir { "<D:collection/>" } else { "" },
        len,
        ct
    )
}

// просмотр .ts/.mkv: браузер их не играет — ремуксим в fMP4 потоком, без перекодирования
// ponytail: seek по непрогруженному — не работает (нет Range поверх пайпа); для этого есть mp4-конвертация
async fn preview(State(app): State<App>, Extension(ctx): Extension<UserCtx>, axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>) -> Response {
    let rel = match safe_rel(q.get("path").map(String::as_str).unwrap_or("")) {
        Ok(r) => r,
        Err(e) => return (StatusCode::BAD_REQUEST, e).into_response(),
    };
    if let Some(r) = scope_err(&ctx, &rel) { return r; }
    let full = app.out.join(&rel);
    if !full.is_file() {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    // кэшируем ремукс в fMP4 и отдаём через /dav — там Range/206, перемотка работает
    // global_sidx: индекс фрагментов в начале файла, браузер сикает по нему
    let cache = app.out.join(format!(".preview/{}.mp4", rel.to_string_lossy().replace('/', "_")));
    if !cache.exists() {
        if let Some(p) = cache.parent() {
            let _ = tokio::fs::create_dir_all(p).await;
        }
        let tmp = cache.with_extension("part");
        let st = tokio::process::Command::new("ffmpeg")
            .arg("-y").arg("-v").arg("error").arg("-i").arg(&full)
            .args(["-c", "copy", "-bsf:a", "aac_adtstoasc", "-movflags", "+frag_keyframe+empty_moov+default_base_moof+global_sidx", "-f", "mp4"])
            .arg(&tmp)
            .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
            .output()
            .await;
        match st {
            Ok(o) if o.status.success() => {
                let _ = tokio::fs::rename(&tmp, &cache).await;
            }
            _ => {
                let _ = tokio::fs::remove_file(&tmp).await;
                return (StatusCode::INTERNAL_SERVER_ERROR, "ffmpeg не смог ремуксить").into_response();
            }
        }
    }
    let loc = format!("/dav/{}", pencode(&format!(".preview/{}", cache.file_name().unwrap_or_default().to_string_lossy())));
    Response::builder()
        .status(StatusCode::FOUND)
        .header(header::LOCATION, loc)
        .header(header::CACHE_CONTROL, "no-cache")
        .body(Body::empty())
        .unwrap()
}

// позиция «случайного» кадра: 10–90 % длительности, случай детерминирован путём — кэш по пути+mtime и
// max-age браузера остаются честными, кадр не прыгает между заходами; None = длительность неизвестна → как раньше (3 с)
fn frame_pos(key: &str, dur: Option<f64>) -> f64 {
    use std::hash::{Hash, Hasher};
    match dur {
        Some(d) if d > 1.0 => {
            let mut h = std::collections::hash_map::DefaultHasher::new();
            key.hash(&mut h);
            d * (0.1 + 0.8 * ((h.finish() % 1000) as f64 / 1000.0))
        }
        Some(_) => 0.0, // короче секунды — первый кадр
        None => 3.0,
    }
}

// длительность из баннера `ffmpeg -i F`: «  Duration: 01:02:03.50, start: …» (сам ffmpeg, без ffprobe —
// в образ ставится только ffmpeg); N/A → None
fn parse_duration(stderr: &str) -> Option<f64> {
    let mut it = stderr.split("Duration: ").nth(1)?.split([',', ':']).map(|p| p.trim().parse::<f64>().ok());
    let (h, m, s) = (it.next()??, it.next()??, it.next()??);
    Some(h * 3600.0 + m * 60.0 + s)
}

fn is_video(name: &str) -> bool {
    ["ts", "mkv", "mp4", "m4v", "mov", "webm", "avi"].iter().any(|x| name.to_ascii_lowercase().ends_with(&format!(".{x}")))
}

// видео для кадра папки: всё видео до 3 уровней вниз (PornHub/<модель>/*.mp4), «случайное» по хэшу пути папки;
// список сортируем — порядок read_dir зависит от ФС, а выбор должен быть стабильным, пока состав не меняется
fn pick_video(dir: &Path, key: &str) -> Option<std::path::PathBuf> {
    use std::hash::{Hash, Hasher};
    fn walk(d: &Path, depth: u8, out: &mut Vec<std::path::PathBuf>) {
        if depth == 0 || out.len() >= 2000 { return; } // ponytail: потолок 2000 — дальше кадр всё равно «случайный»
        if let Ok(rd) = std::fs::read_dir(d) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if name.starts_with('.') { continue; }
                if e.path().is_dir() { walk(&e.path(), depth - 1, out); } else if is_video(&name) { out.push(e.path()); }
            }
        }
    }
    let mut v = Vec::new();
    walk(dir, 3, &mut v);
    v.sort();
    let mut h = std::collections::hash_map::DefaultHasher::new();
    key.hash(&mut h);
    (!v.is_empty()).then(|| v[(h.finish() as usize) % v.len()].clone())
}

// кадр из видео для плиток «Загрузок»: ffmpeg -ss <случайная позиция> → один JPEG 320 px; кэш в памяти по пути+mtime,
// браузеру — сутки. ponytail: без LRU — при 300 плитках кэш сбрасывается целиком
static THUMBS: LazyLock<Mutex<HashMap<String, (Option<std::time::SystemTime>, Vec<u8>)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn jpeg(img: Vec<u8>) -> Response {
    Response::builder()
        .header(header::CONTENT_TYPE, "image/jpeg")
        .header(header::CACHE_CONTROL, "max-age=86400")
        .body(Body::from(img))
        .unwrap()
}

async fn thumb(State(app): State<App>, Extension(ctx): Extension<UserCtx>, axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>) -> Response {
    let rel = match safe_rel(q.get("path").map(String::as_str).unwrap_or("")) {
        Ok(r) => r,
        Err(e) => return (StatusCode::BAD_REQUEST, e).into_response(),
    };
    if let Some(r) = scope_err(&ctx, &rel) { return r; }
    let full = app.out.join(&rel);
    let key = rel.to_string_lossy().to_string();
    // папка → кадр из «случайного» видео внутри (иначе плитки PornHub/<модель>/ — сплошные 📁, видео в них на уровень ниже)
    let src = if full.is_dir() { pick_video(&full, &key) } else { Some(full.clone()) };
    let Some(src) = src else { return (StatusCode::NOT_FOUND, "no video inside").into_response() };
    let Ok(meta) = std::fs::metadata(&full) else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    let mtime = meta.modified().ok(); // у папки меняется при добавлении/удалении/переименовании внутри
    if let Some((t, img)) = THUMBS.lock().unwrap().get(&key) {
        if *t == mtime { return jpeg(img.clone()); }
    }
    let dur = tokio::process::Command::new("ffmpeg").arg("-i").arg(&src) // без выхода: баннер в stderr и код 1
        .output()
        .await
        .ok()
        .and_then(|o| parse_duration(&String::from_utf8_lossy(&o.stderr)));
    let pos = frame_pos(&key, dur).to_string();
    let st = tokio::process::Command::new("ffmpeg")
        .args(["-v", "error", "-ss", &pos, "-i"]).arg(&src)
        .args(["-frames:v", "1", "-vf", "scale=320:-2", "-f", "mjpeg", "-q:v", "5", "-"])
        .stderr(std::process::Stdio::null())
        .output()
        .await;
    // нет видеопотока (mp3), пустой/битый файл — 404, плитка остаётся с иконкой
    let img = match st {
        Ok(o) if o.status.success() && o.stdout.len() > 100 => o.stdout,
        _ => return (StatusCode::NOT_FOUND, "no frame").into_response(),
    };
    let mut c = THUMBS.lock().unwrap();
    if c.len() >= 300 { c.clear(); }
    c.insert(key, (mtime, img.clone()));
    jpeg(img)
}

// ponytail: минимальный WebDAV class 1/2 без LOCK — Finder/rclone/kde тянут
async fn dav(State(app): State<App>, req: axum::http::Request<Body>) -> Response {
    let method = req.method().clone();
    let ctx = req.extensions().get::<UserCtx>().cloned();
    let rel = match safe_rel(&pdecode(req.uri().path().trim_start_matches("/dav"))) {
        Ok(r) => r,
        Err(e) => return (StatusCode::BAD_REQUEST, e).into_response(),
    };
    if let Some(r) = ctx.as_ref().and_then(|c| scope_err(c, &rel)) { return r; }
    let full = app.out.join(&rel);
    match method.as_str() {
        "OPTIONS" => Response::builder()
            .header("DAV", "1,2")
            .header("Allow", "OPTIONS, GET, HEAD, PUT, PROPFIND, MKCOL, DELETE, MOVE, COPY")
            .body(Body::empty())
            .unwrap(),
        "PROPFIND" => {
            if !full.exists() {
                return (StatusCode::NOT_FOUND, "not found").into_response();
            }
            let depth = req
                .headers()
                .get("depth")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("1");
            let mut body = String::from(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\">",
            );
            body.push_str(&prop_xml(&rel, &full));
            if depth != "0" && full.is_dir() {
                if let Ok(rd) = std::fs::read_dir(&full) {
                    let mut items: Vec<_> = rd.flatten().collect();
                    items.sort_by_key(|e| (e.file_type().map(|t| t.is_file()).unwrap_or(true), e.file_name()));
                    for e in items {
                        body.push_str(&prop_xml(&rel.join(e.file_name()), &e.path()));
                    }
                }
            }
            body.push_str("</D:multistatus>");
            (
                StatusCode::MULTI_STATUS,
                [(header::CONTENT_TYPE, "application/xml; charset=utf-8")],
                body,
            )
                .into_response()
        }
        "GET" | "HEAD" => match tokio::fs::File::open(&full).await {
            Ok(f) => {
                let len = f.metadata().await.map(|m| m.len()).unwrap_or(0);
                // Range: без 206 <video> не умеет ни играть mp4 с moov в конце, ни сикаться
                let (start, end) = req
                    .headers()
                    .get(header::RANGE)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.strip_prefix("bytes="))
                    .and_then(|v| v.split('-').next().and_then(|s| s.parse::<u64>().ok()))
                    .map(|s| (s, len.saturating_sub(1).max(s)))
                    .unwrap_or((0, len.saturating_sub(1)));
                let (code, f) = if start == 0 {
                    (StatusCode::OK, f)
                } else {
                    let mut f = f;
                    let _ = tokio::io::AsyncSeekExt::seek(&mut f, std::io::SeekFrom::Start(start)).await;
                    (StatusCode::PARTIAL_CONTENT, f)
                };
                let mut b = Response::builder()
                    .status(code)
                    .header(header::CONTENT_TYPE, ext_mime(&full.to_string_lossy()))
                    .header(header::CONTENT_LENGTH, end - start + 1)
                    .header(header::ACCEPT_RANGES, "bytes");
                if code == StatusCode::PARTIAL_CONTENT {
                    b = b.header(header::CONTENT_RANGE, format!("bytes {start}-{end}/{len}"));
                }
                if method.as_str() == "HEAD" {
                    b.body(Body::empty()).unwrap()
                } else {
                    b.body(Body::from_stream(tokio_util::io::ReaderStream::new(f).take((end - start + 1) as usize))).unwrap()
                }
            }
            Err(_) => (StatusCode::NOT_FOUND, "not found").into_response(),
        },
        "PUT" => {
            // ponytail: тело целиком в память — LAN-размеры ок; стриминг если понадобятся гигабайты
            let bytes = match axum::body::to_bytes(req.into_body(), usize::MAX).await {
                Ok(b) => b,
                Err(e) => return (StatusCode::BAD_REQUEST, format!("body: {e}")).into_response(),
            };
            if let Some(p) = full.parent() {
                let _ = tokio::fs::create_dir_all(p).await;
            }
            match tokio::fs::write(&full, &bytes).await {
                Ok(_) => StatusCode::CREATED.into_response(),
                Err(e) => (StatusCode::CONFLICT, e.to_string()).into_response(),
            }
        }
        "MKCOL" => {
            if tokio::fs::create_dir(&full).await.is_ok() {
                StatusCode::CREATED.into_response()
            } else {
                (StatusCode::CONFLICT, "mkdir failed (exists?)").into_response()
            }
        }
        "DELETE" => {
            let r = if full.is_dir() {
                tokio::fs::remove_dir_all(&full).await
            } else {
                tokio::fs::remove_file(&full).await
            };
            match r {
                Ok(_) => StatusCode::NO_CONTENT.into_response(),
                Err(e) => (StatusCode::CONFLICT, e.to_string()).into_response(),
            }
        }
        "MOVE" | "COPY" => {
            let dest = req
                .headers()
                .get("destination")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let dpath = Url::parse(dest).map(|u| u.path().to_string()).unwrap_or_else(|_| dest.to_string());
            let drel = match safe_rel(&pdecode(dpath.trim_start_matches("/dav"))) {
                Ok(r) => r,
                Err(e) => return (StatusCode::BAD_REQUEST, e).into_response(),
            };
            let dfull = app.out.join(&drel);
            let r = if method.as_str() == "MOVE" {
                std::fs::rename(&full, &dfull)
            } else if full.is_dir() {
                copy_dir_all(&full, &dfull)
            } else {
                std::fs::copy(&full, &dfull).map(|_| ())
            };
            match r {
                Ok(_) => StatusCode::CREATED.into_response(),
                Err(e) => (StatusCode::CONFLICT, e.to_string()).into_response(),
            }
        }
        _ => (StatusCode::METHOD_NOT_ALLOWED, "unsupported").into_response(),
    }
}

#[derive(Deserialize)]
struct PathReq {
    path: String,
}

#[derive(Deserialize)]
struct FilesReq {
    path: String,
    offset: Option<usize>,
    limit: Option<usize>,  // постраничность: без них — весь каталог, как раньше
    dirs: Option<bool>,    // только каталоги — дереву «Каталог» файлы не нужны
}

async fn list_files(State(app): State<App>, Extension(ctx): Extension<UserCtx>, Query(q): Query<FilesReq>) -> Response {
    let rel = match safe_rel(&q.path) {
        Ok(r) => r,
        Err(e) => return (StatusCode::BAD_REQUEST, e).into_response(),
    };
    if let Some(r) = scope_err(&ctx, &rel) { return r; }
    let mut entries: Vec<serde_json::Value> = Vec::new();
    // ponytail: sync fs в async — папка маленькая, не заслуживает spawn_blocking
    match std::fs::read_dir(app.out.join(&rel)) {
        Ok(rd) => {
            for e in rd.flatten() {
                if e.file_name().to_string_lossy().starts_with('.') {
                    continue; // служебное (.preview) в UI не показываем
                }
                let ft = e.file_type().ok();
                let meta = e.metadata().ok();
                entries.push(json!({
                    "name": e.file_name().to_string_lossy(),
                    "dir": ft.map_or(false, |t| t.is_dir()),
                    "size": meta.as_ref().map_or(0, |m| if m.is_file() { m.len() } else { 0 }),
                    // для адреса кадра (&v=): файл дозакачался/заменён, в папке что-то добавили → браузер не покажет старый кадр из своего кэша
                    "mtime": meta.as_ref().and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs()),
                }));
            }
        }
        Err(e) => return (StatusCode::NOT_FOUND, e.to_string()).into_response(),
    }
    entries.sort_by(|a, b| {
        let (ad, bd) = (a["dir"].as_bool().unwrap_or(false), b["dir"].as_bool().unwrap_or(false));
        bd.cmp(&ad).then_with(|| a["name"].as_str().cmp(&b["name"].as_str()))
    });
    if q.dirs == Some(true) {
        entries.retain(|e| e["dir"] == true);
    }
    let total = entries.len();
    let entries: Vec<_> = entries.into_iter().skip(q.offset.unwrap_or(0)).take(q.limit.unwrap_or(usize::MAX)).collect();
    Json(json!({ "path": rel.to_string_lossy(), "total": total, "entries": entries })).into_response()
}

async fn mkdir(State(app): State<App>, Extension(ctx): Extension<UserCtx>, Json(p): Json<PathReq>) -> Response {
    // safe_rel уже режет ../\ и   — вложенность («сериалы/сезон 1») безопасна
    match safe_rel(&p.path) {
        Ok(rel) => match scope_err(&ctx, &rel) {
            Some(r) => r,
            None => match tokio::fs::create_dir_all(app.out.join(rel)).await {
                Ok(_) => StatusCode::CREATED.into_response(),
                Err(e) => (StatusCode::CONFLICT, e.to_string()).into_response(),
            },
        },
        Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
    }
}

// загрузка файла в downloads: тело запроса пишем потоком на диск (без буферизации в RAM)
async fn upload(State(app): State<App>, Extension(ctx): Extension<UserCtx>, Query(q): Query<PathReq>, body: axum::body::Body) -> Response {
    let Ok(rel) = safe_rel(&q.path) else {
        return (StatusCode::BAD_REQUEST, "bad path").into_response();
    };
    if let Some(r) = scope_err(&ctx, &rel) { return r; }
    let dst = app.out.join(&rel);
    if let Some(par) = dst.parent() {
        if let Err(e) = tokio::fs::create_dir_all(par).await {
            return (StatusCode::CONFLICT, e.to_string()).into_response();
        }
    }
    let mut file = match tokio::fs::File::create(&dst).await {
        Ok(f) => f,
        Err(e) => return (StatusCode::CONFLICT, e.to_string()).into_response(),
    };
    use futures::StreamExt;
    use tokio::io::AsyncWriteExt;
    let mut stream = body.into_data_stream();
    let w = loop {
        match stream.next().await {
            None => break Ok(()),
            Some(Err(e)) => break Err(e.to_string()),
            Some(Ok(chunk)) => {
                if let Err(e) = file.write_all(&chunk).await {
                    break Err(e.to_string());
                }
            }
        }
    };
    match w {
        Ok(()) => StatusCode::CREATED.into_response(),
        Err(e) => (StatusCode::CONFLICT, format!("обрыв загрузки: {e}")).into_response(),
    }
}

// перемещение файла/каталога внутри downloads: rename + перенос записи журнала источников
// перемещение в самого себя: тот же путь — нечего делать (204), внутрь себя — нельзя (иначе rename отвечает EINVAL)
fn self_move(from: &Path, to: &Path) -> Option<StatusCode> {
    if to == from { Some(StatusCode::NO_CONTENT) } else if to.starts_with(from) { Some(StatusCode::BAD_REQUEST) } else { None }
}

async fn mv(State(app): State<App>, Extension(ctx): Extension<UserCtx>, Json(p): Json<MoveReq>) -> Response {
    let (Ok(from), Ok(to)) = (safe_rel(&p.from), safe_rel(&p.to)) else {
        return (StatusCode::BAD_REQUEST, "bad path").into_response();
    };
    if let Some(r) = scope_err(&ctx, &from).or_else(|| scope_err(&ctx, &to)) { return r; }
    let src = app.out.join(&from);
    if !src.exists() {
        return (StatusCode::NOT_FOUND, "нет такого файла или каталога").into_response();
    }
    if let Some(code) = self_move(&from, &to) {
        return if code == StatusCode::NO_CONTENT { code.into_response() } else { (code, "нельзя переместить в самого себя").into_response() };
    }
    let dst = app.out.join(&to);
    if dst.exists() {
        return (StatusCode::CONFLICT, "уже занято: есть файл/каталог с таким именем").into_response();
    }
    if let Some(par) = dst.parent() {
        if !par.is_dir() {
            return (StatusCode::BAD_REQUEST, "каталог назначения не существует (создайте его первым)").into_response();
        }
    }
    if let Err(e) = tokio::fs::rename(&src, &dst).await {
        return (StatusCode::CONFLICT, e.to_string()).into_response();
    }
    // журнал источников ключуется относительным путём — перепривязываем запись (включая содержимое каталога)
    // length() в sqlite считает символы, не байты — кириллица не ломается
    let db = app.db.lock().unwrap();
    let f = from.to_string_lossy().to_string();
    let t = to.to_string_lossy().to_string();
    let _ = db.execute("UPDATE sources SET file = ?1 || substr(file, length(?2) + 1) WHERE substr(file, 1, length(?2) + 1) = ?2 || '/'", (&t, &f));
    let _ = db.execute("UPDATE sources SET file = ?1 WHERE file = ?2", (&t, &f));
    drop(db);
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Deserialize)]
struct MoveReq {
    from: String,
    to: String,
}

async fn rm(State(app): State<App>, Extension(ctx): Extension<UserCtx>, Json(p): Json<PathReq>) -> Response {
    let rel = match safe_rel(&p.path) {
        Ok(r) => r,
        Err(e) => return (StatusCode::BAD_REQUEST, e).into_response(),
    };
    if rel.as_os_str().is_empty() {
        return (StatusCode::FORBIDDEN, "won't delete root").into_response();
    }
    if let Some(r) = scope_err(&ctx, &rel) { return r; }
    let full = app.out.join(&rel);
    let r = if full.is_dir() {
        tokio::fs::remove_dir_all(&full).await
    } else {
        tokio::fs::remove_file(&full).await
    };
    match r {
        Ok(_) => {
            // записи журнала источников удаляем вместе с файлом и содержимым каталога
            let f = rel.to_string_lossy().to_string();
            let _ = app.db.lock().unwrap().execute(
                "DELETE FROM sources WHERE file = ?1 OR substr(file, 1, length(?1) + 1) = ?1 || '/'",
                [&f],
            );
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => (StatusCode::CONFLICT, e.to_string()).into_response(),
    }
}

#[tokio::main]
async fn main() {
    let out = PathBuf::from("downloads");
    std::fs::create_dir_all(&out).unwrap();
    // auth: local (sqlite, argon2) или ad (LDAP-bind); режим задаёт AUTH_MODE в compose
    let mode = if std::env::var("AUTH_MODE").as_deref() == Ok("ad") { AuthMode::Ad } else { AuthMode::Local };
    let db_path = std::env::var("AUTH_DB_FILE").unwrap_or_else(|_| "data/users.sql".into());
    if let Some(par) = std::path::Path::new(&db_path).parent() { std::fs::create_dir_all(par).ok(); }
    let conn = rusqlite::Connection::open(&db_path).unwrap_or_else(|e| panic!("не открыл базу {db_path}: {e}"));
    // всяpersist-обвязка в одной базе: пользователи, настройки, журнал источников
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS users(login TEXT PRIMARY KEY, hash TEXT NOT NULL, admin INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS sources(file TEXT PRIMARY KEY, url TEXT NOT NULL);",
    )
    .unwrap();
    // миграция старого журнала file→url из jsonl
    if conn.query_row("SELECT count(*) FROM sources", [], |r| r.get::<_, i64>(0)).unwrap_or(0) == 0 {
        if let Ok(t) = std::fs::read_to_string(out.join(".sources.jsonl")) {
            for l in t.lines().filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()) {
                if let (Some(f), Some(u)) = (l["file"].as_str(), l["url"].as_str()) {
                    let _ = conn.execute("INSERT OR REPLACE INTO sources(file, url) VALUES (?1, ?2)", (f, u));
                }
            }
        }
    }
    // parallel из базы; при первом старте — перенос из .settings.json
    let parallel = conn
        .query_row("SELECT v FROM settings WHERE k = 'parallel'", [], |r| r.get::<_, String>(0))
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| {
            let n = std::fs::read_to_string(out.join(".settings.json"))
                .ok()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                .and_then(|v| v.get("parallel").and_then(|p| p.as_u64()))
                .unwrap_or(2);
            let _ = conn.execute("INSERT OR REPLACE INTO settings(k, v) VALUES ('parallel', ?1)", [n.to_string()]);
            n
        }) as usize;
    let mut users = load_users(&conn);
    // первый запуск с json-наследием: переливаем, что смогли прочитать
    if users.is_empty() {
        if let Ok(t) = std::fs::read_to_string("data/users.json") {
            if let Ok(old) = serde_json::from_str::<Vec<UserRec>>(&t) {
                users = old;
                if !users.is_empty() { println!("пользователи перелиты из users.json в sqlite"); }
            }
        }
    }
    // самолечение старого формата: записи без хэша могли остаться только у стартового админа
    if mode == AuthMode::Local {
        let (adm, pass) = (std::env::var("ADMIN_USER").unwrap_or_default(), std::env::var("ADMIN_PASS").unwrap_or_default());
        let mut fixed = false;
        for u in &mut users {
            if u.hash.is_empty() && !pass.is_empty() && u.login == adm {
                u.hash = hash_pass(&pass);
                fixed = true;
            }
        }
        if fixed {
            save_users(&conn, &users);
            println!("пароль стартового администратора перелит из ADMIN_PASS (старый формат users.json)");
        }
    }
    if mode == AuthMode::Local && users.is_empty() {
        let login = std::env::var("ADMIN_USER").unwrap_or_else(|_| "admin".into());
        let pass = std::env::var("ADMIN_PASS").unwrap_or_default();
        if pass.is_empty() {
            eprintln!("нет пользователей и ADMIN_PASS не задан — вход будет закрыт для всех");
        } else {
            users.push(UserRec { login, hash: hash_pass(&pass), admin: true });
            save_users(&conn, &users);
            println!("создан стартовый администратор (см. ADMIN_USER/ADMIN_PASS)");
        }
    }
    let db = Arc::new(Mutex::new(conn));
    let auth = Arc::new(Auth { mode, users: Arc::new(Mutex::new(users)), db: db.clone(), cache: Arc::new(Mutex::new(HashMap::new())), sessions: Arc::new(Mutex::new(HashMap::new())) });
    auth.sid_restore();
    let auth0 = auth.clone();
    let app = App {
        auth: auth0,
        client: reqwest::Client::builder().user_agent(UA).build().unwrap(),
        jobs: Arc::new(Mutex::new(HashMap::new())),
        parallel: Arc::new(AtomicUsize::new(parallel)),
        paused_all: Arc::new(AtomicBool::new(false)),
        db,
        out,
    };
    tokio::spawn(scheduler(app.clone()));
    let router = Router::new()
        .route("/", get(index))
        .fallback(get(index)) // SPA-адреса (/ph /files /set /users) отдают ту же страницу
        .route("/dav", any(dav))
        .route("/dav/", any(dav))
        .route("/dav/{*p}", any(dav))
        .route("/api/source", get(source_info).post(source_set))
        .route("/api/preview", get(preview))
        .route("/api/thumb", get(thumb))
        .route("/api/files", get(list_files).post(mkdir).delete(rm))
        .route("/api/move", post(mv))
        .route("/api/upload", post(upload).layer(axum::extract::DefaultBodyLimit::max(10 << 30)))
        .route("/api/probe", post(probe))
        .route("/api/actor", post(actor_videos))
        .route("/api/settings", get(settings_get).post(settings_set))
        .route("/api/version", get(version))
        .route("/api/update/check", get(update_check))
        .route("/api/update/apply", post(update_apply))
        .route("/api/jobs", get(jobs_list).post(new_job))
        .route("/api/jobs/{id}", get(job_status).delete(job_delete))
        .route("/api/jobs/{id}/cancel", post(job_cancel))
        .route("/api/jobs/{id}/retry", post(job_retry))
        .route("/api/jobs/{id}/pause", post(job_pause))
        .route("/api/pause_all", post(pause_all))
        .route("/api/jobs/{id}/file", get(job_file))
        .route("/api/me", get(me))
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/admin/users", get(users_list).post(users_add))
        .route("/api/admin/users/{login}", axum::routing::delete(users_del).patch(users_patch))
        .layer(axum::middleware::from_fn_with_state(app.clone(), auth_mw))
        .with_state(app);
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await.unwrap();
    println!("http://127.0.0.1:8080  (files -> {}/downloads)", std::env::current_dir().unwrap().display());
    axum::serve(listener, router).await.unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn move_into_itself() {
        use std::path::Path;
        assert_eq!(self_move(Path::new("a/b"), Path::new("a/b")), Some(StatusCode::NO_CONTENT), "тот же путь — нечего делать");
        assert_eq!(self_move(Path::new("a/b"), Path::new("a/b/c")), Some(StatusCode::BAD_REQUEST), "в свой подкаталог");
        assert_eq!(self_move(Path::new("a/b"), Path::new("a/b2")), None, "сосед с похожим именем — можно");
        assert_eq!(self_move(Path::new("a/b"), Path::new("x/b")), None, "обычное перемещение");
    }

    #[test]
    fn pick_video_from_folder() {
        let d = std::env::temp_dir().join(format!("hlsrun-pick-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("a/b")).unwrap();
        std::fs::write(d.join("a/note.txt"), "x").unwrap();
        std::fs::write(d.join("a/b/clip.mkv"), "x").unwrap();
        std::fs::write(d.join("song.mp3"), "x").unwrap();
        std::fs::write(d.join("top.MP4"), "x").unwrap(); // расширение без учёта регистра
        std::fs::write(d.join(".hidden.mp4"), "x").unwrap(); // служебное не берём
        let pick = |k: &str| pick_video(&d, k).map(|p| p.strip_prefix(&d).unwrap().to_string_lossy().to_string());
        assert!(["a/b/clip.mkv", "top.MP4"].contains(&pick("x").as_deref().unwrap()), "только видео, до 3 уровней: {:?}", pick("x"));
        assert_eq!(pick("x"), pick("x"), "стабильный выбор");
        assert_eq!(pick(" PornHub/"), pick(" PornHub/"), "стабильный выбор");
        assert_eq!(pick_video(&d.join("empty"), "x"), None, "пустой/нет каталога → None");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn random_frame_position() {
        let a = frame_pos("alice/clip.mp4", Some(100.0));
        assert!((10.0..90.0).contains(&a), "внутри 10–90 % длительности: {a}");
        assert_eq!(a, frame_pos("alice/clip.mp4", Some(100.0)), "детерминирован путём");
        assert_ne!(a, frame_pos("alice/other.mp4", Some(100.0)), "другой файл — другой кадр");
        assert_eq!(frame_pos("x", None), 3.0, "длительность неизвестна — как раньше");
        assert_eq!(frame_pos("x", Some(0.5)), 0.0, "короче секунды — первый кадр");
        assert_eq!(parse_duration("  Duration: 01:02:03.50, start: 0.000000, bitrate: 1234 kb/s"), Some(3723.5));
        assert_eq!(parse_duration("  Duration: N/A, start: 1.4, bitrate: 2000 kb/s"), None);
        assert_eq!(parse_duration("no such line"), None);
    }

    #[test]
    fn ad_admin_group_helpers() {
        assert_eq!(domain_base("HOME.ARPA"), "DC=HOME,DC=ARPA");
        assert_eq!(domain_base(""), "");
        let m = vec!["CN=Domain Users,CN=Users,DC=home,DC=arpa".to_string(), "cn=domain admins,CN=Users,DC=home,DC=arpa".to_string()];
        assert!(in_group(&m, "Domain Admins"), "первый RDN, без учёта регистра");
        assert!(!in_group(&m[..1], "Domain Admins"), "не член");
        assert!(!in_group(&m, "Admin"), "часть имени — не совпадение");
        assert!(!in_group(&[], "Domain Admins"), "нет memberOf — не админ");
    }

    #[test]
    fn gh_repo_parses_owner_and_repo() {
        let (o, r) = gh_repo("https://github.com/BagmanovIlnar/hls_dl").unwrap();
        assert_eq!((o.as_str(), r.as_str()), ("BagmanovIlnar", "hls_dl"));
        assert_eq!(gh_repo(" https://github.com/a/b.git/ "), Some(("a".into(), "b".into())));
        assert_eq!(gh_repo("https://gitlab.com/a/b"), None);
        assert_eq!(gh_repo("https://github.com/a"), None);
    }

    #[test]
    fn install_replaces_binary_only_with_matching_sha256() {
        use sha2::{Digest, Sha256};
        let dir = std::env::temp_dir().join(format!("hls-dl-install-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("hls-dl");
        std::fs::write(&exe, b"old").unwrap();
        let bin = b"new binary".to_vec();
        let sum: String = Sha256::digest(&bin).iter().map(|b| format!("{b:02x}")).collect();
        let line = format!("{sum}  hls-dl-x86_64-unknown-linux-musl\n");
        assert!(install(bin.clone(), "0000  x", &exe).is_err());
        assert_eq!(std::fs::read(&exe).unwrap(), b"old", "при неверной сумме файл не тронут");
        assert!(!dir.join("hls-dl.new").exists());
        install(bin.clone(), &line, &exe).unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), bin, "переименован поверх");
        assert!(!dir.join("hls-dl.new").exists(), "временный файл не остался");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&exe).unwrap().permissions().mode() & 0o777, 0o755);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn requeue_only_failed_job_with_saved_request() {
        let job = Job {
            done: AtomicU64::new(5),
            total: AtomicU64::new(10),
            bytes: AtomicU64::new(1),
            cancel: AtomicBool::new(true),
            paused: AtomicBool::new(false),
            child: Mutex::new(None),
            quality: AtomicU64::new(0),
            url: Mutex::new(String::new()),
            st: Mutex::new(JobState::Failed("timed out".into())),
            req: Mutex::new(None),
        };
        assert!(!requeue(&job), "запрос не сохранён — нечего повторять");
        let req: NewJob = serde_json::from_str(r#"{"url":"https://youtu.be/x"}"#).unwrap();
        *job.req.lock().unwrap() = Some(req);
        *job.st.lock().unwrap() = JobState::Running;
        assert!(!requeue(&job), "идущее задание не трогаем");
        *job.st.lock().unwrap() = JobState::Failed("timed out".into());
        assert!(requeue(&job) && matches!(&*job.st.lock().unwrap(), JobState::Queued));
        assert!(job.done.load(Ordering::Relaxed) == 0 && !job.cancel.load(Ordering::Relaxed), "счётчики и флаг отмены сброшены");
        assert!(!requeue(&job), "второй раз — уже в очереди");
    }

    #[test]
    fn quality_is_a_cap_not_exact_height() {
        let master = "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=9000000,RESOLUTION=3840x2160\n2160.m3u8\n#EXT-X-STREAM-INF:BANDWIDTH=4000000,RESOLUTION=1920x1080\n1080.m3u8\n#EXT-X-STREAM-INF:BANDWIDTH=2000000,RESOLUTION=1280x720\n720.m3u8\n";
        assert_eq!(pick_variant_q(master, Some(1080)), Some("1080.m3u8"));
        assert_eq!(pick_variant_q(master, Some(900)), Some("720.m3u8")); // нет 900 — берём ниже
        assert_eq!(pick_variant_q(master, Some(1000)), Some("720.m3u8"));
        assert_eq!(pick_variant_q(master, None), Some("2160.m3u8"));
        let only_higher = "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1,RESOLUTION=3840x2160\na.m3u8\n";
        assert_eq!(pick_variant_q(only_higher, Some(1080)), None); // только выше — ошибка, не молчаливый даунлоад 4К
        // вертикальное видео (viewkey=6919120d7481a): единственный вариант 1080x1920 — это 1080p, а не «выше 1080»
        let portrait = "#EXTM3U\n#EXT-X-STREAM-INF:PROGRAM-ID=1,BANDWIDTH=3994480,RESOLUTION=1080x1920,FRAME-RATE=50.000,CODECS=\"avc1.64002a,mp4a.40.2\"\nindex-v1-a1.m3u8?h=1\n";
        assert_eq!(pick_variant_q(portrait, Some(1080)), Some("index-v1-a1.m3u8?h=1"));
        assert_eq!(pick_variant_q(portrait, Some(720)), None); // реального 720p там нет
    }

    #[test]
    fn parses_model_video_list() {
        let html = concat!(
            "<ul id=\"hottestMenuSection\"><li class=\"videoBox\"><a href=\"/view_video.php?viewkey=beef0001\" title=\"Чужой ролик из похожих\" class=\"linkVideoThumb\">x</a></li></ul>",
            "<ul id=\"mostRecentVideosSection\"><li class=\"pcVideoListItem videoblock videoBox\" data-video-vkey=\"ph6af4ef1c45\">",
            "<a href=\"/view_video.php?viewkey=ph6af4ef1c45\" title=\"Don&#039;t Stop &amp; Run\" class=\"latestThumb linkVideoThumb\">",
            "<span class=\"title\"><a href=\"/view_video.php?viewkey=ph6af4ef1c45\" title=\"Don&#039;t Stop &amp; Run\" class=\"thumbnailTitle \">Don&#039;t Stop</a>",
            "<li class=\"videoBox\"><a href=\"/view_video.php?viewkey=69df86a50a57c\" title=\"Second &quot;video&quot; &lt;2&gt;\" class=\"thumbnailTitle \">",
            "<li class=\"videoBox\"><a href=\"/view_video.php?viewkey=bad%20key\" title=\"no\" class=\"thumbnailTitle \">",
        );
        assert_eq!(
            parse_video_list(html),
            vec![
                ("ph6af4ef1c45".into(), "Don't Stop & Run".into()),
                ("69df86a50a57c".into(), "Second \"video\" <2>".into()),
            ]
        );
        let m = |s: &str| Url::parse(s).ok().and_then(|u| model_name(&u));
        assert_eq!(m("https://rt.pornhub.com/model/alexa-moorex"), Some("alexa-moorex".into()));
        assert_eq!(m("https://www.pornhub.com/model/alexa-moorex/videos?page=2"), Some("alexa-moorex".into()));
        assert_eq!(m("https://www.pornhub.com/channels/bangbrosnetwork"), None);
        assert_eq!(m("https://evil.com/model/alexa-moorex"), None);
        assert_eq!(m("https://www.pornhub.com/model/../videos"), None);
    }

    #[test]
    fn res_label_buckets() {
        assert_eq!(res_label(1078), "1080p");
        assert_eq!(res_label(720), "720p");
        assert_eq!(res_label(486), "480p");
        assert_eq!(res_label(1436), "1440p");
        assert_eq!(res_label(2160), "2160p");
        assert_eq!(res_label(144), "144p");
    }

    #[test]
    fn dir_field_deserializes() {
        let j: NewJob = serde_json::from_str(r#"{"url":"http://x","dir":"фильмы 2025"}"#).unwrap();
        assert_eq!(j.dir.as_deref(), Some("фильмы 2025"));
        assert!(safe_rel("фильмы 2025").is_ok());
        assert!(safe_rel("../etc").is_err());
    }

    #[test]
    fn quality_from_url_works() {
        assert_eq!(quality_from_url("https://x/hls/1080P_4000K_123/index-v1-a1.m3u8?h=1"), Some(1080));
        assert_eq!(quality_from_url("https://x/v_720p/index.m3u8"), Some(720));
        assert_eq!(quality_from_url("https://x/202601/20/36714725.m3u8"), None);
    }

    #[test]
    fn picks_best_variant_and_attrs() {
        let master = "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=4583486,RESOLUTION=1920x1080\nindex-v1-a1.m3u8?h=x%3D&e=1\n#EXT-X-STREAM-INF:BANDWIDTH=100\nlo.m3u8\n";
        assert_eq!(pick_variant(master), Some("index-v1-a1.m3u8?h=x%3D&e=1"));
        assert_eq!(attr_uri("URI=\"init-v1-a1.mp4?h=a&e=1\""), Some("init-v1-a1.mp4?h=a&e=1".into()));
        assert_eq!(pick_variant("#EXTM3U\n#EXTINF:1,\ns.ts\n"), None);
    }

    #[test]
    fn scrapes_escaped_m3u8_from_page() {
        let html = r#"var mediaDefinition=[{"videoUrl":"https:\/\/cdn.x\/v\/1080\/index.m3u8?h=abc%3D\u0026e=179","quality":1080},{"videoUrl":"https:\/\/cdn.x\/v\/480.m3u8?h=x\u0026e=1","quality":480}]; src="https://cdn.x/old.m3u8?h=1&amp;e=2""#;
        let urls = extract_m3u8_urls(html);
        assert_eq!(
            urls,
            vec![
                (Some(1080), "https://cdn.x/v/1080/index.m3u8?h=abc%3D&e=179".to_string()),
                (Some(480), "https://cdn.x/v/480.m3u8?h=x&e=1".to_string()),
                (None, "https://cdn.x/old.m3u8?h=1&e=2".to_string()),
            ]
        );
        assert_eq!(extract_m3u8_urls(r#"{"videoUrl":"https:\\/\\/cdn.x\\/a.m3u8?h=1"}"#).remove(0).1, "https://cdn.x/a.m3u8?h=1");
        assert_eq!(resolution_height("#EXT-X-STREAM-INF:BANDWIDTH=4583486,RESOLUTION=1920x1080,FRAME-RATE=30.000"), Some(1080));
        assert_eq!(resolution_height("#EXT-X-STREAM-INF:BANDWIDTH=3994480,RESOLUTION=1080x1920,FRAME-RATE=50.000"), Some(1080)); // портрет — короткая сторона
        assert_eq!(resolution_height("#EXT-X-STREAM-INF:BANDWIDTH=1,RESOLUTION=720X1280"), Some(720)); // и с большим X
        assert_eq!(resolution_height("#EXT-X-STREAM-INF:BANDWIDTH=100"), None);
        assert_eq!(top_bandwidth("#EXT-X-STREAM-INF:BANDWIDTH=100\n#EXT-X-STREAM-INF:BANDWIDTH=900,RESOLUTION=1920x1080\na.ts\n"), 900);
    }

    #[test]
    fn relative_resolution_keeps_segment_tokens_not_playlist_query() {
        let base = Url::parse("https://cdn.x/p/master.m3u8?h=OLD&e=9").unwrap();
        let seg = base.join("seg-1.m4s?h=NEW%3D&e=2").unwrap();
        assert_eq!(seg.as_str(), "https://cdn.x/p/seg-1.m4s?h=NEW%3D&e=2");
    }
}
