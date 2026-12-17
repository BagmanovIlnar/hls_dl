// Метаданные сборки для «Обновления» (Настройки → обновление из GitHub Releases):
// BUILD_TIME — когда собран бинарник, BUILD_SHA — коммит, если сборка в CI (GITHUB_SHA);
// в Docker-сборке из git-контекста .git нет → BUILD_SHA пуст и новизна решается по времени релиза.
fn main() {
    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-changed=index.html");
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    println!("cargo:rustc-env=BUILD_TIME={now}");
    println!("cargo:rustc-env=BUILD_SHA={}", std::env::var("GITHUB_SHA").unwrap_or_default());
}
