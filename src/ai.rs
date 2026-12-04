use crate::{catalogue, cred, http, profiles};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;
use url::Url;
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

const MAX_ANSWER: u64 = 64 * 1024;
const AI_CRED_SLOT: &str = "ai-api-key";

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Settings {
    pub base_url: String,
    pub model_id: String,
    #[serde(default)]
    pub use_windows_vault: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            base_url: "https://api.openai.com/v1".into(),
            model_id: String::new(),
            use_windows_vault: false,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct TestReport {
    pub status: u32,
    pub elapsed_ms: u64,
    pub model: String,
    pub reply: String,
}

impl Settings {
    fn path() -> io::Result<PathBuf> {
        Ok(profiles::data_dir()?.join("ai-settings.v1.json"))
    }

    pub fn load() -> io::Result<Self> {
        let saved = match fs::read(Self::path()?) {
            Ok(saved) => saved,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(error),
        };
        let settings: Self = serde_json::from_slice(&saved).map_err(io::Error::other)?;
        settings.validate()?;
        Ok(settings)
    }

    pub fn save(&self) -> io::Result<()> {
        self.validate()?;
        fs::create_dir_all(profiles::data_dir()?)?;
        profiles::write_atomic(
            &Self::path()?,
            &serde_json::to_vec_pretty(self).map_err(io::Error::other)?,
        )
    }

    /// Exports only Base URL and Model ID; API keys are never included.
    pub fn export_to(&self, path: &Path) -> io::Result<()> {
        self.validate()?;
        let portable = Self {
            base_url: self.base_url.clone(),
            model_id: self.model_id.clone(),
            use_windows_vault: false,
        };
        let mut bytes = serde_json::to_vec_pretty(&portable).map_err(io::Error::other)?;
        bytes.push(b'\n');
        profiles::write_atomic(path, &bytes)
    }

    /// Imports Base URL and Model ID from JSON; key must be re-entered by user.
    pub fn import_from(path: &Path) -> io::Result<Self> {
        let mut bytes = Vec::new();
        File::open(path)?
            .take(64 * 1024 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > 64 * 1024 {
            return Err(io::Error::other("Файл настроек ИИ слишком велик."));
        }
        let mut parsed: Self =
            serde_json::from_slice(bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&bytes))
                .map_err(|_| io::Error::other("Некорректный JSON настроек ИИ."))?;
        parsed.use_windows_vault = false;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn save_vault_key(key: &str) -> io::Result<()> {
        if key.is_empty() {
            return cred::delete(AI_CRED_SLOT);
        }
        if !key.bytes().all(|c| (33..=126).contains(&c)) || key.len() > 2048 {
            return Err(io::Error::other(
                "Ключ API должен быть одной строкой без пробелов.",
            ));
        }
        cred::save(AI_CRED_SLOT, "openai-compatible", key)
    }

    pub fn load_vault_key() -> io::Result<Option<String>> {
        Ok(cred::load(AI_CRED_SLOT)?.map(|(_, secret)| secret))
    }

    pub fn delete_vault_key() -> io::Result<()> {
        cred::delete(AI_CRED_SLOT)
    }

    fn validate(&self) -> io::Result<Url> {
        let mut url = http::endpoint(&self.base_url)?;
        if url.query().is_some() {
            return Err(io::Error::other(
                "Base URL должен быть без параметров запроса.",
            ));
        }
        if self.model_id.is_empty()
            || self.model_id.len() > 256
            || self.model_id.chars().any(char::is_control)
        {
            return Err(io::Error::other("Укажите идентификатор модели."));
        }
        let path = format!("{}/chat/completions", url.path().trim_end_matches('/'));
        url.set_path(&path);
        Ok(url)
    }

    fn complete(&self, key: &str, messages: Value) -> io::Result<(u32, u64, String)> {
        let url = self.validate()?;
        if !key.bytes().all(|c| (33..=126).contains(&c)) || key.len() > 2048 {
            return Err(io::Error::other(
                "Ключ API должен быть одной строкой без пробелов.",
            ));
        }
        let headers = if key.is_empty() {
            "Content-Type: application/json\r\nAccept: application/json\r\n".to_owned()
        } else {
            format!(
                "Content-Type: application/json\r\nAccept: application/json\r\nAuthorization: Bearer {key}\r\n"
            )
        };
        let body = serde_json::to_vec(
            &json!({"model": self.model_id, "messages": messages, "stream": false}),
        )
        .map_err(io::Error::other)?;
        let client = http::Client::new(&url)?;
        let started = Instant::now();
        let response = client.request("POST", &url, &headers, &body)?;
        let status = response.status;
        let elapsed_ms = started.elapsed().as_millis() as u64;
        if !(200..300).contains(&status) {
            return Err(io::Error::other(format!(
                "Провайдер вернул HTTP {status} ({elapsed_ms} мс). Заголовки авторизации не сохраняются."
            )));
        }
        let mut data = Vec::new();
        response.take(MAX_ANSWER + 1).read_to_end(&mut data)?;
        if data.len() as u64 > MAX_ANSWER {
            return Err(io::Error::other("Ответ API превышает 64 КиБ."));
        }
        let json: Value = serde_json::from_slice(&data)
            .map_err(|_| io::Error::other("Провайдер вернул некорректный JSON."))?;
        let text = json
            .pointer("/choices/0/message/content")
            .and_then(Value::as_str)
            .filter(|answer| !answer.trim().is_empty())
            .map(str::to_owned)
            .ok_or_else(|| io::Error::other("Ответ не содержит сообщения выбранной модели."))?;
        Ok((status, elapsed_ms, text))
    }

    pub fn test(&self, key: &str) -> io::Result<TestReport> {
        let (status, elapsed_ms, reply) = self.complete(
            key,
            json!([{"role":"user","content":"Reply with one word: OK."}]),
        )?;
        Ok(TestReport {
            status,
            elapsed_ms,
            model: self.model_id.clone(),
            reply: reply.trim().chars().take(60).collect(),
        })
    }

    /// Sends ONLY user-confirmed template metadata, scenario, domains, and opt-in diagnostic summary.
    pub fn propose_with_context(
        &self,
        key: &str,
        template: &Template,
        requested: &str,
        scenario: &str,
        diag_summary: Option<&str>,
    ) -> io::Result<Draft> {
        let allowed = domains(requested)?;
        let clean_scenario = scenario.trim();
        let mut input = json!({
            "template": template.file_name,
            "engine_generation": template.engine.label(),
            "engine_release": template.engine_release,
            "allowed": allowed,
        });
        if !clean_scenario.is_empty() {
            input["scenario"] = json!(clean_scenario.chars().take(240).collect::<String>());
        }
        if let Some(diag) = diag_summary
            && !diag.trim().is_empty()
        {
            input["diagnostic_summary"] = json!(diag.trim().chars().take(240).collect::<String>());
        }
        let (_, _, output) = self.complete(key, json!([
            {"role":"system","content":"Return only a JSON object with keys include, exclude, and optional rationale (short string). include and exclude must be lists of distinct domains from allowed, with no overlap or parent/subdomain conflicts. Assign at least one domain to include. Do not add other keys or commands."},
            {"role":"user","content":input.to_string()}
        ]))?;
        let trimmed = strip_json_fence(&output);
        let selection: Selection = serde_json::from_str(trimmed).map_err(|_| {
            io::Error::other("Агент вернул ответ, не соответствующий схеме черновика.")
        })?;
        selection.draft(template, &allowed, clean_scenario)
    }

    /// Generates a validated `zapret2` (`winws2`) or `zapret v1` (`winws`) strategy JSON.
    pub fn generate_strategy(
        &self,
        key: &str,
        engine: EngineGen,
        goal: &str,
        domains_raw: &str,
        zapret_root: Option<&Path>,
        diag_summary: Option<&str>,
    ) -> io::Result<GeneratedStrategy> {
        let engine = match engine {
            EngineGen::ZapretV1 => EngineGen::ZapretV1,
            EngineGen::ZapretV2 | EngineGen::Unknown => EngineGen::ZapretV2,
        };
        let clean_goal = goal.trim();
        let parsed_domains = if domains_raw.trim().is_empty() {
            Vec::new()
        } else {
            domains(domains_raw)?
        };
        let effective_goal = if !clean_goal.is_empty() {
            clean_goal.chars().take(320).collect::<String>()
        } else if !parsed_domains.is_empty() {
            "Обход DPI для указанных доменов".to_owned()
        } else {
            return Err(io::Error::other(
                "Опишите цель стратегии (например: YouTube TLS+QUIC, Discord, звонки) или укажите домены.",
            ));
        };

        let assets = zapret_root.map(discover_zapret_assets).unwrap_or_default();
        let mut input = json!({
            "engine": engine.label(),
            "goal": effective_goal,
        });
        if !parsed_domains.is_empty() {
            input["domains"] = json!(parsed_domains);
        }
        if !assets.is_empty() {
            input["available_files"] = json!(assets);
        }
        if let Some(diag) = diag_summary
            && !diag.trim().is_empty()
        {
            input["diagnostic_summary"] = json!(diag.trim().chars().take(240).collect::<String>());
        }

        let sys_prompt = strategy_system_prompt(engine);
        let (_, _, output) = self.complete(
            key,
            json!([
                {"role": "system", "content": sys_prompt},
                {"role": "user", "content": input.to_string()}
            ]),
        )?;
        let trimmed = strip_json_fence(&output);
        let raw: RawStrategy = serde_json::from_str(trimmed).map_err(|_| {
            io::Error::other("Модель вернула ответ, не соответствующий схеме стратегии zapret.")
        })?;
        raw.into_validated(engine, zapret_root)
    }
}

fn strip_json_fence(output: &str) -> &str {
    let s = output.trim();
    let s = s
        .strip_prefix("```json")
        .or_else(|| s.strip_prefix("```JSON"))
        .or_else(|| s.strip_prefix("```"))
        .unwrap_or(s);
    s.strip_suffix("```").unwrap_or(s).trim()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum EngineGen {
    ZapretV1,
    ZapretV2,
    Unknown,
}

impl EngineGen {
    pub fn label(self) -> &'static str {
        match self {
            Self::ZapretV1 => "zapret v1 (winws)",
            Self::ZapretV2 => "zapret v2 (winws2)",
            Self::Unknown => "неизвестный движок",
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ZapretInstall {
    pub root: PathBuf,
    pub engine: EngineGen,
    pub release: String,
    pub templates: Vec<PathBuf>,
}

fn detect_engine_in_dir(root: &Path) -> EngineGen {
    if root.join("bin").join("winws2.exe").is_file()
        || root.join("zapret-winws").join("winws2.exe").is_file()
        || root.join("winws2.exe").is_file()
    {
        EngineGen::ZapretV2
    } else if root.join("bin").join("winws.exe").is_file()
        || root.join("zapret-winws").join("winws.exe").is_file()
        || root.join("winws.exe").is_file()
    {
        EngineGen::ZapretV1
    } else {
        EngineGen::Unknown
    }
}

fn detect_release_in_dir(root: &Path) -> String {
    if let Ok(service) = fs::read_to_string(root.join("service.bat")) {
        for line in service.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("set \"LOCAL_VERSION=")
                && let Some(ver) = rest.split('"').next()
                && !ver.is_empty()
            {
                return ver.to_owned();
            }
            if let Some(rest) = trimmed.strip_prefix("set LOCAL_VERSION=")
                && !rest.trim().is_empty()
            {
                return rest.trim().to_owned();
            }
        }
    }
    root.file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("local")
        .to_owned()
}

pub(crate) fn detect_installs() -> Vec<ZapretInstall> {
    let mut dirs = catalogue::detect_zapret_installs();
    let zapret_svc = crate::integrations::svc::query_service("zapret");
    let gd_svc = crate::integrations::svc::query_service("GoodbyeDPI");
    for dpi in crate::integrations::dpi::discover_dpi_installs(Some(&zapret_svc), Some(&gd_svc)) {
        if dpi.kind != crate::integrations::dpi::DpiKind::GoodbyeDpi
            && !dirs.iter().any(|d| d == &dpi.root)
        {
            dirs.push(dpi.root);
        }
    }
    dirs.into_iter()
        .map(|root| {
            let engine = detect_engine_in_dir(&root);
            let release = detect_release_in_dir(&root);
            let mut templates = Vec::new();
            if let Ok(entries) = fs::read_dir(&root) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_file()
                        && path.extension().and_then(|e| e.to_str()).is_some_and(|e| {
                            e.eq_ignore_ascii_case("bat") || e.eq_ignore_ascii_case("cmd")
                        })
                    {
                        let name = path.file_name().unwrap_or_default().to_string_lossy();
                        if !name.eq_ignore_ascii_case("service.bat") {
                            templates.push(path);
                        }
                    }
                }
            }
            templates.sort();
            ZapretInstall {
                root,
                engine,
                release,
                templates,
            }
        })
        .collect()
}

#[derive(Clone, Debug)]
pub(crate) struct Template {
    pub path: PathBuf,
    pub file_name: String,
    pub engine: EngineGen,
    pub engine_release: String,
    pub sha256: String,
    pub missing_files: Vec<String>,
}

fn inspect_template_content(
    dir: &Path,
    content: &str,
    release: &str,
) -> io::Result<(EngineGen, Vec<String>)> {
    let lower = content.to_ascii_lowercase();
    let engine = if lower.contains("winws2.exe") || lower.contains("--lua-desync") {
        EngineGen::ZapretV2
    } else if lower.contains("winws.exe") || lower.contains("--dpi-desync") {
        EngineGen::ZapretV1
    } else {
        detect_engine_in_dir(dir)
    };

    let rel_lower = release.to_ascii_lowercase();
    if engine == EngineGen::ZapretV1 && rel_lower.contains("zapret2") {
        return Err(io::Error::other(
            "Конфликт версии: шаблон использует winws.exe (v1), а указан релиз zapret2.",
        ));
    }
    if engine == EngineGen::ZapretV2 && rel_lower.starts_with("1.") {
        return Err(io::Error::other(
            "Конфликт версии: шаблон использует winws2.exe (v2), а указана версия 1.x.",
        ));
    }

    let mut missing = Vec::new();
    for token in content.split_whitespace() {
        let clean = token.trim_matches(|c| c == '"' || c == '\'');
        for prefix in [
            "--hostlist=",
            "--hostlist-exclude=",
            "--ipset=",
            "--ipset-exclude=",
            "--dpi-desync-fake-tls=",
            "--dpi-desync-fake-quic=",
        ] {
            if let Some(raw_path) = clean.strip_prefix(prefix) {
                let normalized = raw_path
                    .replace("%LISTS%", "lists\\")
                    .replace("%BIN%", "bin\\")
                    .replace("%~dp0", "");
                if !normalized.contains('%') && !normalized.is_empty() {
                    let resolved = dir.join(&normalized);
                    if !resolved.exists() && !missing.contains(&normalized) {
                        missing.push(normalized);
                    }
                }
            }
        }
    }
    Ok((engine, missing))
}

impl Template {
    pub fn read(path: &Path, release: &str) -> io::Result<Self> {
        let release = release.trim();
        if release.is_empty()
            || release.len() > 64
            || !release
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b".-_".contains(&c))
        {
            return Err(io::Error::other(
                "Укажите релиз движка или сборки, например её номер версии.",
            ));
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| io::Error::other("Имя шаблона недоступно."))?;
        if !path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("bat") || ext.eq_ignore_ascii_case("cmd"))
            || name.len() > 160
            || name.chars().any(char::is_control)
        {
            return Err(io::Error::other("Выберите локальный шаблон BAT или CMD."));
        }
        let mut bytes = Vec::new();
        File::open(path)?
            .take(1024 * 1024 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.is_empty() || bytes.len() > 1024 * 1024 {
            return Err(io::Error::other(
                "Файл шаблона должен занимать от 1 байта до 1 МиБ.",
            ));
        }
        let text = String::from_utf8_lossy(&bytes);
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        let (engine, missing_files) = inspect_template_content(dir, &text, release)?;
        Ok(Self {
            path: path.to_owned(),
            file_name: name.to_owned(),
            engine,
            engine_release: release.to_owned(),
            sha256: format!("{:x}", Sha256::digest(&bytes)),
            missing_files,
        })
    }
}

fn domains(input: &str) -> io::Result<Vec<String>> {
    let mut result = Vec::new();
    for candidate in input
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
    {
        let valid = candidate.len() <= 253
            && candidate.contains('.')
            && !candidate.ends_with('.')
            && candidate.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-')
            });
        if !valid || result.len() >= 20 {
            return Err(io::Error::other(
                "Укажите до 20 доменных имён без URL, IP и подстановочных символов.",
            ));
        }
        if candidate.parse::<std::net::IpAddr>().is_ok() {
            return Err(io::Error::other("Введите доменные имена, а не IP-адреса."));
        }
        let name = candidate.to_ascii_lowercase();
        if !result.contains(&name) {
            result.push(name);
        }
    }
    if result.is_empty() {
        return Err(io::Error::other("Укажите хотя бы один домен."));
    }
    Ok(result)
}

fn same_or_subdomain(a: &str, b: &str) -> bool {
    a == b
        || a.strip_suffix(b).is_some_and(|p| p.ends_with('.'))
        || b.strip_suffix(a).is_some_and(|p| p.ends_with('.'))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    include: Vec<String>,
    exclude: Vec<String>,
    #[serde(default)]
    rationale: String,
}

impl Selection {
    fn draft(self, template: &Template, allowed: &[String], scenario: &str) -> io::Result<Draft> {
        let mut seen = BTreeSet::new();
        if self.include.is_empty()
            || self
                .include
                .iter()
                .chain(&self.exclude)
                .any(|domain| !allowed.contains(domain) || !seen.insert(domain))
            || seen.len() != allowed.len()
        {
            return Err(io::Error::other(
                "В черновике есть дубли, конфликт или неразрешённые домены.",
            ));
        }
        for inc in &self.include {
            for exc in &self.exclude {
                if same_or_subdomain(inc, exc) {
                    return Err(io::Error::other(format!(
                        "Конфликт областей действия: {inc} пересекается с исключением {exc}."
                    )));
                }
            }
        }
        let mut scope = self.include;
        let mut exceptions = self.exclude;
        scope.sort_unstable();
        exceptions.sort_unstable();
        Ok(Draft {
            schema: "takt.zapret.draft.v2",
            engine_generation: template.engine.label().into(),
            engine_release: template.engine_release.clone(),
            template_file: template.file_name.clone(),
            template_sha256: template.sha256.clone(),
            scenario: scenario.to_owned(),
            scope,
            exceptions,
            rationale: self.rationale.trim().chars().take(180).collect(),
            missing_files: template.missing_files.clone(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ActiveZapretProfile {
    pub template_file: String,
    pub engine_release: String,
    pub scope: Vec<String>,
    pub exceptions: Vec<String>,
}

impl ActiveZapretProfile {
    fn path() -> io::Result<PathBuf> {
        Ok(profiles::data_dir()?.join("zapret-active.v1.json"))
    }

    pub fn load() -> Option<Self> {
        let bytes = fs::read(Self::path().ok()?).ok()?;
        serde_json::from_slice(&bytes).ok()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DraftDiff {
    pub added_scope: Vec<String>,
    pub removed_scope: Vec<String>,
    pub added_exceptions: Vec<String>,
    pub removed_exceptions: Vec<String>,
}

impl DraftDiff {
    pub fn summary(&self) -> String {
        format!(
            "+{} / -{} в области · +{} / -{} в исключениях",
            self.added_scope.len(),
            self.removed_scope.len(),
            self.added_exceptions.len(),
            self.removed_exceptions.len()
        )
    }
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct Draft {
    schema: &'static str,
    pub engine_generation: String,
    pub engine_release: String,
    pub template_file: String,
    template_sha256: String,
    pub scenario: String,
    pub scope: Vec<String>,
    pub exceptions: Vec<String>,
    pub rationale: String,
    pub missing_files: Vec<String>,
}

impl Draft {
    pub fn to_json_bytes(&self) -> io::Result<Vec<u8>> {
        let mut bytes = serde_json::to_vec_pretty(self).map_err(io::Error::other)?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    pub fn export(&self, path: &Path) -> io::Result<()> {
        profiles::write_atomic(path, &self.to_json_bytes()?)
    }

    pub fn diff_against(&self, active: Option<&ActiveZapretProfile>) -> DraftDiff {
        let (prev_scope, prev_exc) = active.map_or_else(
            || (Vec::new(), Vec::new()),
            |a| (a.scope.clone(), a.exceptions.clone()),
        );
        DraftDiff {
            added_scope: self
                .scope
                .iter()
                .filter(|d| !prev_scope.contains(d))
                .cloned()
                .collect(),
            removed_scope: prev_scope
                .iter()
                .filter(|d| !self.scope.contains(d))
                .cloned()
                .collect(),
            added_exceptions: self
                .exceptions
                .iter()
                .filter(|d| !prev_exc.contains(d))
                .cloned()
                .collect(),
            removed_exceptions: prev_exc
                .iter()
                .filter(|d| !self.exceptions.contains(d))
                .cloned()
                .collect(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct ZapretRollback {
    lists_dir: PathBuf,
    prev_include: Option<String>,
    prev_exclude: Option<String>,
    applied_include_sha: String,
    applied_exclude_sha: String,
    prev_active: Option<ActiveZapretProfile>,
}

fn rollback_path() -> io::Result<PathBuf> {
    Ok(profiles::data_dir()?.join("zapret-rollback.v1.json"))
}

pub(crate) fn can_rollback_draft() -> bool {
    rollback_path().is_ok_and(|p| p.is_file())
}

fn sha_str(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

/// Applies the validated draft domain lists to the template's `lists/` directory with rollback journal.
pub(crate) fn apply_draft_to_dir(
    draft: &Draft,
    template_dir: &Path,
    data_root: &Path,
) -> io::Result<()> {
    if !draft.missing_files.is_empty() {
        return Err(io::Error::other(format!(
            "В шаблоне отсутствуют требуемые файлы: {}",
            draft.missing_files.join(", ")
        )));
    }
    if draft.engine_generation == EngineGen::Unknown.label() {
        return Err(io::Error::other(
            "Движок шаблона не распознан. Применение заблокировано.",
        ));
    }
    let lists_dir = template_dir.join("lists");
    fs::create_dir_all(&lists_dir)?;
    fs::create_dir_all(data_root)?;
    let inc_path = lists_dir.join("list-general-user.txt");
    let exc_path = lists_dir.join("list-exclude-user.txt");
    let prev_include = fs::read_to_string(&inc_path).ok();
    let prev_exclude = fs::read_to_string(&exc_path).ok();
    let active_path = data_root.join("zapret-active.v1.json");
    let prev_active = fs::read(&active_path)
        .ok()
        .and_then(|b| serde_json::from_slice::<ActiveZapretProfile>(&b).ok());

    let new_include = if draft.scope.is_empty() {
        String::new()
    } else {
        draft.scope.join("\n") + "\n"
    };
    let new_exclude = if draft.exceptions.is_empty() {
        String::new()
    } else {
        draft.exceptions.join("\n") + "\n"
    };
    let rb = ZapretRollback {
        lists_dir: lists_dir.clone(),
        prev_include,
        prev_exclude,
        applied_include_sha: sha_str(&new_include),
        applied_exclude_sha: sha_str(&new_exclude),
        prev_active,
    };
    profiles::write_atomic(
        &data_root.join("zapret-rollback.v1.json"),
        &serde_json::to_vec_pretty(&rb).map_err(io::Error::other)?,
    )?;
    profiles::write_atomic(&inc_path, new_include.as_bytes())?;
    profiles::write_atomic(&exc_path, new_exclude.as_bytes())?;
    let active = ActiveZapretProfile {
        template_file: draft.template_file.clone(),
        engine_release: draft.engine_release.clone(),
        scope: draft.scope.clone(),
        exceptions: draft.exceptions.clone(),
    };
    profiles::write_atomic(
        &active_path,
        &serde_json::to_vec_pretty(&active).map_err(io::Error::other)?,
    )?;
    if fs::read_to_string(&inc_path).ok().as_deref() != Some(&new_include) {
        return Err(io::Error::other(
            "Не удалось подтвердить запись списка доменов.",
        ));
    }
    Ok(())
}

pub(crate) fn apply_draft(draft: &Draft, template_path: &Path) -> io::Result<()> {
    let dir = template_path.parent().unwrap_or_else(|| Path::new("."));
    apply_draft_to_dir(draft, dir, &profiles::data_dir()?)
}

pub(crate) fn rollback_draft_in(data_root: &Path) -> io::Result<()> {
    let rb_path = data_root.join("zapret-rollback.v1.json");
    let rb: ZapretRollback =
        serde_json::from_slice(&fs::read(&rb_path)?).map_err(io::Error::other)?;
    let inc_path = rb.lists_dir.join("list-general-user.txt");
    let exc_path = rb.lists_dir.join("list-exclude-user.txt");
    if let Ok(cur) = fs::read_to_string(&inc_path)
        && sha_str(&cur) != rb.applied_include_sha
    {
        return Err(io::Error::other(
            "Файл list-general-user.txt изменён вне Такта. Откат остановлен.",
        ));
    }
    if let Ok(cur) = fs::read_to_string(&exc_path)
        && sha_str(&cur) != rb.applied_exclude_sha
    {
        return Err(io::Error::other(
            "Файл list-exclude-user.txt изменён вне Такта. Откат остановлен.",
        ));
    }
    match rb.prev_include {
        Some(text) => profiles::write_atomic(&inc_path, text.as_bytes())?,
        None if inc_path.exists() => fs::remove_file(&inc_path)?,
        None => {}
    }
    match rb.prev_exclude {
        Some(text) => profiles::write_atomic(&exc_path, text.as_bytes())?,
        None if exc_path.exists() => fs::remove_file(&exc_path)?,
        None => {}
    }
    let active_path = data_root.join("zapret-active.v1.json");
    match rb.prev_active {
        Some(active) => profiles::write_atomic(
            &active_path,
            &serde_json::to_vec_pretty(&active).map_err(io::Error::other)?,
        )?,
        None if active_path.exists() => fs::remove_file(&active_path)?,
        None => {}
    }
    fs::remove_file(rb_path)
}

pub(crate) fn rollback_draft() -> io::Result<()> {
    rollback_draft_in(&profiles::data_dir()?)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum StrategyTarget {
    #[default]
    Auto,
    ZapretV2,
    ZapretV1,
}

impl StrategyTarget {
    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "Авто (zapret2 / из сборки)",
            Self::ZapretV2 => "zapret2 (winws2)",
            Self::ZapretV1 => "zapret v1 (winws)",
        }
    }

    pub fn resolve(self, detected: Option<EngineGen>) -> EngineGen {
        match self {
            Self::Auto => match detected {
                Some(EngineGen::ZapretV1) => EngineGen::ZapretV1,
                _ => EngineGen::ZapretV2,
            },
            Self::ZapretV2 => EngineGen::ZapretV2,
            Self::ZapretV1 => EngineGen::ZapretV1,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StrategyProfile {
    pub name: String,
    pub filters: Vec<String>,
    pub actions: Vec<String>,
    pub note: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct GeneratedStrategy {
    pub schema: &'static str,
    pub engine: EngineGen,
    pub title: String,
    pub summary: String,
    pub global_args: Vec<String>,
    pub profiles: Vec<StrategyProfile>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct DryRunReport {
    pub ok: bool,
    pub exit_code: i32,
    pub output: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStrategyProfile {
    #[serde(default)]
    name: String,
    #[serde(default)]
    filters: Vec<String>,
    #[serde(default)]
    actions: Vec<String>,
    #[serde(default)]
    note: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStrategy {
    title: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    global_args: Vec<String>,
    profiles: Vec<RawStrategyProfile>,
}

const V2_GLOBAL_PREFIXES: &[&str] = &[
    "--wf-tcp-in=",
    "--wf-tcp-out=",
    "--wf-udp-in=",
    "--wf-udp-out=",
    "--wf-tcp-empty=",
    "--wf-l3=",
    "--wf-iface=",
    "--wf-filter-lan=",
    "--wf-priority=",
    "--wf-raw-part=",
    "--wf-raw-filter=",
    "--wf-icmp-in=",
    "--wf-icmp-out=",
    "--wf-ipp-in=",
    "--wf-ipp-out=",
    "--ctrack-timeouts=",
    "--ctrack-disable=",
    "--payload-disable=",
    "--reasm-disable=",
    "--ipcache-lifetime=",
    "--ipcache-hostname=",
    "--lua-init=",
    "--blob=",
    "--lua-gc=",
    "--comment=",
    "--ssid-filter=",
    "--ssid-filter-neg=",
    "--nlm-filter=",
    "--nlm-filter-neg=",
];

const V2_GLOBAL_EXACT: &[&str] = &[
    "--ipcache-hostname",
    "--payload-disable",
    "--reasm-disable",
    "--ctrack-disable",
];

const V2_FILTER_PREFIXES: &[&str] = &[
    "--filter-l3=",
    "--filter-tcp=",
    "--filter-udp=",
    "--filter-icmp=",
    "--filter-ipp=",
    "--filter-l7=",
    "--hostlist=",
    "--hostlist-domains=",
    "--hostlist-exclude=",
    "--hostlist-exclude-domains=",
    "--hostlist-auto=",
    "--hostlist-auto-fail-threshold=",
    "--hostlist-auto-fail-time=",
    "--hostlist-auto-retrans-threshold=",
    "--hostlist-auto-retrans-reset=",
    "--hostlist-auto-retrans-maxseq=",
    "--hostlist-auto-incoming-maxseq=",
    "--hostlist-auto-udp-out=",
    "--hostlist-auto-udp-in=",
    "--ipset=",
    "--ipset-ip=",
    "--ipset-exclude=",
    "--ipset-exclude-ip=",
    "--cookie=",
    "--template=",
    "--import=",
    "--name=",
];

const V2_ACTION_PREFIXES: &[&str] = &["--payload=", "--out-range=", "--in-range=", "--lua-desync="];

const V2_LUA_FUNCS: &[&str] = &[
    "fake",
    "multisplit",
    "multidisorder",
    "multidisorder_legacy",
    "fakedsplit",
    "fakeddisorder",
    "hostfakesplit",
    "syndata",
    "tcpseg",
    "udplen",
    "synack_split",
    "http_hostcase",
    "http_domcase",
    "http_methodeol",
    "http_unixeol",
    "wsize",
    "wssize",
    "rst",
    "send",
    "drop",
    "pktmod",
    "circular",
    "condition",
    "pass",
    "detect_payload_str",
];

const V1_GLOBAL_PREFIXES: &[&str] = &["--wf-tcp=", "--wf-udp=", "--wf-l3=", "--wf-raw-part="];

const V1_FILTER_PREFIXES: &[&str] = &[
    "--filter-tcp=",
    "--filter-udp=",
    "--filter-l3=",
    "--filter-l7=",
    "--hostlist=",
    "--hostlist-domains=",
    "--hostlist-exclude=",
    "--hostlist-auto=",
    "--ipset=",
    "--ipset-exclude=",
];

const V1_ACTION_PREFIXES: &[&str] = &[
    "--dpi-desync=",
    "--dpi-desync-repeats=",
    "--dpi-desync-fooling=",
    "--dpi-desync-split-pos=",
    "--dpi-desync-split-seqovl=",
    "--dpi-desync-split-seqovl-pattern=",
    "--dpi-desync-ttl=",
    "--dpi-desync-autottl=",
    "--dpi-desync-fake-tls=",
    "--dpi-desync-fake-tls-mod=",
    "--dpi-desync-fake-quic=",
    "--dpi-desync-fake-http=",
    "--dpi-desync-fake-unknown-udp=",
    "--dpi-desync-any-protocol=",
    "--dpi-desync-cutoff=",
    "--dpi-desync-badseq-increment=",
];

fn is_safe_rel_path(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 140
        && !raw.starts_with('/')
        && !raw.starts_with('\\')
        && !raw.contains("..")
        && !raw.contains(':')
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/\\._-".contains(&b))
}

fn validate_strategy_arg(arg: &str, engine: EngineGen, is_global: bool) -> io::Result<()> {
    if arg.is_empty()
        || arg.len() > 240
        || !arg.starts_with("--")
        || arg.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(io::Error::other(format!(
            "Недопустимый формат аргумента стратегии: {arg}"
        )));
    }
    if arg.contains("..")
        || arg.contains(":\\")
        || arg.contains(":/")
        || arg.contains("\\\\")
        || arg.bytes().any(|b| b"&|;<>^%!$`\"'()".contains(&b))
    {
        return Err(io::Error::other(format!(
            "Аргумент содержит запрещённые символы или путь: {arg}"
        )));
    }
    for blocked in [
        "--interpreter",
        "--writable",
        "--pidfile",
        "--wf-save",
        "--debug",
        "--daemon",
        "--chdir",
    ] {
        if arg == blocked || arg.starts_with(&format!("{blocked}=")) {
            return Err(io::Error::other(format!(
                "Аргумент {blocked} запрещён в стратегиях ИИ."
            )));
        }
    }

    match engine {
        EngineGen::ZapretV2 => {
            if is_global {
                if let Some(val) = arg.strip_prefix("--lua-init=") {
                    let Some(rel) = val.strip_prefix('@') else {
                        return Err(io::Error::other(
                            "В --lua-init разрешён только путь вида @lua/file.lua.",
                        ));
                    };
                    let low = rel.to_ascii_lowercase();
                    if !is_safe_rel_path(rel)
                        || !(low.ends_with(".lua") || low.ends_with(".lua.gz"))
                    {
                        return Err(io::Error::other(format!(
                            "Небезопасный путь Lua в --lua-init: {rel}"
                        )));
                    }
                    return Ok(());
                }
                if let Some(val) = arg.strip_prefix("--blob=") {
                    let Some((name, spec)) = val.split_once(':') else {
                        return Err(io::Error::other(format!("Некорректный --blob: {arg}")));
                    };
                    if name.is_empty()
                        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    {
                        return Err(io::Error::other(format!("Некорректное имя blob: {name}")));
                    }
                    if let Some(hex) = spec.strip_prefix("0x") {
                        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                            return Err(io::Error::other(format!("Некорректный hex в {arg}")));
                        }
                        return Ok(());
                    }
                    let rest = if let Some(after_plus) = spec.strip_prefix('+') {
                        let Some((_, at_rest)) = after_plus.split_once('@') else {
                            return Err(io::Error::other(format!("Некорректный --blob: {arg}")));
                        };
                        at_rest
                    } else if let Some(at_rest) = spec.strip_prefix('@') {
                        at_rest
                    } else {
                        return Err(io::Error::other(format!("Некорректный --blob: {arg}")));
                    };
                    if !is_safe_rel_path(rest) {
                        return Err(io::Error::other(format!(
                            "Небезопасный путь в --blob: {rest}"
                        )));
                    }
                    return Ok(());
                }
                if V2_GLOBAL_EXACT.contains(&arg)
                    || V2_GLOBAL_PREFIXES.iter().any(|p| arg.starts_with(p))
                {
                    return Ok(());
                }
                Err(io::Error::other(format!(
                    "Неразрешённый глобальный параметр winws2: {arg}"
                )))
            } else {
                if let Some(spec) = arg.strip_prefix("--lua-desync=") {
                    let func = spec.split(':').next().unwrap_or("");
                    if !V2_LUA_FUNCS.contains(&func) {
                        return Err(io::Error::other(format!(
                            "Неизвестная или неразрешённая Lua-функция: {func}"
                        )));
                    }
                    return Ok(());
                }
                if arg == "--skip"
                    || V2_FILTER_PREFIXES.iter().any(|p| arg.starts_with(p))
                    || V2_ACTION_PREFIXES.iter().any(|p| arg.starts_with(p))
                {
                    return Ok(());
                }
                Err(io::Error::other(format!(
                    "Неразрешённый параметр профиля winws2: {arg}"
                )))
            }
        }
        EngineGen::ZapretV1 => {
            let allowed = if is_global {
                V1_GLOBAL_PREFIXES.iter().any(|p| arg.starts_with(p))
            } else {
                V1_FILTER_PREFIXES.iter().any(|p| arg.starts_with(p))
                    || V1_ACTION_PREFIXES.iter().any(|p| arg.starts_with(p))
            };
            if allowed {
                Ok(())
            } else {
                Err(io::Error::other(format!(
                    "Неразрешённый параметр winws v1: {arg}"
                )))
            }
        }
        EngineGen::Unknown => Err(io::Error::other("Движок стратегии не определён.")),
    }
}

fn check_referenced_file(arg: &str, root: &Path, warnings: &mut Vec<String>) {
    let rel = if let Some(val) = arg.strip_prefix("--lua-init=@") {
        Some(val)
    } else if let Some(val) = arg.strip_prefix("--blob=") {
        val.split_once('@').map(|(_, p)| p)
    } else {
        [
            "--hostlist=",
            "--hostlist-exclude=",
            "--hostlist-auto=",
            "--ipset=",
            "--ipset-exclude=",
            "--dpi-desync-fake-tls=",
            "--dpi-desync-fake-quic=",
            "--dpi-desync-fake-http=",
            "--dpi-desync-fake-unknown-udp=",
            "--dpi-desync-split-seqovl-pattern=",
        ]
        .iter()
        .find_map(|p| arg.strip_prefix(p))
    };
    if let Some(rel) = rel
        && is_safe_rel_path(rel)
    {
        let joined = root.join(rel);
        let gz = root.join(format!("{rel}.gz"));
        if !(joined.is_file() || (arg.starts_with("--lua-init=@") && gz.is_file())) {
            let msg = format!("Локальный файл не найден: {rel}");
            if !warnings.contains(&msg) {
                warnings.push(msg);
            }
        }
    }
}

impl RawStrategy {
    fn into_validated(
        self,
        engine: EngineGen,
        zapret_root: Option<&Path>,
    ) -> io::Result<GeneratedStrategy> {
        let title = self.title.trim();
        if title.is_empty() || title.len() > 140 {
            return Err(io::Error::other(
                "Модель не указала корректное название стратегии.",
            ));
        }
        if self.global_args.len() > 16 {
            return Err(io::Error::other("Слишком много глобальных параметров."));
        }
        if self.profiles.is_empty() || self.profiles.len() > 8 {
            return Err(io::Error::other(
                "Стратегия должна содержать от 1 до 8 профилей.",
            ));
        }

        let mut warnings = Vec::new();
        let mut global_args = Vec::with_capacity(self.global_args.len());
        for raw in self.global_args {
            let arg = raw.trim().to_owned();
            validate_strategy_arg(&arg, engine, true)?;
            if let Some(root) = zapret_root {
                check_referenced_file(&arg, root, &mut warnings);
            }
            global_args.push(arg);
        }

        let mut profiles = Vec::with_capacity(self.profiles.len());
        for (idx, p) in self.profiles.into_iter().enumerate() {
            if p.filters.len() > 12 || p.actions.len() > 12 || p.actions.is_empty() {
                return Err(io::Error::other(format!(
                    "Профиль #{} должен содержать хотя бы одно действие и не более 12 фильтров/действий.",
                    idx + 1
                )));
            }
            let mut filters = Vec::with_capacity(p.filters.len());
            for raw in p.filters {
                let arg = raw.trim().to_owned();
                validate_strategy_arg(&arg, engine, false)?;
                if let Some(root) = zapret_root {
                    check_referenced_file(&arg, root, &mut warnings);
                }
                filters.push(arg);
            }
            let mut actions = Vec::with_capacity(p.actions.len());
            for raw in p.actions {
                let arg = raw.trim().to_owned();
                validate_strategy_arg(&arg, engine, false)?;
                if let Some(root) = zapret_root {
                    check_referenced_file(&arg, root, &mut warnings);
                }
                actions.push(arg);
            }
            let name = if p.name.trim().is_empty() {
                format!("Профиль {}", idx + 1)
            } else {
                p.name.trim().chars().take(60).collect()
            };
            profiles.push(StrategyProfile {
                name,
                filters,
                actions,
                note: p.note.trim().chars().take(180).collect(),
            });
        }

        Ok(GeneratedStrategy {
            schema: "takt.zapret.strategy.v1",
            engine,
            title: title.chars().take(140).collect(),
            summary: self.summary.trim().chars().take(280).collect(),
            global_args,
            profiles,
            warnings,
        })
    }
}

impl GeneratedStrategy {
    pub fn to_args(&self) -> Vec<String> {
        let mut args = self.global_args.clone();
        for (idx, profile) in self.profiles.iter().enumerate() {
            if idx > 0 {
                args.push("--new".into());
            }
            args.extend(profile.filters.iter().cloned());
            args.extend(profile.actions.iter().cloned());
        }
        args
    }

    pub fn to_command_line(&self) -> String {
        let bin = match self.engine {
            EngineGen::ZapretV1 => "winws.exe",
            EngineGen::ZapretV2 | EngineGen::Unknown => "winws2.exe",
        };
        let mut parts = vec![bin.to_owned()];
        parts.extend(self.to_args());
        parts.join(" ")
    }

    pub fn to_bat(&self) -> String {
        let (exe_rel1, exe_rel2, exe_rel3) = match self.engine {
            EngineGen::ZapretV1 => (r"bin\winws.exe", r"zapret-winws\winws.exe", "winws.exe"),
            EngineGen::ZapretV2 | EngineGen::Unknown => {
                (r"bin\winws2.exe", r"zapret-winws\winws2.exe", "winws2.exe")
            }
        };
        let mut lines = vec![
            "@echo off".to_owned(),
            "chcp 65001 >nul".to_owned(),
            "cd /d \"%~dp0\"".to_owned(),
            format!(
                "rem Takt AI Strategy: {}",
                self.title.replace(['\r', '\n'], " ")
            ),
            format!("set \"EXE={exe_rel1}\""),
            format!("if not exist \"%EXE%\" set \"EXE={exe_rel2}\""),
            format!("if not exist \"%EXE%\" set \"EXE={exe_rel3}\""),
        ];
        let mut cmd = String::from("\"%EXE%\"");
        for arg in &self.global_args {
            cmd.push(' ');
            cmd.push_str(arg);
        }
        for (idx, p) in self.profiles.iter().enumerate() {
            if idx > 0 {
                cmd.push_str(" ^\r\n --new");
            }
            for f in &p.filters {
                cmd.push(' ');
                cmd.push_str(f);
            }
            for a in &p.actions {
                cmd.push(' ');
                cmd.push_str(a);
            }
        }
        lines.push(cmd);
        lines.join("\r\n") + "\r\n"
    }

    pub fn save_bat(&self, path: &Path) -> io::Result<()> {
        profiles::write_atomic(path, self.to_bat().as_bytes())
    }
}

pub(crate) fn find_winws_exe(root: &Path, engine: EngineGen) -> Option<PathBuf> {
    let candidates: &[&str] = match engine {
        EngineGen::ZapretV1 => &[r"bin\winws.exe", r"zapret-winws\winws.exe", "winws.exe"],
        EngineGen::ZapretV2 | EngineGen::Unknown => {
            &[r"bin\winws2.exe", r"zapret-winws\winws2.exe", "winws2.exe"]
        }
    };
    candidates
        .iter()
        .map(|rel| root.join(rel))
        .find(|p| p.is_file())
}

pub(crate) fn discover_zapret_assets(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for sub in ["lua", r"files\fake", "files", "lists", "bin"] {
        let dir = root.join(sub);
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file()
                && let Some(ext) = path.extension().and_then(|e| e.to_str())
                && matches!(
                    ext.to_ascii_lowercase().as_str(),
                    "lua" | "gz" | "bin" | "txt"
                )
                && let Ok(rel) = path.strip_prefix(root)
            {
                let norm = rel.to_string_lossy().replace('\\', "/");
                if !found.contains(&norm) {
                    found.push(norm);
                }
                if found.len() >= 40 {
                    return found;
                }
            }
        }
    }
    found.sort();
    found
}

pub(crate) fn dry_run_strategy(
    strategy: &GeneratedStrategy,
    zapret_root: &Path,
) -> io::Result<DryRunReport> {
    let exe = find_winws_exe(zapret_root, strategy.engine).ok_or_else(|| {
        io::Error::other(format!(
            "Исполняемый файл {} не найден в {}.",
            if strategy.engine == EngineGen::ZapretV1 {
                "winws.exe"
            } else {
                "winws2.exe"
            },
            zapret_root.display()
        ))
    })?;
    let out = Command::new(&exe)
        .arg("--dry-run")
        .args(strategy.to_args())
        .current_dir(zapret_root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    let code = out.status.code().unwrap_or(-1);
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    let err = String::from_utf8_lossy(&out.stderr);
    if !err.trim().is_empty() {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(err.trim());
    }
    let summary = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(4)
        .collect::<Vec<_>>()
        .join(" · ");
    Ok(DryRunReport {
        ok: out.status.success(),
        exit_code: code,
        output: if summary.is_empty() {
            format!("Код выхода: {code}")
        } else {
            summary.chars().take(260).collect()
        },
    })
}

fn strategy_system_prompt(engine: EngineGen) -> &'static str {
    match engine {
        EngineGen::ZapretV1 => {
            "Return ONLY valid JSON matching {\"title\":string,\"summary\":string,\"global_args\":string[],\"profiles\":[{\"name\":string,\"filters\":string[],\"actions\":string[],\"note\":string}]}. Target engine: zapret v1 (winws.exe). Allowed global_args: --wf-tcp=, --wf-udp=, --wf-l3=, --wf-raw-part=. Allowed filters: --filter-tcp=, --filter-udp=, --filter-l3=, --filter-l7=, --hostlist=, --hostlist-domains=, --hostlist-exclude=, --hostlist-auto=, --ipset=, --ipset-exclude=. Allowed actions: --dpi-desync=, --dpi-desync-repeats=, --dpi-desync-fooling=, --dpi-desync-split-pos=, --dpi-desync-split-seqovl=, --dpi-desync-split-seqovl-pattern=, --dpi-desync-ttl=, --dpi-desync-autottl=, --dpi-desync-fake-tls=, --dpi-desync-fake-tls-mod=, --dpi-desync-fake-quic=. Each item must be a single CLI token starting with -- with NO spaces or shell characters. Use available_files when referencing files, or --hostlist-domains= when no lists exist."
        }
        EngineGen::ZapretV2 | EngineGen::Unknown => {
            "Return ONLY valid JSON matching {\"title\":string,\"summary\":string,\"global_args\":string[],\"profiles\":[{\"name\":string,\"filters\":string[],\"actions\":string[],\"note\":string}]}. Target engine: bol-van/zapret2 (winws2.exe, Lua desync). Reference options from docs/manual.md: global_args (--wf-tcp-out=80,443, --wf-udp-out=443, --wf-tcp-empty=0, --wf-l3=ipv4,ipv6, --lua-init=@lua/zapret-lib.lua, --lua-init=@lua/zapret-antidpi.lua, --blob=name:@file or --blob=name:0xHEX, --ctrack-timeouts=, --ipcache-hostname=1); per-profile filters (--filter-tcp=, --filter-udp=, --filter-l3=, --filter-l7=http,tls|quic|discord|stun, --hostlist=, --hostlist-domains=, --hostlist-exclude=, --ipset=, --name=); per-profile actions (--payload=tls_client_hello|http_req|quic_initial|known|all, --out-range=-d10, --in-range=..., --lua-desync=<fn>:k=v where <fn> is one of fake, multisplit, multidisorder, fakedsplit, fakeddisorder, hostfakesplit, syndata, tcpseg, udplen, http_hostcase, http_domcase, send, drop, circular, condition and standard fooling params include ip_ttl=, ip_autottl=, tcp_md5, tcp_seq=, tcp_ack=, tcp_ts_up, ip6_hopbyhop; markers like pos=2,midsld, host, endhost, sniext+1). Separate profiles implicitly (do not emit --new). Each array item MUST be one CLI flag starting with -- with NO whitespace, NO inline Lua code, and NO shell metacharacters. Use files from available_files when referencing @files, or --hostlist-domains= / 0xHEX blobs."
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;

    #[test]
    fn provider_connection_posts_an_openai_compatible_request() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = server.local_addr().unwrap();
        let thread = std::thread::spawn(move || {
            let (mut socket, _) = server.accept().unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 2048];
            loop {
                let count = socket.read(&mut chunk).unwrap();
                assert!(count != 0);
                request.extend_from_slice(&chunk[..count]);
                if String::from_utf8_lossy(&request).contains("\"stream\":false}") {
                    break;
                }
            }
            let request = String::from_utf8_lossy(&request);
            assert!(request.starts_with("POST /v1/chat/completions HTTP/"));
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains("authorization: bearer synthetic-key")
            );
            assert!(request.contains("\"model\":\"test-model\""));
            let body = r#"{"choices":[{"message":{"content":"OK"}}]}"#;
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        });
        let connection = Settings {
            base_url: format!("http://{address}/v1"),
            model_id: "test-model".into(),
            use_windows_vault: false,
        };
        let report = connection.test("synthetic-key").unwrap();
        assert_eq!(report.status, 200);
        assert_eq!(report.reply, "OK");
        thread.join().unwrap();
    }

    #[test]
    fn agent_output_cannot_expand_scope_or_insert_commands() {
        let allowed = domains("example.org, www.example.net, sub.example.org").unwrap();
        let template = Template {
            path: PathBuf::from("fixture.bat"),
            file_name: "fixture.bat".into(),
            engine: EngineGen::ZapretV1,
            engine_release: "1.9.7".into(),
            sha256: "fixture".into(),
            missing_files: Vec::new(),
        };
        let allowed_json = r#"{"include":["example.org","sub.example.org"],"exclude":["www.example.net"],"rationale":"ok"}"#;
        let draft = serde_json::from_str::<Selection>(allowed_json)
            .unwrap()
            .draft(&template, &allowed, "video")
            .unwrap();
        assert_eq!(
            draft.to_json_bytes().unwrap(),
            draft.to_json_bytes().unwrap()
        );
        let bad = r#"{"include":["example.org","outside.example"],"exclude":["www.example.net"]}"#;
        assert!(
            serde_json::from_str::<Selection>(bad)
                .unwrap()
                .draft(&template, &allowed, "")
                .is_err()
        );
        let subdomain_conflict =
            r#"{"include":["sub.example.org"],"exclude":["example.org","www.example.net"]}"#;
        assert!(
            serde_json::from_str::<Selection>(subdomain_conflict)
                .unwrap()
                .draft(&template, &allowed, "")
                .is_err()
        );
        assert!(
            serde_json::from_str::<Selection>(r#"{"include":[],"exclude":[],"script":"x"}"#)
                .is_err()
        );
    }

    #[test]
    fn template_detects_engine_missing_files_and_apply_rollback() {
        let root = std::env::temp_dir().join(format!("takt-ai-{}", std::process::id()));
        let tpl_dir = root.join("zapret");
        let data_dir = root.join("data");
        fs::create_dir_all(tpl_dir.join("lists")).unwrap();
        let bat = tpl_dir.join("general.bat");
        fs::write(
            &bat,
            "@echo off\nstart winws.exe --hostlist=%LISTS%missing.txt\n",
        )
        .unwrap();
        assert!(Template::read(&bat, "zapret2-v0.1").is_err());
        let tpl = Template::read(&bat, "1.9.7").unwrap();
        assert_eq!(tpl.engine, EngineGen::ZapretV1);
        assert_eq!(tpl.missing_files, vec!["lists\\missing.txt"]);
        let mut draft = Draft {
            schema: "takt.zapret.draft.v2",
            engine_generation: tpl.engine.label().into(),
            engine_release: tpl.engine_release.clone(),
            template_file: tpl.file_name.clone(),
            template_sha256: tpl.sha256.clone(),
            scenario: "test".into(),
            scope: vec!["example.org".into()],
            exceptions: vec!["local.net".into()],
            rationale: String::new(),
            missing_files: tpl.missing_files.clone(),
        };
        assert!(apply_draft_to_dir(&draft, &tpl_dir, &data_dir).is_err());
        draft.missing_files.clear();
        fs::write(
            tpl_dir.join("lists").join("list-general-user.txt"),
            "old.org\n",
        )
        .unwrap();
        apply_draft_to_dir(&draft, &tpl_dir, &data_dir).unwrap();
        assert!(
            fs::read_to_string(tpl_dir.join("lists").join("list-general-user.txt"))
                .unwrap()
                .contains("example.org")
        );
        rollback_draft_in(&data_dir).unwrap();
        assert_eq!(
            fs::read_to_string(tpl_dir.join("lists").join("list-general-user.txt")).unwrap(),
            "old.org\n"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn zapret2_strategy_validates_renders_bat_and_blocks_unsafe_flags() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = server.local_addr().unwrap();
        let thread = std::thread::spawn(move || {
            let (mut socket, _) = server.accept().unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = socket.read(&mut buf).unwrap();
                assert!(n != 0);
                req.extend_from_slice(&buf[..n]);
                if String::from_utf8_lossy(&req).contains("\"stream\":false}") {
                    break;
                }
            }
            let req_text = String::from_utf8_lossy(&req);
            assert!(req_text.contains("winws2.exe"));
            assert!(req_text.contains("--lua-desync"));
            let payload = serde_json::json!({
                "title": "YouTube TLS + QUIC (zapret2)",
                "summary": "multisplit + fake QUIC для winws2",
                "global_args": [
                    "--wf-tcp-out=443",
                    "--wf-udp-out=443",
                    "--lua-init=@lua/zapret-lib.lua",
                    "--lua-init=@lua/zapret-antidpi.lua"
                ],
                "profiles": [
                    {
                        "name": "TLS YouTube",
                        "filters": ["--filter-tcp=443", "--filter-l7=tls", "--hostlist-domains=youtube.com,googlevideo.com"],
                        "actions": ["--payload=tls_client_hello", "--out-range=-d10", "--lua-desync=multisplit:pos=2,midsld"],
                        "note": "Режет ClientHello по midsld"
                    },
                    {
                        "name": "QUIC",
                        "filters": ["--filter-udp=443", "--filter-l7=quic"],
                        "actions": ["--payload=quic_initial", "--lua-desync=fake:blob=fake_default_quic:repeats=4"],
                        "note": "Фейковые QUIC Initial"
                    }
                ]
            });
            let body = serde_json::json!({
                "choices": [{
                    "message": {
                        "content": format!("```json\n{}\n```", payload)
                    }
                }]
            })
            .to_string();
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        });

        let root = std::env::temp_dir().join(format!("takt-z2-{}", std::process::id()));
        let _ = fs::create_dir_all(root.join("lua"));
        fs::write(root.join("lua").join("zapret-lib.lua"), "-- ok").unwrap();
        fs::write(root.join("lua").join("zapret-antidpi.lua"), "-- ok").unwrap();

        let connection = Settings {
            base_url: format!("http://{address}/v1"),
            model_id: "test-model".into(),
            use_windows_vault: false,
        };
        let strat = connection
            .generate_strategy(
                "key",
                EngineGen::ZapretV2,
                "YouTube TLS + QUIC",
                "youtube.com",
                Some(&root),
                None,
            )
            .unwrap();
        assert_eq!(strat.engine, EngineGen::ZapretV2);
        assert_eq!(strat.profiles.len(), 2);
        assert!(strat.warnings.is_empty());
        assert!(strat.to_args().contains(&"--new".to_owned()));
        let bat = strat.to_bat();
        assert!(bat.contains("winws2.exe"));
        assert!(bat.contains("--lua-desync=multisplit:pos=2,midsld"));

        // Отклоняем инъекции и опасные опции
        assert!(
            validate_strategy_arg("--lua-init=os.execute('calc')", EngineGen::ZapretV2, true)
                .is_err()
        );
        assert!(validate_strategy_arg("--interpreter", EngineGen::ZapretV2, true).is_err());
        assert!(
            validate_strategy_arg("--filter-tcp=443&calc", EngineGen::ZapretV2, false).is_err()
        );
        assert!(
            validate_strategy_arg("--lua-desync=evil_func:x=1", EngineGen::ZapretV2, false)
                .is_err()
        );
        assert!(
            validate_strategy_arg("--hostlist=..\\secret.txt", EngineGen::ZapretV2, false).is_err()
        );

        let _ = fs::remove_dir_all(&root);
        thread.join().unwrap();
    }
}
