//! The Ansible content cache: repository mirrors, and revisions prepared once
//! (checked out, `requirements.yml` installed) then shared by every run.
//!
//! Layout under [`AnsibleSettings::cache_dir`]:
//!
//! - `mirrors/<repo key>/`: bare Git mirror of a repository;
//! - `revisions/<repo key>-<commit>/`: `checkout/` (the repository's files),
//!   `collections/` and `roles/` (installed from `requirements.yml`), `.ready`
//!   once complete (its modification time is the last use, for eviction).
//!
//! One process per cache directory: preparation and eviction are coordinated
//! within the process only.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::SystemTime;

use serde_json::Value as Json;
use tokio::process::Command;
use tokio::sync::Mutex;
use tracing::{info, warn};

use super::run::{program, write_private};
use super::{AnsibleSettings, AnsibleSource, GalaxyPolicy};
use crate::error::RegentError;
use crate::secrets::SecretProvidersPool;

/// A prepared revision, kept from eviction while held.
pub(crate) struct Prepared {
    pub(crate) dir: PathBuf,
    /// The content folder ([`AnsibleSource::path`] in the checkout).
    pub(crate) content: PathBuf,
    _in_use: InUse,
}

impl Prepared {
    pub(crate) fn collections_paths(&self) -> Vec<PathBuf> {
        vec![
            self.dir.join("collections"),
            self.content.join("collections"),
        ]
    }

    pub(crate) fn roles_paths(&self) -> Vec<PathBuf> {
        vec![self.content.join("roles"), self.dir.join("roles")]
    }
}

/// Revisions in use by runs of this process.
fn in_use() -> &'static StdMutex<HashMap<PathBuf, usize>> {
    static IN_USE: OnceLock<StdMutex<HashMap<PathBuf, usize>>> = OnceLock::new();
    IN_USE.get_or_init(Default::default)
}

struct InUse(PathBuf);

impl InUse {
    fn new(dir: &Path) -> Self {
        *in_use()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(dir.to_path_buf())
            .or_default() += 1;
        Self(dir.to_path_buf())
    }
}

impl Drop for InUse {
    fn drop(&mut self) {
        let mut map = in_use().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = map.get_mut(&self.0) {
            *count -= 1;
            if *count == 0 {
                map.remove(&self.0);
            }
        }
    }
}

/// One async lock per key (a mirror, a revision): prepared once even when
/// several runs need it at the same time.
async fn key_lock(key: &Path) -> Arc<Mutex<()>> {
    static LOCKS: OnceLock<StdMutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();
    LOCKS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .entry(key.to_path_buf())
        .or_default()
        .clone()
}

fn content_error(message: impl std::fmt::Display) -> RegentError {
    RegentError::ContentUnavailable(message.to_string())
}

/// A stable, readable directory name for a repository URL.
pub(crate) fn repo_key(repo: &str) -> String {
    // FNV-1a 64: stable across processes and versions
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in repo.bytes() {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    let readable: String = repo
        .rsplit('/')
        .next()
        .unwrap_or("repo")
        .trim_end_matches(".git")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(32)
        .collect();
    format!("{readable}-{hash:016x}")
}

/// A full commit id (40 or 64 hex digits): a branch or tag would not be
/// reproducible.
fn check_revision(revision: &str) -> Result<(), RegentError> {
    let hex = revision.chars().all(|c| c.is_ascii_hexdigit());
    if hex && (revision.len() == 40 || revision.len() == 64) {
        Ok(())
    } else {
        Err(content_error(format!(
            "revision `{revision}` is not a full commit id"
        )))
    }
}

/// `path` inside the checkout (no absolute path, no `..`).
fn content_dir(checkout: &Path, path: Option<&str>) -> Result<PathBuf, RegentError> {
    let Some(path) = path.filter(|p| !p.is_empty() && *p != ".") else {
        return Ok(checkout.to_path_buf());
    };
    let relative = Path::new(path);
    let safe = relative.components().all(|c| {
        matches!(
            c,
            std::path::Component::Normal(_) | std::path::Component::CurDir
        )
    });
    if !safe {
        return Err(content_error(format!(
            "content path `{path}` must stay inside the repository"
        )));
    }
    let dir = checkout.join(relative);
    if !dir.is_dir() {
        return Err(content_error(format!(
            "content path `{path}` not found in the repository"
        )));
    }
    Ok(dir)
}

pub(crate) async fn prepare(
    settings: &AnsibleSettings,
    source: &AnsibleSource,
    pool: Option<&SecretProvidersPool>,
) -> Result<Prepared, RegentError> {
    check_revision(&source.revision)?;
    let revision = source.revision.to_lowercase();
    let key = repo_key(&source.repo);
    let mirror = settings.cache_dir.join("mirrors").join(&key);
    let dir = settings
        .cache_dir
        .join("revisions")
        .join(format!("{key}-{revision}"));
    let ready = dir.join(".ready");

    let lock = key_lock(&dir).await;
    let _guard = lock.lock().await;
    let in_use = InUse::new(&dir);

    if !ready.exists() {
        let token = match &source.credentials {
            None => None,
            Some(reference) => {
                let pool = pool.ok_or_else(|| {
                    content_error("repository credentials need a secret provider")
                })?;
                Some(
                    pool.get_secret_raw(reference)
                        .await?
                        .inner()
                        .trim()
                        .to_string(),
                )
            }
        };

        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(content_error)?;
        let mirror_lock = key_lock(&mirror).await;
        let mirror_guard = mirror_lock.lock().await;
        let (repo, rev, mirror_dir, checkout) = (
            source.repo.clone(),
            revision.clone(),
            mirror.clone(),
            dir.join("checkout"),
        );
        tokio::task::spawn_blocking(move || {
            git::checkout(&repo, &mirror_dir, &rev, token, &checkout)
        })
        .await
        .map_err(content_error)?
        .map_err(|e| content_error(format!("{}: {e}", source.repo)))?;
        drop(mirror_guard);

        let content = content_dir(&dir.join("checkout"), source.path.as_deref())?;
        install_requirements(settings, &content, &dir, pool).await?;

        std::fs::write(&ready, b"").map_err(content_error)?;
        info!(repo = %source.repo, revision, "Ansible content prepared");
    } else {
        // last use, for eviction
        let _ = std::fs::File::options()
            .write(true)
            .open(&ready)
            .and_then(|file| file.set_modified(SystemTime::now()));
    }

    let content = content_dir(&dir.join("checkout"), source.path.as_deref())?;
    drop(_guard);
    evict(settings);
    Ok(Prepared {
        dir,
        content,
        _in_use: in_use,
    })
}

/// Removes the least recently used revisions beyond the limit (never one in use).
fn evict(settings: &AnsibleSettings) {
    let Ok(entries) = std::fs::read_dir(settings.cache_dir.join("revisions")) else {
        return;
    };
    let mut revisions: Vec<(SystemTime, PathBuf)> = entries
        .filter_map(|entry| entry.ok())
        .map(|entry| {
            let used = std::fs::metadata(entry.path().join(".ready"))
                .and_then(|m| m.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            (used, entry.path())
        })
        .collect();
    if revisions.len() <= settings.cache_revisions {
        return;
    }
    revisions.sort();
    let excess = revisions.len() - settings.cache_revisions;
    let busy = in_use().lock().unwrap_or_else(|e| e.into_inner()).clone();
    for (_, path) in revisions
        .into_iter()
        .filter(|(_, p)| !busy.contains_key(p))
        .take(excess)
    {
        if let Err(error) = std::fs::remove_dir_all(&path) {
            warn!(path = %path.display(), %error, "Failed to evict an Ansible revision");
        }
    }
}

fn requirements_file(content: &Path) -> Option<PathBuf> {
    [
        "requirements.yml",
        "requirements.yaml",
        "collections/requirements.yml",
    ]
    .iter()
    .map(|name| content.join(name))
    .find(|path| path.is_file())
}

#[derive(Default, Debug)]
pub(crate) struct Requirements {
    pub(crate) collections: Vec<Json>,
    pub(crate) roles: Vec<Json>,
}

pub(crate) fn parse_requirements(raw: &str) -> Result<Requirements, String> {
    let value: Json = yaml_serde::from_str(raw).map_err(|e| e.to_string())?;
    let list = |v: Option<&Json>| match v {
        None | Some(Json::Null) => Ok(Vec::new()),
        Some(Json::Array(items)) => Ok(items.clone()),
        Some(_) => Err("`collections` / `roles` must be lists".to_string()),
    };
    match value {
        Json::Null => Ok(Requirements::default()),
        // former format: a list of roles
        Json::Array(roles) => Ok(Requirements {
            collections: Vec::new(),
            roles,
        }),
        Json::Object(map) => Ok(Requirements {
            collections: list(map.get("collections"))?,
            roles: list(map.get("roles"))?,
        }),
        _ => Err("not a requirements file".to_string()),
    }
}

pub(crate) fn check_policy(
    requirements: &Requirements,
    policy: &GalaxyPolicy,
    settings: &AnsibleSettings,
) -> Vec<String> {
    let mut violations = Vec::new();
    if policy.require_https {
        for server in &settings.galaxy_servers {
            if !server.url.starts_with("https://") {
                violations.push(format!("Galaxy server `{}` is not https", server.name));
            }
        }
    }
    let entries = requirements
        .collections
        .iter()
        .map(|e| (true, e))
        .chain(requirements.roles.iter().map(|e| (false, e)));
    for (collection, entry) in entries {
        let (name, version, source, kind) = match entry {
            Json::String(text) if !collection => {
                // former role form: "src[,version[,name]]"
                let mut parts = text.split(',').map(str::trim);
                let name = parts.next().unwrap_or_default().to_string();
                (name, parts.next().map(str::to_string), None, None)
            }
            Json::String(text) => (text.clone(), None, None, None),
            Json::Object(map) => {
                let text = |key: &str| {
                    map.get(key).and_then(|v| match v {
                        Json::String(s) => Some(s.clone()),
                        Json::Number(n) => Some(n.to_string()),
                        _ => None,
                    })
                };
                (
                    text("name").or_else(|| text("src")).unwrap_or_default(),
                    text("version"),
                    text("source").or_else(|| text("src")),
                    text("type").or_else(|| text("scm")),
                )
            }
            other => {
                violations.push(format!("unreadable requirement `{other}`"));
                continue;
            }
        };
        let what = if collection { "collection" } else { "role" };
        if policy.require_https {
            for location in [Some(&name), source.as_ref()].into_iter().flatten() {
                let location = location.strip_prefix("git+").unwrap_or(location);
                let remote = location.contains("://") || location.starts_with("git@");
                if remote && !location.starts_with("https://") {
                    violations.push(format!("{what} `{name}`: `{location}` is not https"));
                }
            }
        }
        if policy.require_pinned_versions {
            let is_artifact = matches!(kind.as_deref(), Some("url") | Some("file") | Some("dir"));
            let pinned = match version.as_deref().map(str::trim) {
                None | Some("") | Some("*") => is_artifact,
                Some(version) if collection && kind.as_deref() != Some("git") => {
                    let exact = version.strip_prefix("==").unwrap_or(version);
                    !exact.is_empty() && !exact.contains(['*', '<', '>', '!', '=', ',', '~', '^'])
                }
                Some(_) => true,
            };
            if !pinned {
                violations.push(format!("{what} `{name}` is not pinned to an exact version"));
            }
        }
    }
    violations
}

/// Installs `requirements.yml` into the revision's `collections/` and `roles/`.
async fn install_requirements(
    settings: &AnsibleSettings,
    content: &Path,
    dir: &Path,
    pool: Option<&SecretProvidersPool>,
) -> Result<(), RegentError> {
    let Some(file) = requirements_file(content) else {
        return Ok(());
    };
    let raw = std::fs::read_to_string(&file).map_err(content_error)?;
    let requirements =
        parse_requirements(&raw).map_err(|e| content_error(format!("{}: {e}", file.display())))?;
    let policy = &settings.galaxy_policy;
    let violations = check_policy(&requirements, policy, settings);
    if !violations.is_empty() {
        return Err(content_error(format!(
            "requirements.yml refused by the Galaxy rules: {}",
            violations.join("; ")
        )));
    }
    if policy.verify_signatures && policy.keyring.is_none() {
        return Err(content_error(
            "signature verification needs a keyring (GalaxyPolicy.Keyring)",
        ));
    }

    // Galaxy servers (tokens resolved now, in a 0600 file removed afterwards)
    let config = dir.join("galaxy.cfg");
    let mut cfg = String::from("[defaults]\nnocolor = True\n");
    if !settings.galaxy_servers.is_empty() {
        let names: Vec<&str> = settings
            .galaxy_servers
            .iter()
            .map(|s| s.name.as_str())
            .collect();
        cfg.push_str(&format!("[galaxy]\nserver_list = {}\n", names.join(", ")));
        for server in &settings.galaxy_servers {
            cfg.push_str(&format!(
                "[galaxy_server.{}]\nurl = {}\n",
                server.name, server.url
            ));
            if let Some(auth_url) = &server.auth_url {
                cfg.push_str(&format!("auth_url = {auth_url}\n"));
            }
            if let Some(reference) = &server.token {
                let pool =
                    pool.ok_or_else(|| content_error("Galaxy tokens need a secret provider"))?;
                let token = pool.get_secret_raw(reference).await?.inner();
                cfg.push_str(&format!("token = {}\n", token.trim()));
            }
        }
    }
    write_private(&config, cfg.as_bytes()).map_err(content_error)?;

    let mut result = Ok(());
    if !requirements.collections.is_empty() {
        let mut args: Vec<String> = vec![
            "collection".into(),
            "install".into(),
            "-r".into(),
            file.display().to_string(),
            "-p".into(),
            dir.join("collections").display().to_string(),
        ];
        if policy.verify_signatures
            && let Some(keyring) = &policy.keyring
        {
            args.extend([
                "--keyring".into(),
                keyring.display().to_string(),
                "--required-valid-signature-count".into(),
                "+1".into(),
            ]);
        }
        result = galaxy(settings, &config, content, &args).await;
    }
    if result.is_ok() && !requirements.roles.is_empty() {
        let args: Vec<String> = vec![
            "role".into(),
            "install".into(),
            "-r".into(),
            file.display().to_string(),
            "-p".into(),
            dir.join("roles").display().to_string(),
        ];
        result = galaxy(settings, &config, content, &args).await;
    }
    let _ = std::fs::remove_file(&config);
    result
}

async fn galaxy(
    settings: &AnsibleSettings,
    config: &Path,
    content: &Path,
    args: &[String],
) -> Result<(), RegentError> {
    let output = Command::new(program(settings, "ansible-galaxy"))
        .args(args)
        .current_dir(content)
        .env("ANSIBLE_CONFIG", config)
        .env("ANSIBLE_NOCOLOR", "1")
        .env("LC_ALL", "C.UTF-8")
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|e| content_error(format!("ansible-galaxy: {e}")))?;
    if output.status.success() {
        return Ok(());
    }
    let mut text = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if text.is_empty() {
        text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    }
    Err(content_error(format!(
        "ansible-galaxy {} failed ({}): {}",
        args[..2].join(" "),
        output.status,
        super::callback::crop(&text, 4096)
    )))
}

mod git {
    use std::path::Path;

    fn token_credentials(
        token: String,
    ) -> impl FnMut(
        gix::credentials::helper::Action,
    ) -> gix::Result<Option<gix::credentials::protocol::Outcome>>
    + 'static {
        move |action| match action {
            gix::credentials::helper::Action::Get(context) => {
                Ok(Some(gix::credentials::protocol::Outcome {
                    identity: gix::sec::identity::Account {
                        username: "oauth2".to_string(),
                        password: token.clone(),
                        oauth_refresh_token: None,
                    },
                    next: context.into(),
                }))
            }
            _ => Ok(None),
        }
    }

    /// Mirrors `repo` into `mirror` (fetching when the commit is missing) and
    /// writes the files of `revision` into `dest`.
    pub(super) fn checkout(
        repo_url: &str,
        mirror: &Path,
        revision: &str,
        token: Option<String>,
        dest: &Path,
    ) -> Result<(), String> {
        let id = gix::ObjectId::from_hex(revision.as_bytes()).map_err(|e| e.to_string())?;
        let interrupt = &gix::interrupt::IS_INTERRUPTED;

        let mut repo = match gix::open(mirror) {
            Ok(repo) => repo,
            Err(_) => {
                let _ = std::fs::remove_dir_all(mirror);
                std::fs::create_dir_all(mirror).map_err(|e| e.to_string())?;
                let url = gix::url::parse(repo_url).map_err(|e| e.to_string())?;
                let mut prepare =
                    gix::prepare_clone_bare(url, mirror).map_err(|e| e.to_string())?;
                if let Some(token) = token.clone() {
                    prepare = prepare.configure_connection(move |connection| {
                        connection.set_credentials(token_credentials(token.clone()));
                        Ok(())
                    });
                }
                match prepare.fetch_only(gix::progress::Discard, interrupt) {
                    Ok((repo, _)) => repo,
                    Err(error) => {
                        let _ = std::fs::remove_dir_all(mirror);
                        return Err(format!("clone failed: {error}"));
                    }
                }
            }
        };

        if repo.find_commit(id).is_err() {
            // a bare clone's remote has no fetch refspec: without one, gix
            // refuses to fetch
            let remote = repo
                .find_remote("origin")
                .map_err(|e| e.to_string())?
                .with_refspecs(
                    ["+refs/heads/*:refs/heads/*"],
                    gix::remote::Direction::Fetch,
                )
                .map_err(|e| e.to_string())?;
            let mut connection = remote
                .connect(gix::remote::Direction::Fetch)
                .map_err(|e| format!("fetch failed: {e}"))?;
            if let Some(token) = token {
                connection.set_credentials(token_credentials(token));
            }
            connection
                .prepare_fetch(gix::progress::Discard, Default::default())
                .map_err(|e| format!("fetch failed: {e}"))?
                .receive(gix::progress::Discard, interrupt)
                .map_err(|e| format!("fetch failed: {e}"))?;
            repo = gix::open(mirror).map_err(|e| e.to_string())?;
        }

        let commit = repo
            .find_commit(id)
            .map_err(|_| format!("commit {revision} not found (is it on a branch?)"))?;
        let tree = commit.tree_id().map_err(|e| e.to_string())?;
        let mut index = repo.index_from_tree(&tree).map_err(|e| e.to_string())?;
        let options = repo
            .checkout_options(gix::worktree::stack::state::attributes::Source::IdMapping)
            .map_err(|e| e.to_string())?;
        let _ = std::fs::remove_dir_all(dest);
        std::fs::create_dir_all(dest).map_err(|e| e.to_string())?;
        gix::worktree::state::checkout(
            &mut index,
            dest,
            repo.objects.clone(),
            &gix::progress::Discard,
            &gix::progress::Discard,
            interrupt,
            options,
        )
        .map_err(|e| format!("checkout failed: {e}"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> AnsibleSettings {
        AnsibleSettings::default()
    }

    #[test]
    fn revisions_must_be_full_commits() {
        assert!(check_revision("3f2a9c1e5b7d4e8a9c217d4e5f6a8b90c1d2e3f4").is_ok());
        assert!(check_revision("main").is_err());
        assert!(check_revision("3f2a9c1").is_err());
    }

    #[test]
    fn repo_keys_are_stable_and_readable() {
        let key = repo_key("https://git.example.com/ops/ansible.git");
        assert!(key.starts_with("ansible-"));
        assert_eq!(key, repo_key("https://git.example.com/ops/ansible.git"));
        assert_ne!(key, repo_key("https://git.example.com/other/ansible.git"));
    }

    #[test]
    fn content_path_stays_in_the_checkout() {
        let dir = std::env::temp_dir().join(format!("regent-content-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("ansible")).unwrap();
        assert!(content_dir(&dir, Some("ansible")).is_ok());
        assert!(content_dir(&dir, Some("../etc")).is_err());
        assert!(content_dir(&dir, Some("/etc")).is_err());
        assert!(content_dir(&dir, Some("missing")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn galaxy_rules() {
        let requirements = parse_requirements(
            r#"
collections:
  - name: community.general
    version: "==9.1.0"
  - name: ansible.posix
    version: ">=1.5.0"
  - community.docker
  - name: git+http://git.example.com/ns/coll.git
    type: git
    version: v1.0.0
roles:
  - name: geerlingguy.ntp
    version: 2.3.1
  - src: git@github.com:me/role.git
"#,
        )
        .unwrap();
        assert!(check_policy(&requirements, &GalaxyPolicy::default(), &settings()).is_empty());

        let strict = GalaxyPolicy {
            require_https: true,
            require_pinned_versions: true,
            ..GalaxyPolicy::default()
        };
        let violations = check_policy(&requirements, &strict, &settings());
        let text = violations.join("\n");
        assert!(text.contains("`ansible.posix` is not pinned"), "{text}");
        assert!(text.contains("`community.docker` is not pinned"), "{text}");
        assert!(
            text.contains("http://git.example.com/ns/coll.git` is not https"),
            "{text}"
        );
        assert!(
            text.contains("git@github.com:me/role.git` is not https"),
            "{text}"
        );
        assert!(!text.contains("community.general"), "{text}");
        assert!(!text.contains("geerlingguy.ntp"), "{text}");
    }

    #[test]
    fn former_role_list_format() {
        let requirements =
            parse_requirements("- src: geerlingguy.ntp\n  version: 2.3.1\n").unwrap();
        assert_eq!(requirements.roles.len(), 1);
        assert!(requirements.collections.is_empty());
    }

    fn git(dir: &Path, args: &[&str]) {
        let status = std::process::Command::new("git")
            .args(["-c", "user.email=t@example.com", "-c", "user.name=t"])
            .args(args)
            .current_dir(dir)
            .status()
            .expect("git");
        assert!(status.success(), "git {args:?}");
    }

    fn head(dir: &Path) -> String {
        let output = std::process::Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(dir)
            .output()
            .expect("git");
        String::from_utf8(output.stdout).unwrap().trim().to_string()
    }

    #[test]
    fn the_mirror_fetches_later_commits() {
        if std::process::Command::new("git")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let root = std::env::temp_dir().join(format!("regent-mirror-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let origin = root.join("origin");
        std::fs::create_dir_all(&origin).unwrap();
        git(&origin, &["init", "-q", "-b", "main"]);
        std::fs::write(origin.join("a.txt"), "one").unwrap();
        git(&origin, &["add", "-A"]);
        git(&origin, &["commit", "-qm", "one"]);
        let first = head(&origin);
        let (mirror, dest) = (root.join("mirror"), root.join("checkout"));
        let url = origin.to_str().unwrap();
        git::checkout(url, &mirror, &first, None, &dest).unwrap();
        assert_eq!(std::fs::read_to_string(dest.join("a.txt")).unwrap(), "one");
        std::fs::write(origin.join("a.txt"), "two").unwrap();
        git(&origin, &["commit", "-qam", "two"]);
        let second = head(&origin);
        git::checkout(url, &mirror, &second, None, &dest).unwrap();
        assert_eq!(std::fs::read_to_string(dest.join("a.txt")).unwrap(), "two");
        let _ = std::fs::remove_dir_all(&root);
    }
}
