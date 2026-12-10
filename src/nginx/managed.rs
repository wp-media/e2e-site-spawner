//! Managed-marker guard for the commands that mutate a site's config files.
//!
//! A site has up to two config files: `<site>.conf` (active) and
//! `<site>.conf.deactivated`.
//! [`crate::nginx::managed::SiteConfigs::inspect`] classifies both (the only
//! I/O here); the `*_decision` functions and
//! [`crate::nginx::managed::update_refusal`] are pure and decide what
//! `deactivate`, `activate`, `delete` and `update` may do, so a config without
//! e2sp's marker is never renamed, removed or rewritten. Classification fails
//! closed: anything that exists but cannot be proven managed counts as
//! [`crate::nginx::managed::ConfigFileState::Unmanaged`].

use std::fs;
use std::io::ErrorKind;

use super::utils::{has_managed_marker, is_managed_by_this_tool};

/// Suffix `deactivate` appends to a site's active config path.
const DEACTIVATED_SUFFIX: &str = ".deactivated";

/// What exists at one of a site's config paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigFileState {
    /// Nothing exists at the path (not even a dangling symlink).
    Absent,
    /// A readable file carrying e2sp's HTTP or HTTPS marker.
    Managed,
    /// Something else: no marker, unreadable, not UTF-8, not a regular file,
    /// any symlink (e2sp never creates one), or its metadata could not be
    /// read.
    Unmanaged,
}

/// Which of a site's two config files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigRole {
    /// `<site>.conf`, loaded by Nginx.
    Active,
    /// `<site>.conf.deactivated`, ignored by Nginx.
    Deactivated,
}

/// Both config paths of a site and what exists at each.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteConfigs {
    /// Path of `<site>.conf`.
    active_path: String,
    /// Path of `<site>.conf.deactivated`.
    deactivated_path: String,
    /// State of `<site>.conf`.
    pub active: ConfigFileState,
    /// State of `<site>.conf.deactivated`.
    pub deactivated: ConfigFileState,
}

impl SiteConfigs {
    /// Classifies a site's active config and its deactivated sibling.
    ///
    /// # Arguments
    ///
    /// * `active_path` - Path of `<site>.conf` (`NginxConfig::nginx_config_file_path`).
    pub fn inspect(active_path: &str) -> Self {
        let deactivated_path = deactivated_config_path(active_path);
        Self {
            active: config_file_state(active_path),
            deactivated: config_file_state(&deactivated_path),
            active_path: active_path.to_string(),
            deactivated_path,
        }
    }

    /// Path of the config file playing `role`.
    pub fn path(&self, role: ConfigRole) -> &str {
        match role {
            ConfigRole::Active => &self.active_path,
            ConfigRole::Deactivated => &self.deactivated_path,
        }
    }

    /// State of the config file playing `role`.
    pub fn state(&self, role: ConfigRole) -> ConfigFileState {
        match role {
            ConfigRole::Active => self.active,
            ConfigRole::Deactivated => self.deactivated,
        }
    }
}

/// Path of the deactivated twin of `active_path` (`<path>.deactivated`).
///
/// Same result as the `with_extension("conf.deactivated")` the rename used,
/// for every `<site>.conf` path.
pub fn deactivated_config_path(active_path: &str) -> String {
    format!("{active_path}{DEACTIVATED_SUFFIX}")
}

/// Classifies what exists at `path` (see [`ConfigFileState`]).
///
/// Uses `symlink_metadata`: only `NotFound` means [`ConfigFileState::Absent`].
/// Any symlink (dangling or not) is [`ConfigFileState::Unmanaged`]: `spawn`
/// never creates one, `update` already refuses one, and acting on a link
/// could rename or remove the name of another site's config. The marker check
/// reuses [`crate::nginx::is_managed_by_this_tool`], which reports any read
/// error as unmanaged.
///
/// # Arguments
///
/// * `path` - A site config path.
pub fn config_file_state(path: &str) -> ConfigFileState {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => ConfigFileState::Absent,
        Err(_) => ConfigFileState::Unmanaged,
        Ok(meta) if meta.file_type().is_symlink() => ConfigFileState::Unmanaged,
        Ok(_) if is_managed_by_this_tool(path) => ConfigFileState::Managed,
        Ok(_) => ConfigFileState::Unmanaged,
    }
}

/// Classifies content already read from a regular, non-symlink config file.
///
/// Same marker rule as [`config_file_state`], without its I/O, for callers
/// that read the file themselves through
/// [`crate::nginx::read_regular_file_no_follow`] (which is what keeps the
/// fail-closed guarantees: a symlink or non-regular file never yields
/// content). Never returns [`ConfigFileState::Absent`].
///
/// # Arguments
///
/// * `content` - The config's full content.
pub fn content_state(content: &str) -> ConfigFileState {
    if has_managed_marker(content) {
        ConfigFileState::Managed
    } else {
        ConfigFileState::Unmanaged
    }
}

/// What `deactivate` / `activate` may do with their rename.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenameDecision {
    /// Rename the source to the target.
    Rename,
    /// No source config: nothing to rename (exit 0, as before).
    NothingToDo,
    /// The source config is not managed by e2sp: refuse.
    RefuseUnmanaged,
    /// The target already exists and the rename would overwrite it: refuse.
    RefuseTargetExists,
}

/// Decides a `deactivate` (source active, target deactivated) or `activate`
/// (the reverse) rename.
///
/// A missing source wins (nothing to do, whatever the target is), then an
/// unmanaged source, then an existing target.
///
/// # Arguments
///
/// * `source` - State of the file to rename.
/// * `target` - State of the path it would be renamed to.
pub fn rename_decision(source: ConfigFileState, target: ConfigFileState) -> RenameDecision {
    match (source, target) {
        (ConfigFileState::Absent, _) => RenameDecision::NothingToDo,
        (ConfigFileState::Unmanaged, _) => RenameDecision::RefuseUnmanaged,
        (ConfigFileState::Managed, ConfigFileState::Absent) => RenameDecision::Rename,
        (ConfigFileState::Managed, _) => RenameDecision::RefuseTargetExists,
    }
}

/// What `delete` may do with a site's config files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeleteDecision {
    /// Delete the site, removing these managed configs (never empty).
    Proceed(Vec<ConfigRole>),
    /// Neither config exists: e2sp cannot tell whose the site's leftovers
    /// are (see [`crate::utils::leftovers`]).
    NoConfig,
    /// This config exists but is not managed by e2sp: refuse the whole delete.
    RefuseUnmanaged(ConfigRole),
}

/// Decides a `delete` from the states of both config files.
///
/// Any unmanaged config refuses (the active one is reported first), so a
/// hand-written site is never touched; no config at all is
/// [`DeleteDecision::NoConfig`]; otherwise every managed config is removed,
/// so a deactivated site leaves no config behind.
///
/// # Arguments
///
/// * `configs` - The site's inspected configs.
pub fn delete_decision(configs: &SiteConfigs) -> DeleteDecision {
    let roles = [ConfigRole::Active, ConfigRole::Deactivated];
    if let Some(role) = roles
        .into_iter()
        .find(|&r| configs.state(r) == ConfigFileState::Unmanaged)
    {
        return DeleteDecision::RefuseUnmanaged(role);
    }
    let managed: Vec<ConfigRole> = roles
        .into_iter()
        .filter(|&r| configs.state(r) == ConfigFileState::Managed)
        .collect();
    if managed.is_empty() {
        return DeleteDecision::NoConfig;
    }
    DeleteDecision::Proceed(managed)
}

/// Why `update` refuses a site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateRefusal {
    /// Neither a config nor the site directory exists.
    Missing,
    /// Only a managed `<site>.conf.deactivated` exists: activate it first.
    Deactivated,
    /// No managed active config (hand-written, unreadable, or only the site
    /// directory / an unmanaged deactivated config exists).
    Unmanaged,
}

/// Decides whether `update` may change a site (it only works on an active,
/// managed config).
///
/// # Arguments
///
/// * `configs` - The site's inspected configs.
/// * `root_exists` - Whether the site directory exists.
///
/// # Returns
///
/// `None` when the active config is managed, else the reason to refuse.
pub fn update_refusal(configs: &SiteConfigs, root_exists: bool) -> Option<UpdateRefusal> {
    match (configs.active, configs.deactivated) {
        (ConfigFileState::Managed, _) => None,
        (ConfigFileState::Absent, ConfigFileState::Managed) => Some(UpdateRefusal::Deactivated),
        (ConfigFileState::Absent, ConfigFileState::Absent) if !root_exists => {
            Some(UpdateRefusal::Missing)
        }
        _ => Some(UpdateRefusal::Unmanaged),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{NGINX_HTTP_CONFIG_MARKER, NGINX_HTTPS_CONFIG_MARKER};
    use ConfigFileState::{Absent, Managed, Unmanaged};
    use tempfile::TempDir;

    /// Every [`ConfigFileState`].
    const STATES: [ConfigFileState; 3] = [Absent, Managed, Unmanaged];

    /// A [`SiteConfigs`] with fixed paths and the given states.
    fn configs(active: ConfigFileState, deactivated: ConfigFileState) -> SiteConfigs {
        SiteConfigs {
            active_path: "/c/x.conf".into(),
            deactivated_path: "/c/x.conf.deactivated".into(),
            active,
            deactivated,
        }
    }

    /// Writes `content` to `name` in `dir` and returns its path.
    fn write(dir: &TempDir, name: &str, content: &[u8]) -> String {
        let path = dir.path().join(name);
        fs::write(&path, content).unwrap();
        path.to_str().unwrap().to_string()
    }

    #[test]
    fn deactivated_path_appends_suffix_like_the_old_rename() {
        let active = "/etc/nginx/conf.d/a.example.com.conf";
        let old = std::path::Path::new(active).with_extension("conf.deactivated");
        assert_eq!(deactivated_config_path(active), old.to_str().unwrap());
        assert_eq!(
            deactivated_config_path(active),
            "/etc/nginx/conf.d/a.example.com.conf.deactivated"
        );
    }

    #[test]
    fn state_of_missing_path_is_absent() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("none.conf");
        assert_eq!(config_file_state(path.to_str().unwrap()), Absent);
    }

    #[test]
    fn state_with_either_marker_is_managed() {
        let dir = TempDir::new().unwrap();
        for (name, marker) in [
            ("http.conf", NGINX_HTTP_CONFIG_MARKER),
            ("https.conf.deactivated", NGINX_HTTPS_CONFIG_MARKER),
        ] {
            let path = write(&dir, name, format!("# {marker}\nserver {{}}\n").as_bytes());
            assert_eq!(config_file_state(&path), Managed, "{name}");
        }
    }

    #[test]
    fn state_without_marker_is_unmanaged() {
        let dir = TempDir::new().unwrap();
        let path = write(&dir, "hand.conf", b"server { listen 80; }\n");
        assert_eq!(config_file_state(&path), Unmanaged);
        let empty = write(&dir, "empty.conf", b"");
        assert_eq!(config_file_state(&empty), Unmanaged);
    }

    #[test]
    fn state_of_non_utf8_file_with_marker_is_unmanaged() {
        let dir = TempDir::new().unwrap();
        let mut bytes = NGINX_HTTP_CONFIG_MARKER.as_bytes().to_vec();
        bytes.extend_from_slice(&[0xff, 0xfe]);
        let path = write(&dir, "binary.conf", &bytes);
        assert_eq!(config_file_state(&path), Unmanaged);
    }

    #[test]
    fn state_of_directory_is_unmanaged() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("dir.conf");
        fs::create_dir(&path).unwrap();
        assert_eq!(config_file_state(path.to_str().unwrap()), Unmanaged);
    }

    #[test]
    fn state_of_dangling_symlink_is_unmanaged_not_absent() {
        let dir = TempDir::new().unwrap();
        let link = dir.path().join("dangling.conf");
        std::os::unix::fs::symlink(dir.path().join("missing"), &link).unwrap();
        assert_eq!(config_file_state(link.to_str().unwrap()), Unmanaged);
    }

    #[test]
    fn state_of_symlink_to_managed_file_is_unmanaged() {
        let dir = TempDir::new().unwrap();
        let target = write(&dir, "real", NGINX_HTTP_CONFIG_MARKER.as_bytes());
        let link = dir.path().join("link.conf");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(config_file_state(&target), Managed);
        assert_eq!(config_file_state(link.to_str().unwrap()), Unmanaged);
    }

    #[test]
    fn state_of_unreadable_managed_file_is_unmanaged_unless_root() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let path = write(&dir, "locked.conf", NGINX_HTTP_CONFIG_MARKER.as_bytes());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        // Root reads mode-000 files, so only a non-root run can observe this.
        let expected = if nix::unistd::geteuid().is_root() {
            Managed
        } else {
            Unmanaged
        };
        assert_eq!(config_file_state(&path), expected);
    }

    #[test]
    fn inspect_reads_both_paths() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("s.conf");
        let active = active.to_str().unwrap();
        write(
            &dir,
            "s.conf.deactivated",
            NGINX_HTTP_CONFIG_MARKER.as_bytes(),
        );
        let site = SiteConfigs::inspect(active);
        assert_eq!((site.active, site.deactivated), (Absent, Managed));
        assert_eq!(site.path(ConfigRole::Active), active);
        assert_eq!(
            site.path(ConfigRole::Deactivated),
            format!("{active}.deactivated")
        );
        assert_eq!(site.state(ConfigRole::Deactivated), Managed);
        assert_eq!(site.state(ConfigRole::Active), Absent);
    }

    #[test]
    fn rename_decision_covers_every_state_pair() {
        for target in STATES {
            assert_eq!(rename_decision(Absent, target), RenameDecision::NothingToDo);
            assert_eq!(
                rename_decision(Unmanaged, target),
                RenameDecision::RefuseUnmanaged
            );
        }
        assert_eq!(rename_decision(Managed, Absent), RenameDecision::Rename);
        assert_eq!(
            rename_decision(Managed, Managed),
            RenameDecision::RefuseTargetExists
        );
        assert_eq!(
            rename_decision(Managed, Unmanaged),
            RenameDecision::RefuseTargetExists
        );
    }

    #[test]
    fn delete_decision_covers_every_state_pair() {
        use ConfigRole::{Active, Deactivated};
        use DeleteDecision::{NoConfig, Proceed, RefuseUnmanaged};
        let cases = [
            (Absent, Absent, NoConfig),
            (Managed, Absent, Proceed(vec![Active])),
            (Absent, Managed, Proceed(vec![Deactivated])),
            (Managed, Managed, Proceed(vec![Active, Deactivated])),
            (Unmanaged, Absent, RefuseUnmanaged(Active)),
            (Unmanaged, Managed, RefuseUnmanaged(Active)),
            (Unmanaged, Unmanaged, RefuseUnmanaged(Active)),
            (Absent, Unmanaged, RefuseUnmanaged(Deactivated)),
            (Managed, Unmanaged, RefuseUnmanaged(Deactivated)),
        ];
        for (active, deactivated, expected) in cases {
            assert_eq!(
                delete_decision(&configs(active, deactivated)),
                expected,
                "{active:?}/{deactivated:?}"
            );
        }
    }

    #[test]
    fn update_refusal_covers_every_state_pair() {
        use UpdateRefusal::{Deactivated, Missing, Unmanaged as NotManaged};
        for root_exists in [false, true] {
            for deactivated in STATES {
                assert_eq!(
                    update_refusal(&configs(Managed, deactivated), root_exists),
                    None
                );
                assert_eq!(
                    update_refusal(&configs(Unmanaged, deactivated), root_exists),
                    Some(NotManaged)
                );
            }
            assert_eq!(
                update_refusal(&configs(Absent, Managed), root_exists),
                Some(Deactivated)
            );
            assert_eq!(
                update_refusal(&configs(Absent, Unmanaged), root_exists),
                Some(NotManaged)
            );
        }
        assert_eq!(
            update_refusal(&configs(Absent, Absent), false),
            Some(Missing)
        );
        assert_eq!(
            update_refusal(&configs(Absent, Absent), true),
            Some(NotManaged)
        );
    }

    /// Content with either marker is managed; anything else unmanaged, never absent.
    #[test]
    fn content_state_classifies_markers() {
        assert_eq!(content_state(NGINX_HTTP_CONFIG_MARKER), Managed);
        assert_eq!(
            content_state(&format!("server {{\n{NGINX_HTTPS_CONFIG_MARKER}\n}}")),
            Managed
        );
        assert_eq!(content_state("server {\n}\n"), Unmanaged);
        assert_eq!(content_state(""), Unmanaged);
    }
}
