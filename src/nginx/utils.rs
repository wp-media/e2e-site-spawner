//! Utility functions for Nginx configuration file operations.
//!
//! This module provides secure, validated functions for creating, modifying,
//! and managing Nginx configuration files. All functions include comprehensive
//! security checks to prevent path traversal attacks and ensure files are only
//! created in appropriate directories.
//!
//! # Security Features
//!
//! - Path traversal prevention
//! - File extension validation
//! - Directory restriction to nginx-specific paths
//! - Atomic file operations to prevent race conditions
//! - Proper Unix permission settings
//!
//! # Examples
//!
//! ```ignore
//! use nginx::utils::{create_nginx_file, append_to_nginx_file, reload_nginx};
//!
//! // Create a new configuration file
//! let config = "server { listen 80; server_name example.com; }";
//! create_nginx_file("/etc/nginx/sites-available/example.conf", config)?;
//!
//! // Add additional configuration
//! let extra = "location /api { proxy_pass http://backend; }";
//! append_to_nginx_file("/etc/nginx/sites-available/example.conf", extra)?;
//!
//! // Reload nginx to apply changes
//! reload_nginx()?;
//! ```

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;

use crate::constants::{NGINX_HTTP_CONFIG_MARKER, NGINX_HTTPS_CONFIG_MARKER};
use crate::nginx::command::{ReloadError, run_reload};
use crate::utils::fs_new;
use crate::utils::sites::FileCreationError;
use crate::utils::term::out;

/// Gets a validated file path for nginx configuration files.
///
/// This function performs comprehensive security and format validation on the provided path
/// and returns a validated PathBuf that can be safely used for file operations.
///
/// # Validations performed:
/// - Ensures path is not empty
/// - Checks for path traversal attempts (../ or ..\)
/// - Validates .conf extension requirement
/// - Ensures path is within allowed nginx directories
///
/// # Arguments
///
/// * `path` - The file path to validate and process
///
/// # Returns
///
/// * `Ok(PathBuf)` - A validated and normalized path safe for file operations
/// * `Err(FileCreationError)` - If any validation fails
///
/// # Security
///
/// This function prevents path traversal attacks and ensures files are only
/// created in designated nginx directories, returning a safe path for use.
///
/// # Examples
///
/// ```ignore
/// let validated_path = get_validated_nginx_path("/etc/nginx/sites-available/example.conf")
///     .expect("Path validation failed");
/// ```
fn get_validated_nginx_path(path: &str) -> Result<PathBuf, FileCreationError> {
    // 1. Validate path isn't empty
    if path.is_empty() {
        return Err(FileCreationError::InvalidPath(
            "Path cannot be empty".to_string(),
        ));
    }

    // 2. Security: Check for path traversal attempts
    if path.contains("../") || path.contains("..\\") {
        return Err(FileCreationError::PathTraversal(format!(
            "Path contains traversal pattern: {}",
            path
        )));
    }

    // 3. Validate file extension (should be .conf for nginx)
    if !path.ends_with(".conf") {
        return Err(FileCreationError::InvalidPath(format!(
            "File must have .conf extension, got: {}",
            path
        )));
    }

    // 4. Convert to PathBuf for further checks
    let file_path = Path::new(path);

    // 5. Get absolute path to ensure we know where we're writing
    let absolute_path = match file_path.canonicalize() {
        Ok(p) => p,
        Err(_) => {
            // If file doesn't exist, canonicalize the parent directory
            if let Some(parent) = file_path.parent() {
                match parent.canonicalize() {
                    Ok(parent_abs) => parent_abs.join(file_path.file_name().unwrap()),
                    Err(_) => {
                        // Parent doesn't exist either, use as-is but validate later
                        file_path.to_path_buf()
                    }
                }
            } else {
                return Err(FileCreationError::InvalidPath(
                    "Cannot determine parent directory".to_string(),
                ));
            }
        }
    };

    // 6. Ensure the path is within expected nginx directories (security measure)
    let valid_prefixes = [
        "/etc/nginx/",
        "/usr/local/nginx/",
        "/var/www/",
        "/tmp/",
        "/private/tmp/", // macOS canonical form of /tmp
    ];

    let path_str = absolute_path.to_string_lossy();
    if !valid_prefixes
        .iter()
        .any(|prefix| path_str.starts_with(prefix))
    {
        return Err(FileCreationError::InvalidPath(format!(
            "Path must be within nginx directories. Got: {}",
            path_str
        )));
    }

    Ok(file_path.to_path_buf())
}

/// Creates an Nginx configuration file at the specified path with the given content.
///
/// This function validates the path and content before writing, then creates the file
/// atomically to prevent race conditions. If the file already exists, the operation
/// fails to prevent accidental overwrites.
///
/// # Arguments
///
/// * `path` - The full path where the configuration file should be created
/// * `content` - The Nginx configuration content to write to the file
///
/// # Returns
///
/// * `Ok(())` if the file was created successfully
/// * `Err(FileCreationError)` if validation failed, file exists, or write failed
///
/// # Examples
///
/// ```ignore
/// use nginx::utils::create_nginx_file;
///
/// let config_content = "server { listen 80; server_name example.com; }";
/// match create_nginx_file("/etc/nginx/sites-available/example.com.conf", config_content) {
///     Ok(()) => println!("Configuration file created successfully"),
///     Err(e) => eprintln!("Failed to create config file: {}", e),
/// }
/// ```
///
/// # Errors
///
/// This function will return an error if:
/// - The path validation fails (empty, traversal attempt, wrong extension)
/// - The content is empty or whitespace only
/// - The file already exists
/// - The parent directory cannot be created
/// - The write or `chmod` fails; the new file is removed again, because a
///   truncated config makes every later `nginx -t` fail
///   ([`FileCreationError::Leftover`] if it cannot be removed)
///
/// # Security Considerations
///
/// - Files are created with 644 permissions (readable by all, writable by owner)
/// - Atomic creation prevents TOCTOU vulnerabilities
/// - Path validation prevents directory traversal attacks
///
/// # Warnings
///
/// The function will print a warning if the content doesn't contain
/// typical nginx directives (server or location blocks), but will still
/// create the file.
pub fn create_nginx_file(path: &str, content: &str) -> Result<(), FileCreationError> {
    // Validate content isn't empty
    if content.trim().is_empty() {
        return Err(FileCreationError::InvalidPath(
            "Configuration content cannot be empty".to_string(),
        ));
    }

    // Basic nginx config validation (warning only)
    if !content.contains("server") && !content.contains("location") {
        out!("⚠️  Warning: Configuration might be invalid (missing server/location blocks)");
    }
    // Get validated path
    let file_path = get_validated_nginx_path(path)?;

    // Create parent directory if it doesn't exist
    if let Some(parent) = file_path.parent()
        && !parent.exists()
    {
        fs::create_dir_all(parent).map_err(|e| {
            FileCreationError::DirectoryCreationFailed(format!(
                "Cannot create parent directory '{}': {}",
                parent.display(),
                e
            ))
        })?;
    }

    // Check if file already exists - FAIL if it does
    if file_path.exists() {
        return Err(FileCreationError::FileWriteFailed(format!(
            "Configuration file already exists: {}. Cannot overwrite existing site configuration",
            path
        )));
    }

    // Write the file - use create_new to ensure atomic creation
    use std::fs::OpenOptions;

    let file = OpenOptions::new()
        .write(true)
        .create_new(true)  // Fails if file exists (atomic check-and-create)
        .open(&file_path)
        .map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                FileCreationError::FileWriteFailed(
                    format!("Configuration file already exists: {}. Cannot overwrite existing site configuration", path)
                )
            } else {
                FileCreationError::FileWriteFailed(
                    format!("Cannot create file '{}': {}", path, e)
                )
            }
        })?;

    // 644: readable by all, writable by owner
    fs_new::fill_new_file(&file, path, content, Some(0o644))
}

/// Appends content to an existing Nginx configuration file.
///
/// This function validates the path and content before appending. The file must already exist
/// for this operation to succeed. A newline is automatically prepended to the content
/// to ensure proper separation from existing content.
///
/// # Arguments
///
/// * `path` - The full path to the existing configuration file
/// * `content` - The Nginx configuration content to append to the file
///
/// # Returns
///
/// * `Ok(())` if the content was appended successfully
/// * `Err(FileCreationError)` if validation failed or append operation failed
///
/// # Examples
///
/// ```ignore
/// use nginx::utils::append_to_nginx_file;
///
/// // Add a new location block to an existing configuration
/// let additional_config = "location /api { proxy_pass http://backend; }";
/// match append_to_nginx_file("/etc/nginx/sites-available/example.com.conf", additional_config) {
///     Ok(()) => println!("Configuration appended successfully"),
///     Err(e) => eprintln!("Failed to append config: {}", e),
/// }
/// ```
///
/// # Errors
///
/// This function will return an error if:
/// - The path validation fails (empty, traversal attempt, wrong extension)
/// - The content is empty or whitespace only  
/// - The file does not exist
/// - The write fails; the file is cut back to its original content first (see
///   [`crate::utils::fs_new`])
/// - The path is not within allowed nginx directories
///
/// # Security
///
/// This function performs the same security validations as `create_nginx_file`:
/// - Path traversal prevention
/// - Extension validation (.conf files only)
/// - Directory restriction (nginx directories only)
///
/// # Implementation Details
///
/// The function:
/// 1. Validates the input path and content
/// 2. Opens the file in append mode (fails if file doesn't exist)
/// 3. Prepends a newline to separate from existing content
/// 4. Writes the new content; a failed write never leaves a partial block
///
/// # Note
///
/// Unlike `create_nginx_file`, this function does not set file permissions
/// as it assumes the file already has appropriate permissions set.
pub fn append_to_nginx_file(path: &str, content: &str) -> Result<(), FileCreationError> {
    // Validate content isn't empty
    if content.trim().is_empty() {
        return Err(FileCreationError::InvalidPath(
            "Configuration content cannot be empty".to_string(),
        ));
    }

    // Basic nginx config validation (warning only)
    if !content.contains("server") && !content.contains("location") {
        out!("⚠️  Warning: Configuration might be invalid (missing server/location blocks)");
    }

    // Get validated path - ensures security and format compliance
    let file_path = get_validated_nginx_path(path)?;

    // Open the file in append mode
    // This will fail if the file doesn't exist, which is the desired behavior
    let file = fs::OpenOptions::new()
        .append(true)
        .open(&file_path)
        .map_err(|e| {
            FileCreationError::FileWriteFailed(format!("Cannot open file '{}': {}", path, e))
        })?;

    // Prepend newline to ensure proper separation from existing content
    let content = format!("\n{}", content);

    fs_new::append_or_restore(&file, path, |mut file| file.write_all(content.as_bytes()))
}

/// Atomically replaces the full contents of an **existing** Nginx config file.
///
/// Used to write a rewritten config (e.g. a new PHP-FPM version) and to
/// restore a backup. The new content goes to a uniquely named temp file in the
/// same directory, which gets the target's permission mode and owner/group,
/// is flushed with `sync_all`, then `rename`d over the target. Readers (and
/// `nginx -t`) therefore see either the old file or the new one, never an
/// empty or partial config. Any failure removes the temp file and leaves the
/// target untouched.
///
/// Unlike [`create_nginx_file`] it never creates the target, so a typo in the
/// path cannot spawn a stray config. Symlinks and non-regular files are
/// refused, so the rename can never replace a link with a plain file.
///
/// # Arguments
///
/// * `path` - Path to the `.conf` file; validated like every other helper here.
/// * `content` - New full contents; must not be blank.
///
/// # Returns
///
/// `Ok(())` once the new content is durably in place.
///
/// # Errors
///
/// * [`FileCreationError::InvalidPath`] - blank content, empty path, wrong
///   extension, a path outside the allowed directories, or a target that is a
///   symlink or not a regular file;
/// * [`FileCreationError::PathTraversal`] - the path contains `../`;
/// * [`FileCreationError::FileWriteFailed`] - the target does not exist, or
///   the temp file cannot be created, written, synced or renamed;
/// * [`FileCreationError::PermissionSetFailed`] - the mode or owner cannot be
///   copied onto the temp file.
pub fn overwrite_nginx_file(path: &str, content: &str) -> Result<(), FileCreationError> {
    if content.trim().is_empty() {
        return Err(FileCreationError::InvalidPath(
            "Configuration content cannot be empty".to_string(),
        ));
    }
    let file_path = get_validated_nginx_path(path)?;
    let meta = existing_regular_file_metadata(&file_path, path)?;
    let tmp_path = temp_sibling_path(&file_path, path)?;
    let result = write_temp_then_rename(&tmp_path, &file_path, content, &meta, path);
    if result.is_err() {
        // Best effort: the temp file may not exist if creation itself failed.
        let _ = fs::remove_file(&tmp_path);
    }
    result
}

/// Checks that `path` is an existing regular file (not a symlink), without
/// following symlinks.
///
/// Lets callers reject a config up front that [`overwrite_nginx_file`] would
/// later refuse to restore, before mutating anything. [`append_to_nginx_file`]
/// is deliberately left unchanged.
///
/// # Arguments
///
/// * `path` - The file to check.
///
/// # Errors
///
/// `FileWriteFailed` when the file is missing/unreadable, `InvalidPath` when
/// it is a symlink or not a regular file.
pub fn ensure_regular_nginx_file(path: &str) -> Result<(), FileCreationError> {
    existing_regular_file_metadata(Path::new(path), path).map(|_| ())
}

/// Returns the metadata of `file_path` without following symlinks, requiring
/// an existing regular file.
///
/// # Arguments
///
/// * `file_path` - Validated target path.
/// * `display` - Path as given by the caller, for error messages.
///
/// # Errors
///
/// `FileWriteFailed` when the file is missing/unreadable, `InvalidPath` when
/// it is a symlink or not a regular file.
fn existing_regular_file_metadata(
    file_path: &Path,
    display: &str,
) -> Result<fs::Metadata, FileCreationError> {
    let meta = fs::symlink_metadata(file_path).map_err(|e| {
        FileCreationError::FileWriteFailed(format!("Cannot open file '{}': {}", display, e))
    })?;
    if meta.file_type().is_symlink() {
        return Err(FileCreationError::InvalidPath(format!(
            "Refusing to overwrite symlink '{}'",
            display
        )));
    }
    if !meta.is_file() {
        return Err(FileCreationError::InvalidPath(format!(
            "Not a regular file: '{}'",
            display
        )));
    }
    Ok(meta)
}

/// Builds a unique, hidden temp path next to `file_path` (same directory, so
/// the final `rename` is atomic and never crosses filesystems).
///
/// # Arguments
///
/// * `file_path` - Validated target path.
/// * `display` - Path as given by the caller, for error messages.
///
/// # Errors
///
/// `InvalidPath` when the target has no parent directory or file name.
fn temp_sibling_path(file_path: &Path, display: &str) -> Result<PathBuf, FileCreationError> {
    let invalid = || FileCreationError::InvalidPath(format!("Invalid target '{}'", display));
    let dir = file_path.parent().ok_or_else(invalid)?;
    let name = file_path.file_name().ok_or_else(invalid)?.to_string_lossy();
    let suffix: u64 = rand::random();
    Ok(dir.join(format!(".{name}.{}.{suffix:016x}.tmp", std::process::id())))
}

/// Writes `content` to a brand-new `tmp_path`, copies `meta`'s mode and
/// owner/group onto it, syncs it, and renames it over `target`.
///
/// The caller removes `tmp_path` on error.
///
/// # Arguments
///
/// * `tmp_path` - Temp path; must not exist (`create_new` guarantees we never
///   clobber another file).
/// * `target` - File to replace.
/// * `content` - New contents.
/// * `meta` - Target metadata whose mode and ownership are preserved.
/// * `display` - Path as given by the caller, for error messages.
///
/// # Errors
///
/// `FileWriteFailed` or `PermissionSetFailed`, with the OS error.
fn write_temp_then_rename(
    tmp_path: &Path,
    target: &Path,
    content: &str,
    meta: &fs::Metadata,
    display: &str,
) -> Result<(), FileCreationError> {
    use std::os::unix::fs::MetadataExt;
    let write_err =
        |e: io::Error| FileCreationError::FileWriteFailed(format!("'{}': {}", display, e));
    let perm_err =
        |e: io::Error| FileCreationError::PermissionSetFailed(format!("'{}': {}", display, e));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp_path)
        .map_err(write_err)?;
    file.write_all(content.as_bytes()).map_err(write_err)?;
    // chown first: it may clear setuid/setgid bits, which the mode then restores.
    std::os::unix::fs::fchown(&file, Some(meta.uid()), Some(meta.gid())).map_err(perm_err)?;
    file.set_permissions(fs::Permissions::from_mode(meta.mode() & 0o7777))
        .map_err(perm_err)?;
    file.sync_all().map_err(write_err)?;
    fs::rename(tmp_path, target).map_err(write_err)
}

/// Reloads the Nginx service to apply configuration changes.
///
/// This function executes the `nginx -s reload` command to gracefully reload
/// the Nginx service. This allows Nginx to apply new configuration changes
/// without dropping active connections.
///
/// # Returns
///
/// * `Ok(())` if Nginx was successfully reloaded
/// * `Err(ReloadError)` if the reload failed, containing the error details
///
/// # Examples
///
/// ```ignore
/// use nginx::utils::reload_nginx;
///
/// // After making configuration changes
/// match reload_nginx() {
///     Ok(()) => println!("✓ Nginx reloaded successfully"),
///     Err(e) => eprintln!("✗ Failed to reload Nginx: {}", e),
/// }
/// ```
///
/// # Errors
///
/// This function will return an error if:
/// - The `nginx` command is not found in PATH
/// - The user lacks permission to reload Nginx (usually requires sudo/root)
/// - Nginx is not running
/// - It did not finish within [`crate::constants::NGINX_TIMEOUT`] and was killed
///   ([`ReloadError::TimedOut`]: it signals the running Nginx last, so normally
///   nothing was reloaded, but that is not certain)
/// - The current configuration has errors (nginx won't reload with invalid config)
///
/// # Prerequisites
///
/// - Nginx must be installed and available in the system PATH
/// - The user must have sufficient permissions (typically root/sudo)
/// - Nginx configuration must be valid (use `nginx -t` to verify)
///
/// # Graceful Reload
///
/// The reload signal (`-s reload`) tells Nginx to:
/// 1. Check the configuration file for syntax errors
/// 2. Open new log files
/// 3. Start new worker processes with the new configuration
/// 4. Gracefully shut down old worker processes
///
/// This ensures zero downtime during configuration updates.
///
/// # Security Note
///
/// This function typically requires elevated privileges. In production environments,
/// ensure proper sudo configuration or run the application with appropriate permissions.
pub fn reload_nginx() -> Result<(), ReloadError> {
    let output = run_reload()?;
    finish_reload(&output, &mut io::stdout(), &mut io::stderr())
        .map_err(|status| ReloadError::refused(status, &output))
}

/// [`reload_nginx`] that prints nginx's output only if the reload failed.
/// For a rollback: the command has already failed and reported why, so notices
/// of a successful reload would only distract.
///
/// # Errors
///
/// See [`reload_nginx`].
pub fn reload_nginx_quietly() -> Result<(), ReloadError> {
    let output = run_reload()?;
    finish_quiet_reload(&output, &mut io::stdout(), &mut io::stderr())
        .map_err(|status| ReloadError::refused(status, &output))
}

/// [`finish_reload`] that prints nothing for a successful run.
///
/// # Arguments
///
/// See [`finish_reload`].
///
/// # Errors
///
/// See [`finish_reload`].
fn finish_quiet_reload(
    output: &Output,
    out: &mut impl Write,
    err: &mut impl Write,
) -> Result<(), String> {
    if output.status.success() {
        return Ok(());
    }
    finish_reload(output, out, err)
}

/// Passes on what `nginx -s reload` printed (e.g. warnings about other
/// configs) and checks its exit status. Failing to print is ignored: it says
/// nothing about the reload.
///
/// # Arguments
///
/// * `output` - The finished run.
/// * `out` - Receives its stdout.
/// * `err` - Receives its stderr.
///
/// # Errors
///
/// The run's status if it is not a success.
fn finish_reload(
    output: &Output,
    out: &mut impl Write,
    err: &mut impl Write,
) -> Result<(), String> {
    let _ = out.write_all(&output.stdout).and_then(|()| out.flush());
    let _ = err.write_all(&output.stderr).and_then(|()| err.flush());
    if !output.status.success() {
        return Err(format!(
            "Nginx reload failed with status: {}",
            output.status
        ));
    }
    Ok(())
}

/// How `list` treats a site config entry of `conf.d` (see [`list_site_config_entries`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteConfigEntryKind {
    /// A regular file: its content may be read to classify it.
    Regular,
    /// A symlink (dangling, or to a file, directory, …). Never followed:
    /// always unmanaged (e2sp never creates one, and every mutating command
    /// refuses it, see [`crate::nginx::managed::config_file_state`]).
    Symlink,
}

/// A `<name>.conf` / `<name>.conf.deactivated` entry of an Nginx config directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteConfigEntry {
    /// Full path of the entry.
    pub path: std::path::PathBuf,
    /// What the entry itself is (symlinks are not resolved).
    pub kind: SiteConfigEntryKind,
}

/// Whether `file_name` has a site config extension (`.conf` or `.conf.deactivated`).
///
/// # Arguments
///
/// * `file_name` - Bare file name (no directory).
pub fn has_site_config_extension(file_name: &str) -> bool {
    file_name.ends_with(".conf") || file_name.ends_with(".conf.deactivated")
}

/// Maps a directory entry's own file type (not its target's) to the kind
/// `list` reports.
///
/// Directories, FIFOs, sockets and devices are `None`: none can be a site
/// config (Nginx cannot load them), and opening a FIFO could block.
/// Symlinks are kept whatever they point to, since resolving the target
/// would mean following them.
///
/// # Arguments
///
/// * `file_type` - From `DirEntry::file_type`, which does not follow symlinks.
fn site_config_entry_kind(file_type: fs::FileType) -> Option<SiteConfigEntryKind> {
    if file_type.is_symlink() {
        Some(SiteConfigEntryKind::Symlink)
    } else if file_type.is_file() {
        Some(SiteConfigEntryKind::Regular)
    } else {
        None
    }
}

/// Lists the site config entries directly in `dir` (non-recursive), for `list`.
///
/// Keeps entries named `*.conf` / `*.conf.deactivated` that are regular
/// files or symlinks (see [`SiteConfigEntryKind`]); never reads or follows
/// them, so a dangling symlink is listed, not an error. An entry whose type
/// cannot be read counts as a regular file: reading it then tells why. Order is unspecified (`read_dir` order).
/// Read-only listing for display: mutating commands classify a site's own
/// paths with [`crate::nginx::managed::SiteConfigs::inspect`] instead.
///
/// # Arguments
///
/// * `dir` - Config directory, e.g. [`crate::constants::NGINX_CONF_D_PATH`].
///
/// # Errors
///
/// A message if `dir` or one of its entries cannot be read.
pub fn list_site_config_entries(dir: &str) -> Result<Vec<SiteConfigEntry>, String> {
    let entries =
        fs::read_dir(dir).map_err(|e| format!("Failed to read Nginx config directory: {}", e))?;
    let mut list = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|e| format!("Failed to read dir entry: {}", e))?;
        if !has_site_config_extension(&entry.file_name().to_string_lossy()) {
            continue;
        }
        let kind = entry
            .file_type()
            .map_or(Some(SiteConfigEntryKind::Regular), site_config_entry_kind);
        let Some(kind) = kind else {
            continue;
        };
        list.push(SiteConfigEntry {
            path: entry.path(),
            kind,
        });
    }
    Ok(list)
}

/// Checks if an Nginx configuration file was created and is managed by e2sp.
///
/// This function determines whether a configuration file was generated by the e2e-site-spawner
/// tool by looking for specific marker comments that are automatically inserted into all
/// configurations created by this tool. This allows the tool to distinguish between its own
/// managed sites and manually created or third-party configurations.
///
/// # Arguments
///
/// * `nginx_config_file_path` - The full path to the Nginx configuration file to check
///
/// # Returns
///
/// * `true` - If the file contains e2sp management markers
/// * `false` - If no markers are found, file doesn't exist, or cannot be read
///
/// # Detection Logic
///
/// The function searches for either of two marker strings:
/// - `NGINX_HTTP_CONFIG_MARKER` - Inserted in HTTP server blocks
/// - `NGINX_HTTPS_CONFIG_MARKER` - Inserted in HTTPS server blocks
///
/// These markers are automatically added by the tool when creating configurations
/// through the template system, ensuring reliable identification of managed sites.
///
/// # Examples
///
/// ```ignore
/// use nginx::utils::is_managed_by_this_tool;
///
/// let config_path = "/etc/nginx/conf.d/example.com.conf";
/// if is_managed_by_this_tool(config_path) {
///     println!("✓ This site is managed by e2sp");
///     // Safe to perform automated operations
/// } else {
///     println!("⚠ External configuration - manual intervention required");
///     // Skip automated modifications
/// }
/// ```
///
/// # Managed Configuration Example
///
/// This configuration would return `true` (note the generated marker, which is
/// what the check actually looks for):
/// ```nginx
/// ######E2SP-HTTP-CONFIGURATION######
/// server {
///     listen 80;
///     server_name example.com;
///     root /var/www/html/example.com;
/// }
/// ######E2SP-HTTP-CONFIGURATION######
/// ```
///
/// # Unmanaged Configuration Example
///
/// This configuration would return `false`:
/// ```nginx
/// # Manually created configuration
/// server {
///     listen 80;
///     server_name legacy.com;
///     root /var/www/legacy;
/// }
/// ```
///
/// # Use Cases
///
/// This function is critical for:
///
/// 1. **Safe automation boundaries**:
///    - Prevent accidental modification of manual configurations
///    - Enable bulk operations only on e2sp-managed sites
///    - Protect custom configurations from automated updates
///
/// 2. **Site inventory and classification**:
///    - Separate e2sp sites from legacy configurations
///    - Generate reports of managed vs unmanaged infrastructure
///    - Plan migration strategies for unmanaged sites
///
/// 3. **Command safety checks**:
///    - `delete` command verification before removal
///    - `update` command eligibility checking
///    - `deactivate`/`activate` operation validation
///
/// 4. **Rollback and recovery**:
///    - Identify configurations safe to regenerate
///    - Determine which sites have automated backups
///    - Track tool-managed infrastructure
///
/// # Implementation Strategy
///
/// The marker-based approach provides several benefits:
/// - **Non-invasive**: Just comments, doesn't affect nginx functionality
/// - **Persistent**: Survives configuration reloads and nginx restarts
/// - **Reliable**: Can't be accidentally removed by nginx operations
/// - **Versioned**: Markers can include version info for future compatibility
///
/// # Error Handling
///
/// Returns `false` for any error condition:
/// - File doesn't exist (not managed)
/// - Permission denied (assume unmanaged for safety)
/// - Read errors (conservative approach)
/// - Invalid UTF-8 (likely corrupted or binary file)
///
/// This fail-safe design prevents accidental operations on uncertain configurations.
///
/// # Performance Characteristics
///
/// - **File I/O**: Single file read operation
/// - **Memory usage**: O(n) where n is file size
/// - **Time complexity**: O(n) for string searching
/// - **Typical performance**: < 1ms for standard configs
/// - **No caching**: Fresh read ensures current state
///
/// # Security Considerations
///
/// - **Read-only operation**: Never modifies files
/// - **Conservative defaults**: Returns `false` when uncertain
/// - **No information leakage**: Simple boolean return
/// - **Path validation**: Caller should validate paths
/// - **Marker integrity**: Markers are comments, can't break nginx
///
/// # Marker Management
///
/// The markers are defined in [`crate::constants`]:
/// ```text
/// pub const NGINX_HTTP_CONFIG_MARKER: &str = "######E2SP-HTTP-CONFIGURATION######";
/// pub const NGINX_HTTPS_CONFIG_MARKER: &str = "######E2SP-HTTPS-CONFIGURATION######";
/// ```
///
/// # Best Practices
///
/// When using this function:
/// 1. Always check management status before destructive operations
/// 2. Provide clear user feedback for unmanaged sites
/// 3. Consider offering manual mode for unmanaged configurations
/// 4. Log operations on managed vs unmanaged sites differently
/// 5. Never force operations on unmanaged sites
///
/// # Edge Cases and Limitations
///
/// The function may incorrectly classify:
/// - **Copied configurations**: If someone copies an e2sp config manually
/// - **Partial markers**: If only one marker remains after manual editing
/// - **Commented markers**: If markers are commented out but still present
/// - **Migrated sites**: Sites moved between servers retaining markers
///
/// # Integration with Other Functions
///
/// This function works in conjunction with:
/// - [`crate::cli::spawn::spawn_site`]: Adds markers when creating configurations
/// - [`crate::nginx::managed`]: Classifies a site's `.conf` /
///   `.conf.deactivated` with it, so [`crate::cli::commands::delete_site`],
///   [`crate::cli::commands::deactivate_site`],
///   [`crate::cli::commands::activate_site`] and
///   [`crate::cli::commands::update_site`] refuse unmanaged configs
/// - [`crate::cli::commands::list_sites`]: Shows management status for all sites
///
/// # Related Functions
///
/// * [`check_if_https_in_nginx_config_file`] - Check SSL status
/// * [`list_site_config_entries`] - List all configurations
/// * [`create_nginx_file`] - Create new managed configurations
///
/// # Future Enhancements
///
/// Potential improvements could include:
/// - Marker versioning for compatibility tracking
/// - Cryptographic signatures for tamper detection
/// - Metadata storage (creation date, last modified by e2sp)
/// - Partial management support (e2sp manages some sections)
/// - Migration tools for adopting unmanaged sites
///
/// # Standards and References
///
/// Based on configuration management best practices:
/// - [Nginx Configuration Comments](http://nginx.org/en/docs/beginners_guide.html#comments) - Comment syntax in nginx
/// - [Infrastructure as Code](https://www.hashicorp.com/resources/what-is-infrastructure-as-code) - Automated infrastructure principles
/// - [Configuration Management](https://www.redhat.com/en/topics/automation/what-is-configuration-management) - CM best practices
/// - [Idempotent Operations](https://docs.ansible.com/ansible/latest/reference_appendices/glossary.html#term-Idempotency) - Safe automation principles
pub fn is_managed_by_this_tool(nginx_config_file_path: &str) -> bool {
    let path = Path::new(nginx_config_file_path);
    if !path.exists() || !path.is_file() {
        return false;
    }

    let contents = fs::read_to_string(nginx_config_file_path).unwrap_or_default();
    has_managed_marker(&contents)
}

/// Whether config `content` carries e2sp's HTTP or HTTPS marker.
///
/// Content-only half of [`is_managed_by_this_tool`]; callers must have read
/// `content` from a regular, non-symlink file (see
/// [`read_regular_file_no_follow`]) to keep classification fail-closed.
///
/// # Arguments
///
/// * `content` - Full config file content.
pub fn has_managed_marker(content: &str) -> bool {
    content.contains(NGINX_HTTP_CONFIG_MARKER) || content.contains(NGINX_HTTPS_CONFIG_MARKER)
}

/// Reads `path` as UTF-8 only if it is a regular file, never following a
/// final symlink and never blocking.
///
/// Opens once with `O_NOFOLLOW | O_NONBLOCK` (a symlink fails with `ELOOP`,
/// a FIFO open cannot block) and checks the opened fd's type with `fstat`
/// before reading, so a path swapped after an earlier `lstat` cannot be
/// followed or block the caller.
///
/// # Arguments
///
/// * `path` - File to read.
///
/// # Errors
///
/// Any open/`fstat`/read error, invalid UTF-8, or `InvalidInput` if the
/// opened object is not a regular file (directory, FIFO, socket, device).
pub fn read_regular_file_no_follow(path: &(impl AsRef<Path> + ?Sized)) -> io::Result<String> {
    let path = path.as_ref();
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    let mut content = String::new();
    file.read_to_string(&mut content)?;
    Ok(content)
}

/// Checks if HTTPS/SSL is configured in an Nginx configuration file.
///
/// This function provides a simple interface to determine whether a site has HTTPS
/// enabled by checking for both the HTTPS port listener and SSL certificate
/// configuration.
///
/// # Arguments
///
/// * `nginx_config_file_path` - The full path to the Nginx configuration file to check
///
/// # Returns
///
/// * `true` - If both `listen 443` and `ssl_certificate` directives are present
/// * `false` - If either directive is missing, file doesn't exist, or cannot be read
///
/// # Detection Methodology
///
/// The function performs two essential checks:
/// 1. **HTTPS Port (443)**: Verifies the presence of `listen 443` directive
/// 2. **SSL Certificate**: Confirms `ssl_certificate` directive exists
///
/// Both conditions must be satisfied because:
/// - A server listening on port 443 without SSL certificates would fail to start
/// - SSL certificates without a listener would never be used
/// - This dual check prevents false positives from incomplete configurations
///
/// # Examples
///
/// ```ignore
/// use nginx::utils::check_if_https_in_nginx_config_file;
///
/// // Check before attempting SSL certificate generation
/// let config_path = "/etc/nginx/conf.d/example.com.conf";
/// if check_if_https_in_nginx_config_file(config_path) {
///     println!("SSL already configured, skipping certificate generation");
/// } else {
///     // Safe to proceed with SSL setup
///     generate_ssl_certificate(site_name);
/// }
/// ```
///
/// # Valid HTTPS Configuration Example
///
/// This configuration would return `true`:
/// ```nginx
/// server {
///     listen 443 ssl http2;
///     server_name secure.example.com;
///     
///     ssl_certificate /etc/nginx/ssl/secure.example.com/fullchain.pem;
///     ssl_certificate_key /etc/nginx/ssl/secure.example.com/privkey.pem;
///     
///     ssl_protocols TLSv1.2 TLSv1.3;
///     ssl_prefer_server_ciphers off;
///     
///     root /var/www/secure.example.com;
///     index index.html;
/// }
/// ```
///
/// # Invalid/Incomplete Configuration Examples
///
/// These would return `false`:
///
/// ```nginx
/// # Missing ssl_certificate directive
/// server {
///     listen 443 ssl;
///     server_name example.com;
///     # No ssl_certificate specified!
/// }
/// ```
///
/// ```nginx
/// # Missing listen 443 directive
/// server {
///     listen 80;  # HTTP only
///     server_name example.com;
///     ssl_certificate /path/to/cert.pem;  # Certificate defined but not used
/// }
/// ```
///
/// # Use Cases
///
/// This function is commonly used in:
///
/// 1. **Pre-flight checks** before SSL certificate operations:
///    - Prevent duplicate certificate generation
///    - Avoid overwriting existing SSL configurations
///    - Skip unnecessary acme.sh calls
///
/// 2. **Site inventory and reporting**:
///    - List sites with/without HTTPS
///    - Security audits
///    - Migration planning
///
/// 3. **Conditional configuration updates**:
///    - Add HTTPS redirect only if SSL is configured
///    - Enable HTTP/2 or HTTP/3 features
///    - Apply SSL-specific optimizations
///
/// 4. **Validation workflows**:
///    - Verify SSL setup completed successfully
///    - Health checks after certificate renewal
///    - Pre-deployment validation
///
/// # Error Handling
///
/// The function uses a fail-safe approach, returning `false` for any error:
/// - **File not found**: Returns `false` (no HTTPS configured)
/// - **Permission denied**: Returns `false` (cannot verify, assume not configured)
/// - **I/O errors**: Returns `false` (safe default)
/// - **Invalid UTF-8**: Returns `false` (corrupted file, likely misconfigured)
///
/// This design allows operations to proceed safely when configuration status
/// cannot be determined with certainty.
///
/// # Performance Characteristics
///
/// - **File I/O**: Single file read operation
/// - **Memory usage**: O(n) where n is the file size
/// - **Time complexity**: O(n) for string searching
/// - **Typical performance**: < 1ms for configs under 10KB
/// - **Caching**: No internal caching; file is read on each call
///
/// # Limitations and Edge Cases
///
/// The function may not detect HTTPS in these scenarios:
///
/// 1. **Non-standard ports**: Custom HTTPS ports (8443, 4443, etc.) are not detected
/// 2. **IPv6 listeners**: `listen [::]:443` requires separate detection logic
/// 3. **Included configurations**: SSL configured via `include` directives
/// 4. **Stream contexts**: TCP/UDP SSL proxying in stream blocks
/// 5. **Commented directives**: `# listen 443` would be ignored
/// 6. **Split configurations**: Certificate and listener in different server blocks
/// 7. **SNI configurations**: Multiple certificates on same IP/port
/// 8. **Wildcard listeners**: `listen *:443` or `listen 0.0.0.0:443`
///
/// # Security Considerations
///
/// - **Read-only operation**: Never modifies configuration files
/// - **No sensitive data exposure**: Doesn't return certificate contents or paths
/// - **Path validation**: Caller must validate paths to prevent traversal attacks
/// - **No certificate validation**: Doesn't verify certificate validity, expiry, or chain
/// - **Simple boolean return**: Prevents information leakage about configuration details
///
/// # Best Practices
///
/// When using this function:
/// 1. Always validate the file path before calling
/// 2. Handle both `true` and `false` cases explicitly
/// 3. Don't rely solely on this for security decisions
/// 4. Complement with actual certificate validation for production
///
/// # Related Functions
///
/// * [`is_managed_by_this_tool`] - Check if config was created by e2sp
/// * [`list_site_config_entries`] - List all config files
/// * [`crate::utils::ssl::generate_ssl`] - Generate SSL certificates for sites
///
/// # Implementation Notes
///
/// This function uses [`std::fs::read_to_string`] with
/// [`Result::unwrap_or_default`], which means:
/// - File read errors result in an empty string
/// - Empty string won't contain the required directives
/// - Function returns `false` for any read failure
///
/// This is intentional defensive programming to prevent crashes and allow
/// graceful degradation when configuration files are temporarily inaccessible.
///
/// # Standards and References
///
/// Based on industry standards and best practices:
/// - [Nginx SSL Module Documentation](http://nginx.org/en/docs/http/ngx_http_ssl_module.html) - Official SSL configuration reference
/// - [RFC 8446 - TLS 1.3](https://datatracker.ietf.org/doc/html/rfc8446) - Current TLS specification
/// - [Mozilla SSL Configuration Generator](https://ssl-config.mozilla.org/) - Recommended SSL settings
/// - [OWASP TLS Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html) - Security best practices
/// - [Let's Encrypt Best Practices](https://letsencrypt.org/docs/best-practices/) - Certificate management guidelines
///
/// # Future Improvements
///
/// Potential enhancements could include:
/// - Support for custom port detection via parameter
/// - IPv6 listener detection (`[::]:443`)
/// - Certificate expiry checking
/// - Chain validation
/// - Protocol version detection (TLS 1.2 vs 1.3)
/// - OCSP stapling verification
/// - HTTP/2 and HTTP/3 support detection
pub fn check_if_https_in_nginx_config_file(nginx_config_file_path: &str) -> bool {
    // Read the configuration file, returning empty string if it fails
    // This allows graceful handling of missing or inaccessible files
    let content = fs::read_to_string(nginx_config_file_path).unwrap_or_default();

    // Check for both HTTPS port listener and SSL certificate directive
    // Both must be present for a valid HTTPS configuration
    content.contains("listen 443") && content.contains("ssl_certificate")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Counter for unique test directory names
    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    // Helper function to create test paths in /tmp with unique names
    fn create_test_dir() -> std::path::PathBuf {
        let counter = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let test_dir = format!("/tmp/nginx_test_{}_{}", std::process::id(), counter);
        fs::create_dir_all(&test_dir).unwrap();
        std::path::PathBuf::from(test_dir)
    }

    // Helper to clean up test directories
    fn cleanup_test_dir(path: &std::path::Path) {
        let _ = fs::remove_dir_all(path);
    }

    // ===== Path Validation Tests =====

    /// Tests that valid nginx paths are accepted
    #[test]
    fn test_get_validated_nginx_path_valid() {
        // Test multiple valid prefixes
        let test_paths = vec![
            "/tmp/test.conf",
            "/etc/nginx/sites-available/test.conf",
            "/usr/local/nginx/conf.d/test.conf",
            "/var/www/configs/test.conf",
        ];

        for path in test_paths {
            let result = get_validated_nginx_path(path);
            assert!(result.is_ok(), "Path {} should be valid", path);
            assert!(
                result.unwrap().to_string_lossy().ends_with("test.conf"),
                "Path should end with test.conf"
            );
        }
    }

    /// Tests that empty paths are rejected
    #[test]
    fn test_get_validated_nginx_path_empty() {
        let result = get_validated_nginx_path("");
        assert!(matches!(result, Err(FileCreationError::InvalidPath(_))));
        if let Err(FileCreationError::InvalidPath(msg)) = result {
            assert!(msg.contains("empty"), "Error should mention empty path");
        }
    }

    /// Tests that path traversal attempts are detected and rejected
    #[test]
    fn test_get_validated_nginx_path_traversal() {
        let traversal_paths = vec![
            "/etc/nginx/../../../etc/passwd",
            "/tmp/../../../root/.ssh/id_rsa.conf",
            "/etc/nginx/sites-available/../../shadow.conf",
            "/tmp/..\\..\\windows\\system32\\config.conf", // Windows-style traversal
            "/tmp/test/../../../etc/passwd.conf",
        ];

        for path in traversal_paths {
            let result = get_validated_nginx_path(path);
            assert!(
                matches!(result, Err(FileCreationError::PathTraversal(_))),
                "Path {} should be rejected as traversal",
                path
            );
        }
    }

    /// Tests that files without .conf extension are rejected
    #[test]
    fn test_get_validated_nginx_path_wrong_extension() {
        let invalid_extensions = vec![
            "/tmp/test.txt",
            "/tmp/test.cfg",
            "/tmp/test.config",
            "/tmp/test",
            "/tmp/test.conf.bak",
            "/etc/nginx/test.ini",
        ];

        for path in invalid_extensions {
            let result = get_validated_nginx_path(path);
            assert!(
                matches!(result, Err(FileCreationError::InvalidPath(_))),
                "Path {} should be rejected for wrong extension",
                path
            );

            if let Err(FileCreationError::InvalidPath(msg)) = result {
                assert!(
                    msg.contains(".conf"),
                    "Error should mention .conf requirement"
                );
            }
        }
    }

    /// Tests that paths outside allowed directories are rejected
    #[test]
    fn test_get_validated_nginx_path_invalid_directory() {
        let invalid_paths = vec![
            "/home/user/test.conf",
            "/opt/app/nginx.conf",
            "/root/configs/test.conf",
            "/bin/test.conf",
        ];

        for path in invalid_paths {
            let result = get_validated_nginx_path(path);
            assert!(
                matches!(result, Err(FileCreationError::InvalidPath(_))),
                "Path {} should be rejected as outside allowed directories",
                path
            );
        }
    }

    // ===== File Creation Tests =====

    /// Tests successful creation of a valid nginx configuration file
    #[test]
    fn test_create_valid_nginx_file() {
        let test_dir = create_test_dir();
        let file_path = test_dir.join("test.conf");
        let content = "server { listen 80; server_name example.com; }";

        let result = create_nginx_file(file_path.to_str().unwrap(), content);
        assert!(result.is_ok());

        // Verify file was created
        assert!(file_path.exists());

        // Verify content matches exactly
        let written_content = fs::read_to_string(&file_path).unwrap();
        assert_eq!(written_content, content);

        // Verify permissions on Unix
        #[cfg(unix)]
        {
            let metadata = fs::metadata(&file_path).unwrap();
            let permissions = metadata.permissions();
            assert_eq!(
                permissions.mode() & 0o777,
                0o644,
                "File should have 644 permissions"
            );
        }

        cleanup_test_dir(&test_dir);
    }

    /// Tests creation with various valid nginx configurations
    #[test]
    fn test_create_nginx_file_various_configs() {
        let test_dir = create_test_dir();

        let test_cases = vec![
            ("minimal.conf", "server { listen 80; }"),
            (
                "with_location.conf",
                "location /api { proxy_pass http://backend; }",
            ),
            (
                "full.conf",
                r#"server {
                    listen 443 ssl;
                    server_name example.com;
                    ssl_certificate /etc/ssl/cert.pem;
                    location / {
                        try_files $uri $uri/ =404;
                    }
                }"#,
            ),
        ];

        for (filename, content) in test_cases {
            let file_path = test_dir.join(filename);
            let result = create_nginx_file(file_path.to_str().unwrap(), content);
            assert!(result.is_ok(), "Failed to create {}", filename);

            let written = fs::read_to_string(&file_path).unwrap();
            assert_eq!(written, content);
        }

        cleanup_test_dir(&test_dir);
    }

    /// Tests that path traversal attempts are rejected during file creation
    #[test]
    fn test_reject_path_traversal() {
        let result = create_nginx_file("/etc/nginx/../../../etc/passwd", "malicious");
        assert!(matches!(result, Err(FileCreationError::PathTraversal(_))));
    }

    /// Tests that non-.conf files are rejected
    #[test]
    fn test_reject_non_conf_extension() {
        let test_dir = create_test_dir();
        let file_path = test_dir.join("test.txt");

        let result = create_nginx_file(file_path.to_str().unwrap(), "content");
        assert!(matches!(result, Err(FileCreationError::InvalidPath(_))));
    }

    /// Tests that empty paths are rejected
    #[test]
    fn test_reject_empty_path() {
        let result = create_nginx_file("", "content");
        assert!(matches!(result, Err(FileCreationError::InvalidPath(_))));
    }

    /// Tests that empty content is rejected
    #[test]
    fn test_reject_empty_content() {
        let test_dir = create_test_dir();
        let file_path = test_dir.join("test.conf");

        // Test various forms of empty content
        let empty_contents = vec!["", "   ", "\t\n", "\n\n\n"];

        for content in empty_contents {
            let result = create_nginx_file(file_path.to_str().unwrap(), content);
            assert!(
                matches!(result, Err(FileCreationError::InvalidPath(_))),
                "Content '{}' should be rejected as empty",
                content.escape_debug()
            );
        }

        cleanup_test_dir(&test_dir);
    }

    /// Tests that existing files cannot be overwritten
    #[test]
    fn test_reject_existing_file() {
        let test_dir = create_test_dir();
        let file_path = test_dir.join("test.conf");
        let content = "server { listen 80; }";

        // Create file first time - should succeed
        let result = create_nginx_file(file_path.to_str().unwrap(), content);
        assert!(result.is_ok());

        // Try to create same file again - should fail
        let result2 = create_nginx_file(file_path.to_str().unwrap(), content);
        assert!(result2.is_err());

        if let Err(FileCreationError::FileWriteFailed(msg)) = result2 {
            assert!(
                msg.contains("already exists"),
                "Error should mention file exists"
            );
        } else {
            panic!("Expected FileWriteFailed error");
        }

        cleanup_test_dir(&test_dir);
    }

    /// Tests that parent directories are created if missing
    #[test]
    fn test_create_parent_directories() {
        let test_dir = create_test_dir();
        let nested_path = test_dir.join("nested/deep/dir/test.conf");
        let content = "server { listen 80; }";

        let result = create_nginx_file(nested_path.to_str().unwrap(), content);
        assert!(result.is_ok());
        assert!(nested_path.exists());

        // Verify all parent directories were created
        assert!(nested_path.parent().unwrap().exists());

        cleanup_test_dir(&test_dir);
    }

    // ===== Overwrite Tests =====

    /// Creates a `TempDir` under `/tmp`, an allowed nginx prefix.
    fn tmp_dir() -> tempfile::TempDir {
        tempfile::TempDir::new_in("/tmp").unwrap()
    }

    /// Overwriting an existing file replaces its contents and keeps its mode.
    #[test]
    fn test_overwrite_existing_file() {
        let dir = tmp_dir();
        let path = dir.path().join("site.conf");
        fs::write(&path, "server { listen 80; } # old and longer").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();

        overwrite_nginx_file(path.to_str().unwrap(), "server { listen 81; }").unwrap();

        assert_eq!(fs::read_to_string(&path).unwrap(), "server { listen 81; }");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
    }

    /// A regular file passes; a symlink (even to a regular file), a directory
    /// and a missing path are rejected.
    #[test]
    fn test_ensure_regular_nginx_file() {
        let dir = tmp_dir();
        let file = dir.path().join("site.conf");
        fs::write(&file, "server {}").unwrap();
        let link = dir.path().join("link.conf");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let file_str = file.to_str().unwrap();
        assert!(ensure_regular_nginx_file(file_str).is_ok());
        assert!(matches!(
            ensure_regular_nginx_file(link.to_str().unwrap()),
            Err(FileCreationError::InvalidPath(_))
        ));
        assert!(matches!(
            ensure_regular_nginx_file(dir.path().to_str().unwrap()),
            Err(FileCreationError::InvalidPath(_))
        ));
        let missing = dir.path().join("missing.conf");
        assert!(matches!(
            ensure_regular_nginx_file(missing.to_str().unwrap()),
            Err(FileCreationError::FileWriteFailed(_))
        ));
    }

    /// A missing file is reported and never created.
    #[test]
    fn test_overwrite_missing_file() {
        let dir = tmp_dir();
        let path = dir.path().join("missing.conf");
        let result = overwrite_nginx_file(path.to_str().unwrap(), "server {}");
        assert!(matches!(result, Err(FileCreationError::FileWriteFailed(_))));
        assert!(!path.exists());
    }

    /// Non-`.conf` paths are rejected before touching the file.
    #[test]
    fn test_overwrite_rejects_non_conf() {
        let dir = tmp_dir();
        let path = dir.path().join("site.txt");
        fs::write(&path, "keep").unwrap();
        let result = overwrite_nginx_file(path.to_str().unwrap(), "server {}");
        assert!(matches!(result, Err(FileCreationError::InvalidPath(_))));
        assert_eq!(fs::read_to_string(&path).unwrap(), "keep");
    }

    /// Traversal paths are rejected.
    #[test]
    fn test_overwrite_rejects_traversal() {
        let result = overwrite_nginx_file("/tmp/../etc/nginx/x.conf", "server {}");
        assert!(matches!(result, Err(FileCreationError::PathTraversal(_))));
    }

    /// Empty paths and paths outside the allowed directories are rejected.
    #[test]
    fn test_overwrite_rejects_bad_locations() {
        assert!(matches!(
            overwrite_nginx_file("/home/x/site.conf", "server {}"),
            Err(FileCreationError::InvalidPath(_))
        ));
        assert!(matches!(
            overwrite_nginx_file("", "server {}"),
            Err(FileCreationError::InvalidPath(_))
        ));
    }

    /// Blank content is rejected and the file stays intact.
    #[test]
    fn test_overwrite_rejects_blank_content() {
        let dir = tmp_dir();
        let path = dir.path().join("site.conf");
        fs::write(&path, "server {}").unwrap();
        let result = overwrite_nginx_file(path.to_str().unwrap(), " \n\t");
        assert!(matches!(result, Err(FileCreationError::InvalidPath(_))));
        assert_eq!(fs::read_to_string(&path).unwrap(), "server {}");
    }

    /// Lists the entries of `dir` other than `keep`, i.e. leftover temp files.
    fn leftovers(dir: &Path, keep: &str) -> Vec<String> {
        fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n != keep)
            .collect()
    }

    /// Atomic overwrite replaces content, keeps mode and owner, and leaves no
    /// temp file behind.
    #[test]
    fn test_overwrite_atomic_success_leaves_no_temp() {
        use std::os::unix::fs::MetadataExt;
        let dir = tmp_dir();
        let path = dir.path().join("site.conf");
        fs::write(&path, "old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o604)).unwrap();
        let before = fs::metadata(&path).unwrap();

        overwrite_nginx_file(path.to_str().unwrap(), "server { listen 82; }").unwrap();

        let after = fs::metadata(&path).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "server { listen 82; }");
        assert_eq!(after.permissions().mode() & 0o7777, 0o604);
        assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));
        assert!(leftovers(dir.path(), "site.conf").is_empty());
    }

    /// A failure while creating the temp file (read-only directory) leaves the
    /// target untouched and no temp file behind.
    #[test]
    fn test_overwrite_failure_leaves_target_and_no_temp() {
        let dir = tmp_dir();
        let path = dir.path().join("site.conf");
        fs::write(&path, "server {}").unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
        // Root bypasses directory permissions, so the failure can't be simulated.
        let is_root = unsafe { libc::geteuid() } == 0;

        let result = overwrite_nginx_file(path.to_str().unwrap(), "server { listen 83; }");

        let names = leftovers(dir.path(), "site.conf");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        if is_root {
            return;
        }
        assert!(matches!(result, Err(FileCreationError::FileWriteFailed(_))));
        assert_eq!(fs::read_to_string(&path).unwrap(), "server {}");
        assert!(names.is_empty(), "leftover temp files: {names:?}");
    }

    /// A symlink target is refused and neither the link nor its target change.
    #[test]
    fn test_overwrite_rejects_symlink() {
        let dir = tmp_dir();
        let real = dir.path().join("real.conf");
        let link = dir.path().join("link.conf");
        fs::write(&real, "server {}").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let result = overwrite_nginx_file(link.to_str().unwrap(), "server { listen 84; }");

        assert!(matches!(result, Err(FileCreationError::InvalidPath(_))));
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_to_string(&real).unwrap(), "server {}");
    }

    /// A directory named like a config is refused.
    #[test]
    fn test_overwrite_rejects_non_regular_file() {
        let dir = tmp_dir();
        let path = dir.path().join("dir.conf");
        fs::create_dir(&path).unwrap();
        let result = overwrite_nginx_file(path.to_str().unwrap(), "server {}");
        assert!(matches!(result, Err(FileCreationError::InvalidPath(_))));
        assert!(path.is_dir());
    }

    // ===== Append Tests =====

    /// Tests successful appending to an existing file
    #[test]
    fn test_append_to_existing_file() {
        let test_dir = create_test_dir();
        let file_path = test_dir.join("test.conf");
        let initial_content = "server { listen 80; }";
        let append_content = "location / { return 200; }";

        // Create initial file
        create_nginx_file(file_path.to_str().unwrap(), initial_content).unwrap();

        // Append content
        let result = append_to_nginx_file(file_path.to_str().unwrap(), append_content);
        assert!(result.is_ok());

        // Verify appended content with newline separator
        let full_content = fs::read_to_string(&file_path).unwrap();
        assert!(full_content.contains(initial_content));
        assert!(full_content.contains(append_content));
        assert_eq!(
            full_content,
            format!("{}\n{}", initial_content, append_content)
        );

        cleanup_test_dir(&test_dir);
    }

    /// Tests multiple appends maintain proper formatting
    #[test]
    fn test_multiple_appends() {
        let test_dir = create_test_dir();
        let file_path = test_dir.join("test.conf");

        // Create initial file
        create_nginx_file(file_path.to_str().unwrap(), "server {").unwrap();

        // Append multiple times
        let appends = vec![
            "    listen 80;",
            "    server_name example.com;",
            "    location / {",
            "        return 200;",
            "    }",
            "}",
        ];

        for content in &appends {
            append_to_nginx_file(file_path.to_str().unwrap(), content).unwrap();
        }

        let final_content = fs::read_to_string(&file_path).unwrap();

        // Each append should be on its own line
        let lines: Vec<&str> = final_content.lines().collect();
        assert_eq!(lines[0], "server {");
        for (i, expected) in appends.iter().enumerate() {
            assert_eq!(lines[i + 1], *expected);
        }

        cleanup_test_dir(&test_dir);
    }

    /// Tests that appending to non-existent files fails
    #[test]
    fn test_append_to_non_existent_file() {
        let test_dir = create_test_dir();
        let file_path = test_dir.join("nonexistent.conf");

        let result = append_to_nginx_file(file_path.to_str().unwrap(), "content");
        assert!(result.is_err());

        if let Err(FileCreationError::FileWriteFailed(msg)) = result {
            assert!(
                msg.contains("Cannot open file"),
                "Error should mention cannot open file"
            );
        } else {
            panic!("Expected FileWriteFailed error");
        }

        cleanup_test_dir(&test_dir);
    }

    /// Tests that empty content cannot be appended
    #[test]
    fn test_append_empty_content() {
        let test_dir = create_test_dir();
        let file_path = test_dir.join("test.conf");

        // Create initial file
        create_nginx_file(file_path.to_str().unwrap(), "server { }").unwrap();

        // Try to append various empty contents
        let empty_contents = vec!["", "  ", "\n\n", "\t"];

        for content in empty_contents {
            let result = append_to_nginx_file(file_path.to_str().unwrap(), content);
            assert!(
                result.is_err(),
                "Empty content '{}' should be rejected",
                content.escape_debug()
            );
            assert!(matches!(result, Err(FileCreationError::InvalidPath(_))));
        }

        cleanup_test_dir(&test_dir);
    }

    /// Tests append with path validation
    #[test]
    fn test_append_path_validation() {
        // Test that append also validates paths properly
        let invalid_paths = vec![
            "/etc/nginx/../passwd",
            "/home/user/test.conf",
            "/tmp/test.txt",
        ];

        for path in invalid_paths {
            let result = append_to_nginx_file(path, "server { }");
            assert!(result.is_err(), "Path {} should be rejected", path);
        }
    }

    // ===== Integration Tests =====

    /// Tests the complete workflow: create, append, and verify
    #[test]
    fn test_complete_workflow() {
        let test_dir = create_test_dir();
        let file_path = test_dir.join("workflow.conf");
        let path_str = file_path.to_str().unwrap();

        // Step 1: Create initial config
        let initial = "server {\n    listen 80;\n    server_name example.com;";
        create_nginx_file(path_str, initial).unwrap();

        // Step 2: Add location block
        let location = "    location / {\n        try_files $uri $uri/ =404;\n    }";
        append_to_nginx_file(path_str, location).unwrap();

        // Step 3: Close server block
        append_to_nginx_file(path_str, "}").unwrap();

        // Verify final structure
        let final_content = fs::read_to_string(&file_path).unwrap();
        assert!(final_content.contains("server {"));
        assert!(final_content.contains("listen 80"));
        assert!(final_content.contains("location /"));
        assert!(final_content.ends_with("}\n}"));

        cleanup_test_dir(&test_dir);
    }

    /// Tests concurrent file operations behavior
    #[test]
    fn test_concurrent_operations() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let test_dir = create_test_dir();
        let file_path = Arc::new(test_dir.join("concurrent.conf"));
        let barrier = Arc::new(Barrier::new(2));

        // Create initial file
        create_nginx_file(file_path.to_str().unwrap(), "server { listen 80; }").unwrap();

        let path1 = Arc::clone(&file_path);
        let barrier1 = Arc::clone(&barrier);
        let handle1 = thread::spawn(move || {
            barrier1.wait();
            append_to_nginx_file(path1.to_str().unwrap(), "# Thread 1")
        });

        let path2 = Arc::clone(&file_path);
        let barrier2 = Arc::clone(&barrier);
        let handle2 = thread::spawn(move || {
            barrier2.wait();
            append_to_nginx_file(path2.to_str().unwrap(), "# Thread 2")
        });

        let result1 = handle1.join().unwrap();
        let result2 = handle2.join().unwrap();

        // Both should succeed
        assert!(result1.is_ok());
        assert!(result2.is_ok());

        // File should contain both appends
        let content = fs::read_to_string(file_path.as_ref()).unwrap();
        assert!(content.contains("# Thread 1"));
        assert!(content.contains("# Thread 2"));

        cleanup_test_dir(&test_dir.to_path_buf());
    }

    // ===== Nginx Reload Tests =====

    /// A finished run of a stub nginx executing `script`.
    fn stub_reload(script: &str) -> Output {
        use crate::nginx::command::{
            run_within,
            tests::{AMPLE, stub},
        };
        run_within(stub(script), &["-s", "reload"], AMPLE).expect("ran")
    }

    /// Both streams reach the user, whether or not the reload worked.
    #[test]
    fn test_finish_reload_passes_output_on_and_checks_the_status() {
        for (code, expected) in [
            (0, Ok(())),
            (
                1,
                Err("Nginx reload failed with status: exit status: 1".to_string()),
            ),
        ] {
            let output = stub_reload(&format!("echo out; echo warn >&2; exit {code}"));
            let (mut out, mut err) = (Vec::new(), Vec::new());
            assert_eq!(finish_reload(&output, &mut out, &mut err), expected);
            assert_eq!(
                (out.as_slice(), err.as_slice()),
                (&b"out\n"[..], &b"warn\n"[..])
            );
        }
    }

    #[test]
    fn test_finish_quiet_reload_prints_only_a_failed_run() {
        let failed = Err("Nginx reload failed with status: exit status: 1".to_string());
        for (code, expected, printed) in [(0, Ok(()), ""), (1, failed, "warn\n")] {
            let output = stub_reload(&format!("echo warn >&2; exit {code}"));
            let (mut out, mut err) = (Vec::new(), Vec::new());
            assert_eq!(finish_quiet_reload(&output, &mut out, &mut err), expected);
            assert!(out.is_empty(), "{out:?}");
            assert_eq!(err, printed.as_bytes());
        }
    }

    /// A closed stdout/stderr does not turn a successful reload into a failure.
    #[test]
    fn test_finish_reload_ignores_print_errors() {
        let output = stub_reload("echo out; echo warn >&2");
        // A zero-length buffer rejects every write.
        let (mut out, mut err) = ([0u8; 0], [0u8; 0]);
        assert_eq!(
            finish_reload(&output, &mut &mut out[..], &mut &mut err[..]),
            Ok(())
        );
    }

    /// Tests reload_nginx with mock (actual test would require nginx)
    #[test]
    #[ignore] // Requires nginx to be installed
    fn test_reload_nginx_integration() {
        let _root = crate::test_support::root_test_lock();
        use tempfile::TempDir;
        // This test would only work on systems with nginx installed
        // and proper permissions

        // Create a test config first
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("test.conf");
        create_nginx_file(
            config_path.to_str().unwrap(),
            "server { listen 8888; server_name test.local; }",
        )
        .unwrap();

        // Try to reload (will fail without proper setup)
        let result = reload_nginx();

        // We can't assert success without nginx, but function should return Result
        match result {
            Ok(()) => println!("Nginx reloaded successfully"),
            Err(e) => println!("Expected error without nginx: {}", e),
        }
    }

    /// `.conf` and `.conf.deactivated` are site config names; look-alikes are not.
    #[test]
    fn test_has_site_config_extension() {
        assert!(has_site_config_extension("a.com.conf"));
        assert!(has_site_config_extension("a.com.conf.deactivated"));
        assert!(!has_site_config_extension("a.com.conf.bak"));
        assert!(!has_site_config_extension("a.com.config"));
        assert!(!has_site_config_extension("a.com"));
        assert!(!has_site_config_extension(""));
    }

    /// Entries of `dir` as sorted `(file name, kind)` pairs.
    fn listed(dir: &std::path::Path) -> Vec<(String, SiteConfigEntryKind)> {
        let mut out: Vec<_> = list_site_config_entries(dir.to_str().unwrap())
            .unwrap()
            .into_iter()
            .map(|e| {
                let name = std::path::Path::new(&e.path).file_name().unwrap();
                (name.to_string_lossy().into_owned(), e.kind)
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Regular files and every kind of symlink (to a managed file, dangling,
    /// to a directory, deactivated) are listed without being followed;
    /// directories, FIFOs and other extensions are not.
    #[test]
    fn test_list_site_config_entries_kinds() {
        use SiteConfigEntryKind::{Regular, Symlink};
        use std::os::unix::fs::symlink;
        let tmp = tempfile::TempDir::new().unwrap();
        let d = tmp.path();
        let marker = format!("{NGINX_HTTP_CONFIG_MARKER}\nserver {{\n}}\n");
        fs::write(d.join("reg.com.conf"), &marker).unwrap();
        fs::write(d.join("off.com.conf.deactivated"), &marker).unwrap();
        fs::write(d.join("notes.txt"), "x").unwrap();
        fs::write(d.join("reg.com.conf.bak"), &marker).unwrap();
        symlink(d.join("reg.com.conf"), d.join("link.com.conf")).unwrap();
        symlink(d.join("missing"), d.join("dangling.com.conf")).unwrap();
        fs::create_dir(d.join("target-dir")).unwrap();
        symlink(d.join("target-dir"), d.join("todir.com.conf")).unwrap();
        symlink(
            d.join("reg.com.conf"),
            d.join("linkoff.com.conf.deactivated"),
        )
        .unwrap();
        fs::create_dir(d.join("dir.com.conf")).unwrap();
        nix::unistd::mkfifo(
            &d.join("fifo.com.conf"),
            nix::sys::stat::Mode::from_bits_truncate(0o600),
        )
        .unwrap();

        let expected = [
            ("dangling.com.conf", Symlink),
            ("link.com.conf", Symlink),
            ("linkoff.com.conf.deactivated", Symlink),
            ("off.com.conf.deactivated", Regular),
            ("reg.com.conf", Regular),
            ("todir.com.conf", Symlink),
        ]
        .map(|(n, k)| (n.to_string(), k));
        assert_eq!(listed(d), expected);
    }

    /// Paths are `dir` joined with the entry name.
    #[test]
    fn test_list_site_config_entries_full_paths() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("a.com.conf");
        fs::write(&path, "server {\n}\n").unwrap();
        let entries = list_site_config_entries(tmp.path().to_str().unwrap()).unwrap();
        assert_eq!(
            entries,
            [SiteConfigEntry {
                path,
                kind: SiteConfigEntryKind::Regular,
            }]
        );
    }

    /// An empty directory lists nothing; a missing one is an error.
    #[test]
    fn test_list_site_config_entries_empty_and_missing() {
        let tmp = tempfile::TempDir::new().unwrap();
        assert!(listed(tmp.path()).is_empty());
        let missing = tmp.path().join("nope");
        let err = list_site_config_entries(missing.to_str().unwrap()).unwrap_err();
        assert!(
            err.starts_with("Failed to read Nginx config directory"),
            "{err}"
        );
    }

    /// The markers are detected in content alone; anything else is unmarked.
    #[test]
    fn test_has_managed_marker() {
        assert!(has_managed_marker(&format!(
            "x\n{NGINX_HTTP_CONFIG_MARKER}\n"
        )));
        assert!(has_managed_marker(NGINX_HTTPS_CONFIG_MARKER));
        assert!(!has_managed_marker("server {\n}\n"));
        assert!(!has_managed_marker(""));
    }

    /// Only regular files are read: symlinks (to a file too), directories,
    /// FIFOs (promptly, no writer needed) and missing paths are errors.
    #[test]
    fn test_read_regular_file_no_follow() {
        let tmp = tempfile::TempDir::new().unwrap();
        let d = tmp.path();
        let p = |n: &str| d.join(n).to_string_lossy().into_owned();
        fs::write(d.join("reg"), "server {\n}\n").unwrap();
        std::os::unix::fs::symlink(d.join("reg"), d.join("link")).unwrap();
        fs::create_dir(d.join("dir")).unwrap();
        nix::unistd::mkfifo(
            &d.join("fifo"),
            nix::sys::stat::Mode::from_bits_truncate(0o600),
        )
        .unwrap();
        fs::write(d.join("bin"), [0xff, 0xfe]).unwrap();

        assert_eq!(
            read_regular_file_no_follow(&p("reg")).unwrap(),
            "server {\n}\n"
        );
        let link = read_regular_file_no_follow(&p("link")).unwrap_err();
        assert_eq!(link.raw_os_error(), Some(libc::ELOOP));
        for name in ["dir", "fifo"] {
            let err = read_regular_file_no_follow(&p(name)).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{name}");
        }
        assert_eq!(
            read_regular_file_no_follow(&p("missing"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(
            read_regular_file_no_follow(&p("bin")).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
