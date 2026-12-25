use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use crate::error::{Result, TorsumError};

const MAX_SYMLINK_DEPTH: usize = 40;

pub fn decode_path_component(value: &[u8], description: &str) -> Result<String> {
    let component = String::from_utf8(value.to_vec())
        .map_err(|_| TorsumError::invalid_info(format!("invalid UTF-8 in {description}")))?;
    validate_path_component(&component, description)?;
    Ok(component)
}

pub fn validate_path_component(component: &str, description: &str) -> Result<()> {
    if is_unsafe_path_component(component) {
        return Err(TorsumError::invalid_info(format!(
            "unsafe {description}: {component:?}"
        )));
    }
    Ok(())
}

pub fn is_unsafe_path_component(component: &str) -> bool {
    component.is_empty()
        || component == "."
        || component == ".."
        || component.contains('/')
        || component.contains('\\')
        || component.contains('\0')
        || component.contains(':')
        || component.ends_with(' ')
        || component.ends_with('.')
        || is_windows_device_name(component)
}

fn is_windows_device_name(component: &str) -> bool {
    let base = component.split('.').next().unwrap_or(component);
    let upper = base.to_ascii_uppercase();
    matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (upper.len() == 4
            && (upper.starts_with("COM") || upper.starts_with("LPT"))
            && upper.as_bytes()[3].is_ascii_digit()
            && upper.as_bytes()[3] != b'0')
}

pub fn joined_path(base: &Path, components: &[String]) -> PathBuf {
    let mut path = base.to_path_buf();
    for component in components {
        path.push(component);
    }
    path
}

pub fn prefixed_path(path: &Path, prefix: &str) -> Option<PathBuf> {
    let name = path.file_name()?.to_str()?;
    Some(path.with_file_name(format!("{prefix}{name}")))
}

pub fn resolve_nonstrict(path: &Path) -> Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|source| TorsumError::PathResolve {
                path: path.to_path_buf(),
                source,
            })?
            .join(path)
    };
    resolve_components(&absolute, 0)
}

fn resolve_components(path: &Path, depth: usize) -> Result<PathBuf> {
    if depth > MAX_SYMLINK_DEPTH {
        return Err(TorsumError::PathResolve {
            path: path.to_path_buf(),
            source: io::Error::other("too many symbolic links"),
        });
    }

    let mut resolved = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => resolved.push(prefix.as_os_str()),
            Component::RootDir => resolved.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(part) => {
                let candidate = resolved.join(part);
                match fs::symlink_metadata(&candidate) {
                    Ok(metadata) if metadata.file_type().is_symlink() => {
                        let target = fs::read_link(&candidate).map_err(|source| {
                            TorsumError::PathResolve {
                                path: candidate.clone(),
                                source,
                            }
                        })?;
                        let target = if target.is_absolute() {
                            target
                        } else {
                            resolved.join(target)
                        };
                        resolved = resolve_components(&target, depth + 1)?;
                    }
                    Ok(_) => resolved = candidate,
                    Err(source) if source.kind() == io::ErrorKind::NotFound => {
                        resolved = candidate;
                    }
                    Err(source) => {
                        return Err(TorsumError::PathResolve {
                            path: candidate,
                            source,
                        });
                    }
                }
            }
        }
    }
    Ok(resolved)
}

pub fn ensure_within_directory(path: &Path, directory: &Path) -> Result<()> {
    let resolved_path = resolve_nonstrict(path)?;
    let resolved_directory = resolve_nonstrict(directory)?;
    if resolved_path != resolved_directory && !resolved_path.starts_with(&resolved_directory) {
        return Err(TorsumError::PathEscape(path.to_path_buf()));
    }
    Ok(())
}

pub fn path_exists(path: &Path) -> Result<bool> {
    path.try_exists()
        .map_err(|source| TorsumError::PathResolve {
            path: path.to_path_buf(),
            source,
        })
}

pub fn path_is_regular_file(path: &Path) -> Result<bool> {
    match fs::metadata(path) {
        Ok(metadata) => Ok(metadata.is_file()),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(TorsumError::PathResolve {
            path: path.to_path_buf(),
            source,
        }),
    }
}

pub fn path_is_directory(path: &Path) -> Result<bool> {
    match fs::metadata(path) {
        Ok(metadata) => Ok(metadata.is_dir()),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(TorsumError::PathResolve {
            path: path.to_path_buf(),
            source,
        }),
    }
}

pub fn lexical_key(path: &Path) -> String {
    path.components()
        .map(|component| component.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("\u{1f}")
}

pub fn file_name(path: &Path) -> Result<&str> {
    path.file_name()
        .and_then(OsStr::to_str)
        .ok_or_else(|| TorsumError::invalid_info(format!("invalid file name: {path:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsafe_components_cover_separators_aliases_and_suffixes() {
        for component in [
            "", ".", "..", "a/b", "a\\b", "a\0b", "C:", "file:ads", "CON", "lpt3.txt", "name ",
            "name.",
        ] {
            assert!(is_unsafe_path_component(component), "{component:?}");
        }
        for component in ["file.bin", "..file", "file..x", "user;file", "日本語.txt"] {
            assert!(!is_unsafe_path_component(component), "{component:?}");
        }
    }
}
