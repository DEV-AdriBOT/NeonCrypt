use std::path::PathBuf;

/// Default keystore directory (override with `--home` or `NS_HOME`).
/// macOS: ~/Library/Application Support/NeonSecure; Windows: %APPDATA%\NeonSecure;
/// Linux/other: $XDG_DATA_HOME/neonsecure or ~/.local/share/neonsecure.
pub fn default_home() -> Option<PathBuf> {
    if let Some(h) = std::env::var_os("NS_HOME") {
        return Some(PathBuf::from(h));
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join("Library/Application Support/NeonSecure"))
    }
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA").map(|h| PathBuf::from(h).join("NeonSecure"))
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        if let Some(x) = std::env::var_os("XDG_DATA_HOME") {
            return Some(PathBuf::from(x).join("neonsecure"));
        }
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share/neonsecure"))
    }
}
