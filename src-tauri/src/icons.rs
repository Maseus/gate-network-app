//! App icons for the UI (roadmap 4.6). gated sends each app's `Icon=`; this
//! finds the file in the user's icon theme and hands the UI a data URL (the
//! page's CSP allows `data:` images and nothing from the file system).

use gate_core::icons::{base_dirs, configured_theme, IconLookup};
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// Logical pixels asked for: the list draws icons at 22 px, so this stays
/// sharp up to 2× scaling.
const SIZE: u32 = 48;
/// Bigger files aren't icons; don't load them into the page.
const MAX_BYTES: u64 = 1 << 20;

fn config_home() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| Path::new(&h).join(".config")))
}

fn lookup() -> &'static IconLookup {
    static LOOKUP: OnceLock<IconLookup> = OnceLock::new();
    LOOKUP.get_or_init(|| {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let data_home = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).filter(|p| p.is_absolute());
        let data_dirs = std::env::var("XDG_DATA_DIRS").ok();
        let read = |rel: &str| config_home().and_then(|c| std::fs::read_to_string(c.join(rel)).ok());
        let theme = configured_theme(read("kdeglobals").as_deref(), &[read("gtk-4.0/settings.ini"), read("gtk-3.0/settings.ini")]);
        let l = IconLookup::new(base_dirs(home.as_deref(), data_home.as_deref(), data_dirs.as_deref()), theme.as_deref().unwrap_or("hicolor"));
        eprintln!("gate: icon themes {}", l.themes().join(" → "));
        l
    })
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn data_url(path: &Path) -> Option<String> {
    let mime = match path.extension()?.to_str()?.to_ascii_lowercase().as_str() {
        "png" => "image/png",
        "svg" => "image/svg+xml",
        _ => return None,
    };
    let mut bytes = Vec::new();
    std::fs::File::open(path).ok()?.take(MAX_BYTES + 1).read_to_end(&mut bytes).ok()?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_BYTES {
        return None;
    }
    Some(format!("data:{mime};base64,{}", base64(&bytes)))
}

/// The icon as a data URL, or `None` (the UI shows the initial). Looked up
/// once per name.
pub fn icon_url(name: &str, scale: u32) -> Option<String> {
    type Urls = HashMap<(String, u32), Option<String>>;
    static CACHE: OnceLock<Mutex<Urls>> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    let key = (name.to_string(), scale.clamp(1, 3));
    if let Some(hit) = cache.lock().unwrap().get(&key) {
        return hit.clone();
    }
    let url = lookup().find(name, SIZE, key.1).and_then(|p| data_url(&p));
    cache.lock().unwrap().insert(key, url.clone());
    url
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_the_rfc() {
        // RFC 4648 §10.
        for (i, o) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="), ("fooba", "Zm9vYmE="), ("foobar", "Zm9vYmFy")] {
            assert_eq!(base64(i.as_bytes()), o);
        }
        assert_eq!(base64(&[0xff, 0xfe, 0x00]), "//4A");
    }

    #[test]
    fn data_urls() {
        let d = std::env::temp_dir().join(format!("gate-icon-url-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("a.svg"), "<svg/>").unwrap();
        std::fs::write(d.join("a.png"), [0x89, b'P', b'N', b'G']).unwrap();
        std::fs::write(d.join("big.png"), vec![0u8; MAX_BYTES as usize + 1]).unwrap();
        std::fs::write(d.join("empty.png"), "").unwrap();
        assert_eq!(data_url(&d.join("a.svg")).as_deref(), Some("data:image/svg+xml;base64,PHN2Zy8+"));
        assert_eq!(data_url(&d.join("a.png")).as_deref(), Some("data:image/png;base64,iVBORw=="));
        assert_eq!(data_url(&d.join("big.png")), None);
        assert_eq!(data_url(&d.join("empty.png")), None);
        assert_eq!(data_url(&d.join("missing.png")), None);
        let _ = std::fs::remove_dir_all(&d);
    }
}
