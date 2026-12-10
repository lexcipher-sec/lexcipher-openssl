//! The few facts `scan` needs from one ELF file: undefined dynamic symbols, `DT_NEEDED`
//! entries, and signs of a statically linked OpenSSL / BoringSSL / LibreSSL.

use object::elf;
use object::read::elf::{Dyn, FileHeader, SectionHeader, SectionTable, Sym};
use object::{Endianness, FileKind};
use std::io::Read;
use std::path::Path;

#[derive(Debug, Default)]
pub(crate) struct Info {
    /// Undefined `.dynsym` entries (version suffix stripped).
    pub imports: Vec<String>,
    /// `Some("OpenSSL")` etc. when the file carries its own TLS library.
    pub static_crypto: Option<String>,
    /// What gave the static copy away (defined symbols, version banner).
    pub static_markers: Vec<String>,
}

/// Symbols that only a TLS library defines.
const STATIC_MARKERS: &[&str] = &[
    "OPENSSL_init_crypto",
    "OPENSSL_init_ssl",
    "EVP_DigestInit_ex",
    "EVP_CIPHER_CTX_new",
    "SSL_CTX_new",
    "CRYPTO_malloc",
];

/// `Ok(None)` for files that are not ELF.
pub(crate) fn read(path: &Path) -> Result<Option<Info>, String> {
    let mut f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut magic = [0u8; 4];
    match f.read_exact(&mut magic) {
        Ok(()) if &magic == b"\x7fELF" => {}
        Ok(()) => return Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.to_string()),
    }
    let mut data = magic.to_vec();
    f.read_to_end(&mut data).map_err(|e| e.to_string())?;
    parse(&data).map(Some)
}

pub(crate) fn parse(data: &[u8]) -> Result<Info, String> {
    match FileKind::parse(data).map_err(|e| e.to_string())? {
        FileKind::Elf64 => parse_with::<elf::FileHeader64<Endianness>>(data),
        FileKind::Elf32 => parse_with::<elf::FileHeader32<Endianness>>(data),
        _ => Err("not a supported ELF file".into()),
    }
}

fn parse_with<H: FileHeader<Endian = Endianness>>(data: &[u8]) -> Result<Info, String> {
    let err = |e: object::Error| e.to_string();
    let hdr = H::parse(data).map_err(err)?;
    let e = hdr.endian().map_err(err)?;
    let sections: SectionTable<H> = hdr.sections(e, data).map_err(err)?;

    let mut info = Info::default();
    let mut needed = Vec::new();
    let mut soname = String::new();
    if let Some((dyns, link)) = sections.dynamic(e, data).map_err(err)? {
        let strs = sections.strings(e, data, link).map_err(err)?;
        for d in dyns {
            let tag = d.tag32(e);
            if (tag == Some(elf::DT_NEEDED) || tag == Some(elf::DT_SONAME))
                && let Ok(s) = d.string(e, strs)
            {
                let s = String::from_utf8_lossy(s).into_owned();
                if tag == Some(elf::DT_NEEDED) {
                    needed.push(s);
                } else {
                    soname = s;
                }
            }
        }
    }

    let mut defined = Vec::new();
    for kind in [elf::SHT_DYNSYM, elf::SHT_SYMTAB] {
        let syms = sections.symbols(e, data, kind).map_err(err)?;
        for s in syms.iter() {
            let Ok(name) = s.name(e, syms.strings()) else {
                continue;
            };
            let name = String::from_utf8_lossy(name);
            let name = name.split('@').next().unwrap_or("");
            if name.is_empty() {
                continue;
            }
            if s.is_undefined(e) {
                if kind == elf::SHT_DYNSYM {
                    info.imports.push(name.to_string());
                }
            } else if STATIC_MARKERS.contains(&name) {
                defined.push(name.to_string());
            }
        }
    }
    info.imports.sort();
    info.imports.dedup();
    defined.sort();
    defined.dedup();

    let links_system = needed
        .iter()
        .any(|n| n.starts_with("libcrypto.so") || n.starts_with("libssl.so"));
    let is_system = soname.starts_with("libcrypto") || soname.starts_with("libssl");
    if links_system || is_system {
        return Ok(info);
    }
    let mut banner = None;
    if let Some((_, sh)) = sections.section_by_name(e, b".rodata")
        && let Ok(ro) = sh.data(e, data)
    {
        // A banner alone is not enough: a program may print the OpenSSL version it was
        // built against (OPENSSL_VERSION_TEXT). A linked-in copy also carries the
        // library's own source paths (error reporting).
        banner = find_banner(ro).filter(|_| !defined.is_empty() || has_sources(ro));
    }
    if !defined.is_empty() || banner.is_some() {
        let what = banner.as_ref().map_or("OpenSSL", |(w, _)| w).to_string();
        info.static_crypto = Some(what);
        info.static_markers = defined;
        if let Some((_, b)) = banner {
            info.static_markers.push(b);
        }
    }
    Ok(info)
}

/// `OpenSSL 3.5.1 1 Jul 2025`, `LibreSSL 4.0.0`, `BoringSSL`.
pub(crate) fn find_banner(ro: &[u8]) -> Option<(&'static str, String)> {
    let take = |at: usize| -> String {
        let end = ro[at..]
            .iter()
            .position(|&b| b == 0 || b == b'\n')
            .map_or(ro.len(), |n| at + n.min(48));
        String::from_utf8_lossy(&ro[at..end]).into_owned()
    };
    for (needle, what) in [
        (&b"OpenSSL "[..], "OpenSSL"),
        (b"LibreSSL ", "LibreSSL"),
        (b"BoringSSL", "BoringSSL"),
    ] {
        let mut from = 0;
        while let Some(i) = memfind(&ro[from..], needle) {
            let at = from + i;
            let rest = &ro[at + needle.len()..];
            let ok = match what {
                // "OpenSSL 3.0.13 30 Jan 2024": a version, then a date.
                "OpenSSL" => openssl_banner(rest),
                "LibreSSL" => rest.first().is_some_and(u8::is_ascii_digit),
                _ => true,
            };
            if ok {
                let text = if what == "BoringSSL" {
                    what.to_string()
                } else {
                    take(at)
                };
                return Some((what, text));
            }
            from = at + 1;
        }
    }
    None
}

fn openssl_banner(rest: &[u8]) -> bool {
    let s: Vec<u8> = rest
        .iter()
        .take(40)
        .copied()
        .take_while(|&b| b != 0)
        .collect();
    let s = String::from_utf8_lossy(&s);
    let mut w = s.split(' ');
    let ver = w.next().unwrap_or("");
    let ver_ok = ver.split('.').count() >= 3 && ver.starts_with(|c: char| c.is_ascii_digit());
    let day_ok = w
        .next()
        .is_some_and(|d| !d.is_empty() && d.len() <= 2 && d.bytes().all(|b| b.is_ascii_digit()));
    let mon_ok = w.next().is_some_and(|m| {
        [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ]
        .contains(&m)
    });
    ver_ok && day_ok && mon_ok
}

/// Source paths OpenSSL, LibreSSL and BoringSSL keep for their error reports.
pub(crate) fn has_sources(ro: &[u8]) -> bool {
    [
        &b"crypto/evp/"[..],
        b"providers/implementations/",
        b"crypto/fipsmodule/",
    ]
    .iter()
    .any(|n| memfind(ro, n).is_some())
}

fn memfind(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}
