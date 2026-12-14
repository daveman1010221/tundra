//! What a Go program was built with, read from its own binary: the `.go.buildinfo` section the Go linker writes, which
//! holds the Go version and the module information, its `build` lines among it (`GOFIPS140`, `DefaultGODEBUG`, ...).
//! `go version -m` reads the same; this reads it without Go, through `/proc/<pid>/exe`, so the binary judged is the one
//! the process runs.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use anyhow::{Context, Result};

/// The section's first bytes.
pub const MAGIC: &[u8; 14] = b"\xff Go buildinf:";

/// The section's header: the magic, the pointer size, the flags, padding to 32 bytes.
pub const HEADER: usize = 32;

/// The flag that says the version and module information follow the header inline (every Go since 1.18).
pub const INLINE: u8 = 0x2;

/// The sentinels the module information is wrapped in, as Go writes them.
pub const MODINFO_START: &[u8; 16] = b"0w\xaf\x0c\x92t\x08\x02A\xe1\xc1\x07\xe6\xd6\x18\xe6";
pub const MODINFO_END: &[u8; 16] = b"\xf92C1\x86\x18 r\x00\x82B\x10A\x16\xd8\xf2";

/// What a Go binary records of its build.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GoBuild {
    /// The Go release it was built with (`go1.26.10`).
    pub go_version: String,
    /// Its `build` settings, in order (`GOFIPS140` = `v1.0.0-c2097c7c`).
    pub settings: Vec<(String, String)>,
    /// The main package's import path (`k8s.io/kubernetes/cmd/kube-apiserver`).
    pub path: Option<String>,
    /// The main module (`k8s.io/kubernetes`), its version `(devel)` when it was built from a source tree, not a tag.
    pub main: Option<Module>,
    /// Every module linked into it, each as it was linked: a module replaced (`=>`) is its replacement.
    pub deps: Vec<Module>,
}

/// A Go module as a binary records it.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Module {
    pub path: String,
    pub version: String,
    /// What it replaced, where a `=>` line replaced it: the path and version the build asked for.
    pub replaces: Option<(String, String)>,
}

impl GoBuild {
    pub fn setting(&self, key: &str) -> Option<&str> {
        self.settings
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// The build information in the section's bytes; `None` for anything that is not a well-formed inline section.
pub fn parse_section(bytes: &[u8]) -> Option<GoBuild> {
    if bytes.len() < HEADER || &bytes[..MAGIC.len()] != MAGIC || bytes[15] & INLINE == 0 {
        return None;
    }
    let mut rest = &bytes[HEADER..];
    let version = take_string(&mut rest)?;
    let modinfo = take_string(&mut rest)?;
    let modinfo = strip_sentinels(modinfo);
    let go_version = String::from_utf8(version.to_vec()).ok()?;
    let modinfo = std::str::from_utf8(modinfo).ok()?;
    let settings = modinfo
        .lines()
        .filter_map(|line| line.strip_prefix("build\t"))
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_string(), unquote(v)))
        .collect();
    let (mut path, mut main, mut deps) = (None, None, Vec::<Module>::new());
    for line in modinfo.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        let module = |f: &[&str]| Module {
            path: f.get(1).copied().unwrap_or("").to_string(),
            version: f.get(2).copied().unwrap_or("").to_string(),
            replaces: None,
        };
        match f.first().copied() {
            Some("path") => path = f.get(1).map(|p| p.to_string()),
            Some("mod") => main = Some(module(&f)),
            Some("dep") => deps.push(module(&f)),
            // A replacement follows the module it replaces: what is linked is the replacement.
            Some("=>") => {
                if let Some(last) = deps.last_mut() {
                    let asked = (last.path.clone(), last.version.clone());
                    *last = Module {
                        replaces: Some(asked),
                        ..module(&f)
                    };
                }
            }
            _ => {}
        }
    }
    Some(GoBuild {
        go_version,
        settings,
        path,
        main,
        deps,
    })
}

/// A uvarint length, then that many bytes.
fn take_string<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let mut len: u64 = 0;
    let mut shift = 0;
    loop {
        let (&b, tail) = rest.split_first()?;
        *rest = tail;
        if shift > 63 {
            return None;
        }
        len |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            break;
        }
        shift += 7;
    }
    let len = usize::try_from(len).ok()?;
    if len > rest.len() {
        return None;
    }
    let (s, tail) = rest.split_at(len);
    *rest = tail;
    Some(s)
}

fn strip_sentinels(modinfo: &[u8]) -> &[u8] {
    if modinfo.len() >= 33 && modinfo[modinfo.len() - 17] == b'\n' {
        &modinfo[16..modinfo.len() - 16]
    } else {
        modinfo
    }
}

/// A setting's value as Go writes it: quoted (strconv.Quote) when it holds a space, a quote or a control character.
fn unquote(v: &str) -> String {
    let Some(inner) = v.strip_prefix('"').and_then(|v| v.strip_suffix('"')) else {
        return v.to_string();
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// The build information of the ELF binary at `path`; `None` when it is not a 64-bit little-endian ELF file, or has no
/// `.go.buildinfo` section (it is not a Go program).
pub fn read(path: &Path) -> Result<Option<GoBuild>> {
    let mut file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let mut header = [0u8; 64];
    if file.read_exact(&mut header).is_err()
        || &header[..4] != b"\x7fELF"
        || header[4] != 2
        || header[5] != 1
    {
        return Ok(None);
    }
    let shoff = u64::from_le_bytes(header[0x28..0x30].try_into()?);
    let shentsize = usize::from(u16::from_le_bytes(header[0x3a..0x3c].try_into()?));
    let shnum = usize::from(u16::from_le_bytes(header[0x3c..0x3e].try_into()?));
    let shstrndx = usize::from(u16::from_le_bytes(header[0x3e..0x40].try_into()?));
    if shentsize < 64 || shnum == 0 || shstrndx >= shnum {
        return Ok(None);
    }
    let mut table = vec![0u8; shentsize * shnum];
    file.seek(SeekFrom::Start(shoff))?;
    file.read_exact(&mut table)?;
    let section = |i: usize| {
        let h = &table[i * shentsize..i * shentsize + 64];
        let name = u32::from_le_bytes(h[0..4].try_into().unwrap()) as usize;
        let offset = u64::from_le_bytes(h[24..32].try_into().unwrap());
        let size = u64::from_le_bytes(h[32..40].try_into().unwrap());
        (name, offset, size)
    };
    let (_, names_at, names_size) = section(shstrndx);
    let names = read_at(&mut file, names_at, names_size)?;
    for i in 0..shnum {
        let (name, offset, size) = section(i);
        let Some(tail) = names.get(name..) else {
            continue;
        };
        let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
        if &tail[..end] == b".go.buildinfo" {
            return Ok(parse_section(&read_at(&mut file, offset, size)?));
        }
    }
    Ok(None)
}

fn read_at(file: &mut File, offset: u64, size: u64) -> Result<Vec<u8>> {
    // A section larger than this is no build information: refuse rather than allocate what a corrupt header says.
    anyhow::ensure!(size <= 16 << 20, "a section of {size} bytes");
    let mut bytes = vec![0u8; size as usize];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}
