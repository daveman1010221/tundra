//! Reading what a Go binary was built with.

use std::io::Write;

use proptest::prelude::*;
use tundra_check::gobuild::{
    GoBuild, HEADER, INLINE, MAGIC, MODINFO_END, MODINFO_START, Module, parse_section, read,
};

fn uvarint(mut n: usize, out: &mut Vec<u8>) {
    while n >= 0x80 {
        out.push((n as u8) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

/// A `.go.buildinfo` section as the Go linker writes it: the header, the version and the module information inline,
/// the module information wrapped in its sentinels, each setting quoted as strconv.Quote would.
fn section(build: &GoBuild) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    out.push(8);
    out.push(INLINE);
    out.resize(HEADER, 0);
    uvarint(build.go_version.len(), &mut out);
    out.extend_from_slice(build.go_version.as_bytes());
    let mut modinfo = MODINFO_START.to_vec();
    if let Some(path) = &build.path {
        modinfo.extend_from_slice(format!("path\t{path}\n").as_bytes());
    }
    if let Some(m) = &build.main {
        modinfo.extend_from_slice(format!("mod\t{}\t{}\t\n", m.path, m.version).as_bytes());
    }
    for d in &build.deps {
        // A replaced module is written as Go writes it: the module asked for, then its replacement.
        match &d.replaces {
            Some((path, version)) => modinfo.extend_from_slice(
                format!(
                    "dep\t{path}\t{version}\t\n=>\t{}\t{}\t\n",
                    d.path, d.version
                )
                .as_bytes(),
            ),
            None => {
                modinfo.extend_from_slice(format!("dep\t{}\t{}\t\n", d.path, d.version).as_bytes())
            }
        }
    }
    for (k, v) in &build.settings {
        // debug/buildinfo's quoteValue: quoted when it holds a space, a tab, a line break, a quote or a backquote.
        let v = if v.contains([' ', '\t', '\r', '\n', '"', '`']) {
            format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\""))
        } else {
            v.clone()
        };
        modinfo.extend_from_slice(format!("build\t{k}={v}\n").as_bytes());
    }
    modinfo.extend_from_slice(MODINFO_END);
    uvarint(modinfo.len(), &mut out);
    out.extend_from_slice(&modinfo);
    out
}

/// A 64-bit little-endian ELF file holding one section besides the names: `name`, with `contents`.
fn elf(name: &str, contents: &[u8]) -> tempfile::NamedTempFile {
    let names = format!("\0.shstrtab\0{name}\0").into_bytes();
    let data_at = 64u64;
    let names_at = data_at + contents.len() as u64;
    let table_at = names_at + names.len() as u64;
    let mut out = vec![0u8; 64];
    out[..4].copy_from_slice(b"\x7fELF");
    out[4] = 2;
    out[5] = 1;
    out[0x28..0x30].copy_from_slice(&table_at.to_le_bytes());
    out[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes());
    out[0x3c..0x3e].copy_from_slice(&3u16.to_le_bytes());
    out[0x3e..0x40].copy_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(contents);
    out.extend_from_slice(&names);
    let header = |name: u32, offset: u64, size: u64| {
        let mut h = vec![0u8; 64];
        h[0..4].copy_from_slice(&name.to_le_bytes());
        h[24..32].copy_from_slice(&offset.to_le_bytes());
        h[32..40].copy_from_slice(&size.to_le_bytes());
        h
    };
    out.extend(header(0, 0, 0));
    out.extend(header(1, names_at, names.len() as u64));
    out.extend(header(11, data_at, contents.len() as u64));
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(&out).unwrap();
    file
}

fn fips() -> GoBuild {
    GoBuild {
        go_version: "go1.26.10".into(),
        settings: vec![
            (
                "-ldflags".into(),
                "-X k8s.io/component-base/version.gitVersion=v1.37.1 -w -s".into(),
            ),
            ("CGO_ENABLED".into(), "0".into()),
            ("GOFIPS140".into(), "v1.0.0-c2097c7c".into()),
            ("DefaultGODEBUG".into(), "fips140=on,tlsmlkem=1".into()),
        ],
        path: Some("k8s.io/kubernetes/cmd/kube-apiserver".into()),
        main: Some(Module {
            path: "k8s.io/kubernetes".into(),
            version: "(devel)".into(),
            replaces: None,
        }),
        deps: vec![
            Module {
                path: "golang.org/x/net".into(),
                version: "v0.47.0".into(),
                replaces: None,
            },
            Module {
                path: "github.com/fork/yaml".into(),
                version: "v1.2.3".into(),
                replaces: Some(("sigs.k8s.io/yaml".into(), "v1.4.0".into())),
            },
        ],
    }
}

#[test]
fn a_go_binary_s_build_settings_are_read_from_its_section() {
    let file = elf(".go.buildinfo", &section(&fips()));
    let build = read(file.path()).unwrap().expect("a Go binary");
    assert_eq!(build, fips());
    assert_eq!(build.setting("GOFIPS140"), Some("v1.0.0-c2097c7c"));
    assert_eq!(
        build.deps[1].path, "github.com/fork/yaml",
        "what is linked is the replacement"
    );
    assert_eq!(
        build.deps[1].replaces.as_ref().unwrap().0,
        "sigs.k8s.io/yaml"
    );
}

#[test]
fn a_binary_without_the_section_or_not_elf_is_no_go_program() {
    let file = elf(".data", b"nothing here");
    assert_eq!(read(file.path()).unwrap(), None);
    let mut text = tempfile::NamedTempFile::new().unwrap();
    text.write_all(b"#!/bin/sh\necho not elf\n").unwrap();
    assert_eq!(read(text.path()).unwrap(), None);
}

proptest! {
    /// Any version and settings, written as Go writes them, read back as they were.
    #[test]
    fn written_then_read_is_the_same(
        go_version in "go1\\.[0-9]{1,2}\\.[0-9]{1,2}",
        settings in prop::collection::vec(("[A-Za-z_-][A-Za-z0-9_-]{0,15}", "[ -~&&[^\n]]{0,40}"), 0..8),
        deps in prop::collection::vec(("[a-z]{1,8}\\.[a-z]{2,3}/[a-z/]{1,12}", "v[0-9]\\.[0-9]{1,2}\\.[0-9]{1,2}", proptest::option::of(("[a-z]{1,8}/[a-z]{1,8}", "v[0-9]\\.[0-9]\\.[0-9]"))), 0..6),
    ) {
        let deps = deps
            .into_iter()
            .map(|(path, version, replaced)| match replaced {
                Some((rpath, rversion)) => Module { path: rpath, version: rversion, replaces: Some((path, version)) },
                None => Module { path, version, replaces: None },
            })
            .collect();
        let build = GoBuild {
            go_version,
            settings,
            path: Some("example.com/cmd/x".into()),
            main: Some(Module { path: "example.com".into(), version: "(devel)".into(), replaces: None }),
            deps,
        };
        prop_assert_eq!(parse_section(&section(&build)), Some(build));
    }

    /// Arbitrary bytes are read as no build information or as some, never a panic; bytes without the magic, as none.
    #[test]
    fn malformed_sections_are_refused(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        let parsed = parse_section(&bytes);
        if bytes.len() < MAGIC.len() || &bytes[..MAGIC.len()] != MAGIC {
            prop_assert_eq!(parsed, None);
        }
    }
}
