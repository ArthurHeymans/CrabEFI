//! Reject tests that check memory layout or feed hand-assembled bytes.
//!
//! Such tests re-state a struct layout that zerocopy and the compiler already
//! guarantee, or test a parser against input written to match it. Test input
//! comes from the real toolchain or a real artifact (`include_bytes!` of a
//! built file); layout is a `#[repr(C)]` zerocopy type, not an assertion.
//!
//! The check is syntactic, so it flags only unambiguous constructs: it misses
//! fixtures that hide their offsets, and never flags ordinary arrays of values.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use proc_macro2::Span;
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, ExprLit, Item, Lit, Meta, Token};

/// Integer-literal arrays longer than a GUID or IPv6 address are a dump.
const BLOB_ELEMENTS: usize = 17;
/// Byte strings with at least this many `\x` escapes are a hand-written dump.
const BLOB_ESCAPES: usize = 8;
/// zerocopy conversions between a fixed-layout type and its bytes. `as_bytes`
/// is left out: `str` has one too.
const ZEROCOPY_CONVERSIONS: &[&str] = &[
    "read_from_bytes",
    "read_from_prefix",
    "read_from_suffix",
    "ref_from_bytes",
    "ref_from_prefix",
    "ref_from_suffix",
    "mut_from_bytes",
    "mut_from_prefix",
    "mut_from_suffix",
];

#[derive(Clone, Copy)]
enum Rule {
    Layout,
    Splice,
    Encoding,
    Dump,
}

impl Rule {
    fn message(self) -> &'static str {
        match self {
            Rule::Layout => "layout query in a test: zerocopy and the compiler own layout",
            Rule::Splice => "splice into a buffer at a fixed position: hand-built binary input",
            Rule::Encoding => "integers hand-encoded into a buffer",
            Rule::Dump => "literal byte dump: hand-written binary input",
        }
    }
}

struct Finding {
    file: PathBuf,
    line: usize,
    rule: Rule,
}

pub(crate) fn check(root: &Path) -> Result<()> {
    let root = &root.canonicalize()?;
    let mut parsed = Vec::new();
    for file in rust_files(root)? {
        let source =
            fs::read_to_string(&file).with_context(|| format!("read {}", file.display()))?;
        let syntax =
            syn::parse_file(&source).with_context(|| format!("parse {}", file.display()))?;
        parsed.push((file, syntax));
    }
    let test_files = test_only_files(root, &parsed);
    let mut findings = Vec::new();
    for (file, syntax) in &parsed {
        let mut visitor = Visitor {
            file,
            depth: usize::from(test_files.contains(file)),
            findings: &mut findings,
        };
        visitor.visit_file(syntax);
    }
    if findings.is_empty() {
        return Ok(());
    }
    for finding in &findings {
        let path = finding.file.strip_prefix(root).unwrap_or(&finding.file);
        eprintln!(
            "{}:{}: {}",
            path.display(),
            finding.line,
            finding.rule.message()
        );
    }
    bail!(
        "{} hand-built or layout test constructs; use real artifacts or drop the test",
        findings.len()
    )
}

/// Tracked Rust files, as CI checks them out.
pub(super) fn rust_files(root: &Path) -> Result<Vec<PathBuf>> {
    let output = std::process::Command::new("git")
        .current_dir(root)
        .args(["ls-files", "-z", "--", "*.rs"])
        .output()
        .context("run git ls-files")?;
    anyhow::ensure!(output.status.success(), "git ls-files: {}", output.status);
    output
        .stdout
        .split(|&byte| byte == 0)
        .filter(|path| !path.is_empty())
        .map(|path| {
            let path = root.join(String::from_utf8_lossy(path).as_ref());
            path.canonicalize()
                .with_context(|| format!("resolve {}", path.display()))
        })
        .collect()
}

/// Integration tests, test-named files, files with `#![cfg(test)]`, and files
/// declared only from test code. A production file that an integration test
/// also includes with `#[path]` stays production code.
pub(super) fn test_only_files(root: &Path, parsed: &[(PathBuf, syn::File)]) -> BTreeSet<PathBuf> {
    let mut test_files: BTreeSet<PathBuf> = parsed
        .iter()
        .filter(|(file, syntax)| {
            let relative = file.strip_prefix(root).unwrap_or(file);
            let name = relative.file_name().and_then(|n| n.to_str()).unwrap_or("");
            name == "tests.rs"
                || name.ends_with("_tests.rs")
                || relative.components().any(|c| c.as_os_str() == "tests")
                || is_test_only(&syntax.attrs)
        })
        .map(|(file, _)| file.clone())
        .collect();
    // Who declares each file, and whether that declaration is test-only.
    let mut declared_by: BTreeMap<PathBuf, Vec<(&PathBuf, bool)>> = BTreeMap::new();
    for (parent, syntax) in parsed {
        for (child, test) in module_files(parent, &syntax.items) {
            declared_by.entry(child).or_default().push((parent, test));
        }
    }
    // Grow until stable: a file is test-only when every declaration of it is.
    loop {
        let found: Vec<PathBuf> = declared_by
            .iter()
            .filter(|(child, parents)| {
                !test_files.contains(*child)
                    && parents
                        .iter()
                        .all(|(parent, test)| *test || test_files.contains(*parent))
            })
            .map(|(child, _)| child.clone())
            .collect();
        if found.is_empty() {
            return test_files;
        }
        test_files.extend(found);
    }
}

/// Files of the `mod x;` declarations in `file`, and whether each is declared
/// from test-only code, resolved as rustc does.
fn module_files(file: &Path, items: &[Item]) -> Vec<(PathBuf, bool)> {
    let dir = file.parent().unwrap_or(Path::new(""));
    let stem = file.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    // Children of `foo.rs` live in `foo/`; of `mod.rs` and crate roots, beside it.
    let child_dir = if matches!(stem, "mod" | "lib" | "main") {
        dir.to_path_buf()
    } else {
        dir.join(stem)
    };
    let mut out = Vec::new();
    // (items, test-only, directory for plain `mod x;`, directory for `#[path]`)
    let mut stack = vec![(items, false, child_dir, dir.to_path_buf())];
    while let Some((items, test, module_dir, path_dir)) = stack.pop() {
        for item in items {
            let Item::Mod(module) = item else { continue };
            let test = test || is_test_only(&module.attrs);
            let name = module.ident.to_string();
            match (&module.content, path_attr(&module.attrs)) {
                (Some((_, inner)), path) => {
                    let inner_dir =
                        path.map_or_else(|| module_dir.join(&name), |p| path_dir.join(p));
                    stack.push((inner, test, inner_dir.clone(), inner_dir));
                }
                (None, Some(path)) => out.push((path_dir.join(path), test)),
                (None, None) => {
                    let flat = module_dir.join(format!("{name}.rs"));
                    let nested = module_dir.join(&name).join("mod.rs");
                    out.push((if flat.exists() { flat } else { nested }, test));
                }
            }
        }
    }
    out.into_iter()
        .filter_map(|(path, test)| path.canonicalize().ok().map(|p| (p, test)))
        .collect()
}

fn path_attr(attrs: &[Attribute]) -> Option<String> {
    attrs.iter().find_map(|attr| match &attr.meta {
        Meta::NameValue(nv) if nv.path.is_ident("path") => match &nv.value {
            Expr::Lit(ExprLit {
                lit: Lit::Str(s), ..
            }) => Some(s.value()),
            _ => None,
        },
        _ => None,
    })
}

/// `#[test]`, or a `#[cfg(..)]` that requires `test`.
pub(super) fn is_test_only(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("test")
            || (attr.path().is_ident("cfg")
                && attr
                    .parse_args::<Meta>()
                    .is_ok_and(|meta| requires_test(&meta)))
    })
}

fn requires_test(meta: &Meta) -> bool {
    match meta {
        Meta::Path(path) => path.is_ident("test"),
        Meta::List(list) if list.path.is_ident("all") => list
            .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            .is_ok_and(|metas| metas.iter().any(requires_test)),
        Meta::List(list) if list.path.is_ident("any") => list
            .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            .is_ok_and(|metas| !metas.is_empty() && metas.iter().all(requires_test)),
        _ => false,
    }
}

fn is_int_literal(expr: &Expr) -> bool {
    match expr {
        Expr::Lit(ExprLit {
            lit: Lit::Int(_), ..
        }) => true,
        Expr::Unary(unary) => is_int_literal(&unary.expr),
        Expr::Paren(paren) => is_int_literal(&paren.expr),
        _ => false,
    }
}

/// An unsuffixed or `u8` integer literal that fits in a byte.
fn is_byte_literal(expr: &Expr) -> bool {
    matches!(expr, Expr::Lit(ExprLit { lit: Lit::Int(int), .. })
        if matches!(int.suffix(), "" | "u8")
            && int.base10_parse::<u64>().is_ok_and(|value| value <= 0xff))
}

/// An integer literal, a `size_of`/`offset_of` layout constant, or arithmetic
/// on those.
fn is_fixed_offset(expr: &Expr) -> bool {
    match expr {
        Expr::Binary(binary) => is_fixed_offset(&binary.left) && is_fixed_offset(&binary.right),
        Expr::Paren(paren) => is_fixed_offset(&paren.expr),
        Expr::Call(call) => matches!(&*call.func, Expr::Path(path)
            if path.path.segments.last().is_some_and(|s| s.ident == "size_of")),
        Expr::Macro(mac) => mac
            .mac
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident == "offset_of"),
        other => is_int_literal(other),
    }
}

/// `size_of::<T>()`, `size_of_val(&x)` or `offset_of!(T, f)`, possibly cast.
fn is_layout_size(expr: &Expr) -> bool {
    match expr {
        Expr::Cast(cast) => is_layout_size(&cast.expr),
        Expr::Call(call) => matches!(&*call.func, Expr::Path(path)
            if path.path.segments.last().is_some_and(|s| s.ident == "size_of" || s.ident == "size_of_val")),
        Expr::Macro(mac) => mac
            .mac
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident == "offset_of"),
        _ => false,
    }
}

/// `buf[4..8]`, `buf[..4]`, `buf[76..]`, `buf[size_of::<Header>()..]`.
fn is_fixed_range(expr: &Expr) -> bool {
    let Expr::Index(index) = expr else {
        return false;
    };
    let Expr::Range(range) = &*index.index else {
        return false;
    };
    (range.start.is_some() || range.end.is_some())
        && range.start.as_deref().is_none_or(is_fixed_offset)
        && range.end.as_deref().is_none_or(is_fixed_offset)
}

/// `&[2051, 2054]` or `&[0_u32, 1]`: an array of values, not of bytes.
fn holds_wide_values(expr: &Expr) -> bool {
    match expr {
        Expr::Reference(reference) => holds_wide_values(&reference.expr),
        Expr::Array(array) => !array.elems.iter().all(is_byte_literal),
        _ => false,
    }
}

/// `&x.to_le_bytes()` and the like.
fn encodes_integer(expr: &Expr) -> bool {
    match expr {
        Expr::Reference(reference) => encodes_integer(&reference.expr),
        Expr::MethodCall(call) => matches!(
            call.method.to_string().as_str(),
            "to_le_bytes" | "to_be_bytes" | "to_ne_bytes"
        ),
        _ => false,
    }
}

struct Visitor<'a> {
    file: &'a Path,
    /// Nesting depth inside test-only code; zero outside it.
    depth: usize,
    findings: &'a mut Vec<Finding>,
}

impl Visitor<'_> {
    fn flag(&mut self, span: Span, rule: Rule) {
        if self.depth > 0 {
            self.findings.push(Finding {
                file: self.file.to_path_buf(),
                line: span.start().line,
                rule,
            });
        }
    }

    fn within(&mut self, attrs: &[Attribute], f: impl FnOnce(&mut Self)) {
        let test = usize::from(is_test_only(attrs));
        self.depth += test;
        f(self);
        self.depth -= test;
    }
}

impl<'ast> Visit<'ast> for Visitor<'_> {
    fn visit_item(&mut self, item: &'ast Item) {
        let attrs: &[Attribute] = match item {
            Item::Fn(f) => &f.attrs,
            Item::Mod(m) => &m.attrs,
            Item::Impl(i) => &i.attrs,
            Item::Struct(s) => &s.attrs,
            Item::Const(c) => &c.attrs,
            Item::Static(s) => &s.attrs,
            _ => &[],
        };
        self.within(attrs, |v| visit::visit_item(v, item));
    }

    fn visit_impl_item_fn(&mut self, f: &'ast syn::ImplItemFn) {
        self.within(&f.attrs, |v| visit::visit_impl_item_fn(v, f));
    }

    /// Look inside `vec![..]`, `assert_eq!(..)` and other expression macros.
    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        let name = mac.path.segments.last().map(|s| s.ident.to_string());
        if name.as_deref() == Some("offset_of") {
            self.flag(mac.path.segments[0].ident.span(), Rule::Layout);
            return;
        }
        if let Ok(args) = mac.parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated) {
            // `vec![0x7f, 0x45, ..]` is an array literal by another name.
            if name.as_deref() == Some("vec")
                && args.len() >= BLOB_ELEMENTS
                && args.iter().all(is_byte_literal)
            {
                self.flag(mac.path.segments[0].ident.span(), Rule::Dump);
            }
            // `assert_eq!(size_of::<Header>(), 28)` re-states a layout.
            if matches!(name.as_deref(), Some("assert_eq" | "assert_ne"))
                && args.iter().any(is_layout_size)
                && args.iter().any(is_int_literal)
            {
                self.flag(mac.path.segments[0].ident.span(), Rule::Layout);
            }
            args.iter().for_each(|arg| self.visit_expr(arg));
        }
    }

    fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
        if let Some(segment) = path.path.segments.last() {
            let name = segment.ident.to_string();
            if name == "transmute" || ZEROCOPY_CONVERSIONS.contains(&name.as_str()) {
                self.flag(segment.ident.span(), Rule::Layout);
            }
        }
        visit::visit_expr_path(self, path);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let name = call.method.to_string();
        if ZEROCOPY_CONVERSIONS.contains(&name.as_str()) {
            self.flag(call.method.span(), Rule::Layout);
        }
        if matches!(
            name.as_str(),
            "copy_from_slice" | "clone_from_slice" | "fill" | "extend_from_slice"
        ) {
            if name != "extend_from_slice"
                && is_fixed_range(&call.receiver)
                && !call.args.iter().any(holds_wide_values)
            {
                self.flag(call.method.span(), Rule::Splice);
            }
            if call.args.iter().any(encodes_integer) {
                self.flag(call.method.span(), Rule::Encoding);
            }
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_array(&mut self, array: &'ast syn::ExprArray) {
        if array.elems.len() >= BLOB_ELEMENTS && array.elems.iter().all(is_byte_literal) {
            self.flag(array.bracket_token.span.open(), Rule::Dump);
        }
        visit::visit_expr_array(self, array);
    }

    fn visit_lit_byte_str(&mut self, lit: &'ast syn::LitByteStr) {
        if lit.token().to_string().matches("\\x").count() >= BLOB_ESCAPES {
            self.flag(lit.span(), Rule::Dump);
        }
    }
}
