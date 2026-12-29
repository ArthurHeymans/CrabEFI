//! Reject high-signal C-style Rust constructs in production code.
//!
//! Run directly with `crabefi-xtask check-c-style` (used by CI and locally).
//! Compiler-enforced rules (`read_volatile`/`write_volatile`, `manual_clamp`,
//! `needless_range_loop`, `cast_possible_truncation`,
//! `fn_params_excessive_bools`, and workspace `allow_attributes`) live in
//! `clippy.toml` and `Cargo.toml`.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use proc_macro2::{Span, TokenStream, TokenTree};
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    Attribute, BinOp, Expr, ExprBinary, ExprCall, ExprCast, ExprMethodCall, ExprReference, ExprTry,
    ExprUnary, ForeignItem, ImplItem, Item, Lit, Macro, Stmt, Token, TraitItem, Type, UnOp,
};

use super::test_fixtures;

/// The single low-level MMIO boundary that implements `tock-registers` access.
const RAW_PTR_EXEMPT: &[&str] = &["crabefi-drivers/src/drivers/mmio.rs"];

/// Register accessor methods whose first argument is a raw hex offset.
const RAW_REG_METHODS: &[&str] = &[
    "read8",
    "read16",
    "read32",
    "read64",
    "write8",
    "write16",
    "write32",
    "write64",
    "and32",
    "or32",
    "modify32",
    "read_config_u8",
    "read_config_u16",
    "read_config_u32",
    "write_config_u8",
    "write_config_u16",
    "write_config_u32",
];

/// Raw MMIO helper names flagged unconditionally as methods or free functions.
const RAW_MMIO_HELPERS: &[&str] = &[
    "mmio_read8",
    "mmio_read16",
    "mmio_read32",
    "mmio_write8",
    "mmio_write16",
    "mmio_write32",
    "setbits32",
    "clrbits32",
    "clrsetbits32",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum Rule {
    RawBitfield,
    RawRegOffset,
    RawPtrMmio,
    DroppedErrorDoubleQ,
    FakeBitfield,
    AllowAttr,
}

impl Rule {
    fn id(self) -> &'static str {
        match self {
            Rule::RawBitfield => "raw-bitfield",
            Rule::RawRegOffset => "raw-reg-offset",
            Rule::RawPtrMmio => "raw-ptr-mmio",
            Rule::DroppedErrorDoubleQ => "dropped-error-ok-qq",
            Rule::FakeBitfield => "fake-bitfield",
            Rule::AllowAttr => "allow-attr",
        }
    }

    fn message(self) -> &'static str {
        match self {
            Rule::RawBitfield => "manual shift/mask bitfield; use tock-registers",
            Rule::RawRegOffset => "raw register offset helper; describe registers with a layout",
            Rule::RawPtrMmio => "raw pointer cast dereference; use a typed accessor",
            Rule::DroppedErrorDoubleQ => "`.ok()??` drops the inner error",
            Rule::FakeBitfield => "placeholder `UNNAMED`/`BITn` name in register_bitfields!",
            Rule::AllowAttr => "use `#[expect(lint, reason = \"...\")]` instead of `#[allow]`",
        }
    }
}

struct Finding {
    file: String,
    line: usize,
    rule: Rule,
}

pub(crate) fn check(root: &Path) -> Result<()> {
    let root = root
        .canonicalize()
        .with_context(|| format!("resolve root {}", root.display()))?;
    let mut parsed = Vec::new();
    for file in test_fixtures::rust_files(&root)? {
        let source =
            fs::read_to_string(&file).with_context(|| format!("read {}", file.display()))?;
        let syntax =
            syn::parse_file(&source).with_context(|| format!("parse {}", file.display()))?;
        parsed.push((file, syntax));
    }
    let test_files = test_fixtures::test_only_files(&root, &parsed);

    let mut findings = Vec::new();
    let mut scanned = 0usize;
    for (file, syntax) in &parsed {
        if test_files.contains(file) {
            continue;
        }
        scanned += 1;
        let rel = rel_string(&root, file);
        let mut visitor = AstVisitor {
            rel: &rel,
            allow_raw_ptr: RAW_PTR_EXEMPT.contains(&rel.as_str()),
            test_depth: 0,
            findings: &mut findings,
        };
        visitor.visit_file(syntax);
    }

    findings
        .sort_by(|a, b| (a.file.as_str(), a.line, a.rule).cmp(&(b.file.as_str(), b.line, b.rule)));
    findings.dedup_by(|a, b| a.file == b.file && a.line == b.line && a.rule == b.rule);

    if findings.is_empty() {
        println!("PASS: {scanned} production .rs file(s) clean");
        return Ok(());
    }
    for finding in &findings {
        eprintln!(
            "{}:{}: [{}] {}",
            finding.file,
            finding.line,
            finding.rule.id(),
            finding.rule.message()
        );
    }
    bail!(
        "{} C-style construct(s) across {scanned} production .rs file(s)",
        findings.len()
    )
}

fn rel_string(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

struct AstVisitor<'a> {
    rel: &'a str,
    allow_raw_ptr: bool,
    test_depth: usize,
    findings: &'a mut Vec<Finding>,
}

impl AstVisitor<'_> {
    fn flag(&mut self, span: Span, rule: Rule) {
        if self.test_depth > 0 {
            return;
        }
        if rule == Rule::RawPtrMmio && self.allow_raw_ptr {
            return;
        }
        self.findings.push(Finding {
            file: self.rel.to_string(),
            line: span.start().line,
            rule,
        });
    }

    fn in_test_scope<F>(&mut self, attrs: &[Attribute], f: F)
    where
        F: FnOnce(&mut Self),
    {
        let entered = test_fixtures::is_test_only(attrs);
        if entered {
            self.test_depth += 1;
        }
        f(self);
        if entered {
            self.test_depth -= 1;
        }
    }
}

fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(i) => &i.attrs,
        Item::Enum(i) => &i.attrs,
        Item::ExternCrate(i) => &i.attrs,
        Item::Fn(i) => &i.attrs,
        Item::ForeignMod(i) => &i.attrs,
        Item::Impl(i) => &i.attrs,
        Item::Macro(i) => &i.attrs,
        Item::Mod(i) => &i.attrs,
        Item::Static(i) => &i.attrs,
        Item::Struct(i) => &i.attrs,
        Item::Trait(i) => &i.attrs,
        Item::TraitAlias(i) => &i.attrs,
        Item::Type(i) => &i.attrs,
        Item::Union(i) => &i.attrs,
        Item::Use(i) => &i.attrs,
        Item::Verbatim(_) => &[],
        _ => &[],
    }
}

fn impl_item_attrs(item: &ImplItem) -> &[Attribute] {
    match item {
        ImplItem::Const(i) => &i.attrs,
        ImplItem::Fn(i) => &i.attrs,
        ImplItem::Type(i) => &i.attrs,
        ImplItem::Macro(i) => &i.attrs,
        ImplItem::Verbatim(_) => &[],
        _ => &[],
    }
}

fn trait_item_attrs(item: &TraitItem) -> &[Attribute] {
    match item {
        TraitItem::Const(i) => &i.attrs,
        TraitItem::Fn(i) => &i.attrs,
        TraitItem::Type(i) => &i.attrs,
        TraitItem::Macro(i) => &i.attrs,
        TraitItem::Verbatim(_) => &[],
        _ => &[],
    }
}

fn foreign_item_attrs(item: &ForeignItem) -> &[Attribute] {
    match item {
        ForeignItem::Fn(i) => &i.attrs,
        ForeignItem::Static(i) => &i.attrs,
        ForeignItem::Type(i) => &i.attrs,
        ForeignItem::Macro(i) => &i.attrs,
        ForeignItem::Verbatim(_) => &[],
        _ => &[],
    }
}

fn expr_attrs(expr: &Expr) -> &[Attribute] {
    match expr {
        Expr::Array(e) => &e.attrs,
        Expr::Assign(e) => &e.attrs,
        Expr::Async(e) => &e.attrs,
        Expr::Await(e) => &e.attrs,
        Expr::Binary(e) => &e.attrs,
        Expr::Block(e) => &e.attrs,
        Expr::Break(e) => &e.attrs,
        Expr::Call(e) => &e.attrs,
        Expr::Cast(e) => &e.attrs,
        Expr::Closure(e) => &e.attrs,
        Expr::Const(e) => &e.attrs,
        Expr::Continue(e) => &e.attrs,
        Expr::Field(e) => &e.attrs,
        Expr::ForLoop(e) => &e.attrs,
        Expr::Group(e) => &e.attrs,
        Expr::If(e) => &e.attrs,
        Expr::Index(e) => &e.attrs,
        Expr::Infer(e) => &e.attrs,
        Expr::Let(e) => &e.attrs,
        Expr::Lit(e) => &e.attrs,
        Expr::Loop(e) => &e.attrs,
        Expr::Macro(e) => &e.attrs,
        Expr::Match(e) => &e.attrs,
        Expr::MethodCall(e) => &e.attrs,
        Expr::Paren(e) => &e.attrs,
        Expr::Path(e) => &e.attrs,
        Expr::Range(e) => &e.attrs,
        Expr::RawAddr(e) => &e.attrs,
        Expr::Reference(e) => &e.attrs,
        Expr::Repeat(e) => &e.attrs,
        Expr::Return(e) => &e.attrs,
        Expr::Struct(e) => &e.attrs,
        Expr::Try(e) => &e.attrs,
        Expr::TryBlock(e) => &e.attrs,
        Expr::Tuple(e) => &e.attrs,
        Expr::Unary(e) => &e.attrs,
        Expr::Unsafe(e) => &e.attrs,
        Expr::While(e) => &e.attrs,
        Expr::Yield(e) => &e.attrs,
        Expr::Verbatim(_) => &[],
        _ => &[],
    }
}

impl<'ast> Visit<'ast> for AstVisitor<'_> {
    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        if attr.path().is_ident("allow") {
            self.flag(attr.span(), Rule::AllowAttr);
        }
        visit::visit_attribute(self, attr);
    }

    fn visit_file(&mut self, file: &'ast syn::File) {
        self.in_test_scope(&file.attrs, |v| visit::visit_file(v, file));
    }

    fn visit_item(&mut self, item: &'ast Item) {
        self.in_test_scope(item_attrs(item), |v| visit::visit_item(v, item));
    }

    fn visit_impl_item(&mut self, item: &'ast ImplItem) {
        self.in_test_scope(impl_item_attrs(item), |v| visit::visit_impl_item(v, item));
    }

    fn visit_trait_item(&mut self, item: &'ast TraitItem) {
        self.in_test_scope(trait_item_attrs(item), |v| {
            visit::visit_trait_item(v, item);
        });
    }

    fn visit_foreign_item(&mut self, item: &'ast ForeignItem) {
        self.in_test_scope(foreign_item_attrs(item), |v| {
            visit::visit_foreign_item(v, item);
        });
    }

    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        let attrs: &[Attribute] = match stmt {
            Stmt::Local(local) => &local.attrs,
            Stmt::Macro(mac) => &mac.attrs,
            Stmt::Item(_) | Stmt::Expr(_, _) => &[],
        };
        self.in_test_scope(attrs, |v| visit::visit_stmt(v, stmt));
    }

    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        self.in_test_scope(&arm.attrs, |v| visit::visit_arm(v, arm));
    }

    fn visit_field(&mut self, field: &'ast syn::Field) {
        self.in_test_scope(&field.attrs, |v| visit::visit_field(v, field));
    }

    fn visit_variant(&mut self, variant: &'ast syn::Variant) {
        self.in_test_scope(&variant.attrs, |v| visit::visit_variant(v, variant));
    }

    fn visit_field_value(&mut self, field_value: &'ast syn::FieldValue) {
        self.in_test_scope(&field_value.attrs, |v| {
            visit::visit_field_value(v, field_value);
        });
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        self.in_test_scope(expr_attrs(expr), |v| visit::visit_expr(v, expr));
    }

    fn visit_macro(&mut self, mac: &'ast Macro) {
        if mac
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .as_deref()
            == Some("register_bitfields")
        {
            let mut spans = Vec::new();
            collect_fake_bitfield_spans(mac.tokens.clone(), &mut spans);
            for span in spans {
                self.flag(span, Rule::FakeBitfield);
            }
        }
        if let Ok(args) = mac.parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated) {
            args.iter().for_each(|arg| self.visit_expr(arg));
        }
        visit::visit_macro(self, mac);
    }

    fn visit_expr_binary(&mut self, expr: &'ast ExprBinary) {
        if matches!(expr.op, BinOp::BitAnd(_))
            && is_hex_literal(&expr.right)
            && is_shift_expr(&expr.left)
        {
            self.flag(expr.op.span(), Rule::RawBitfield);
        }
        if matches!(expr.op, BinOp::BitOr(_)) && is_clear_mask_expr(&expr.left) {
            self.flag(expr.op.span(), Rule::RawBitfield);
        }
        visit::visit_expr_binary(self, expr);
    }

    fn visit_expr_method_call(&mut self, call: &'ast ExprMethodCall) {
        let name = call.method.to_string();
        if RAW_MMIO_HELPERS.contains(&name.as_str())
            || (RAW_REG_METHODS.contains(&name.as_str())
                && call.args.first().is_some_and(is_hex_literal))
        {
            self.flag(call.method.span(), Rule::RawRegOffset);
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_call(&mut self, call: &'ast ExprCall) {
        if let Expr::Path(path) = strip_parens(&call.func)
            && let Some(seg) = path.path.segments.last()
            && RAW_MMIO_HELPERS.contains(&seg.ident.to_string().as_str())
        {
            self.flag(seg.ident.span(), Rule::RawRegOffset);
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_expr_try(&mut self, expr: &'ast ExprTry) {
        if let Expr::Try(inner_try) = strip_parens(&expr.expr)
            && let Expr::MethodCall(call) = strip_parens(&inner_try.expr)
            && call.method == "ok"
            && call.args.is_empty()
        {
            self.flag(call.method.span(), Rule::DroppedErrorDoubleQ);
        }
        visit::visit_expr_try(self, expr);
    }

    fn visit_expr_reference(&mut self, expr: &'ast ExprReference) {
        if let Expr::Unary(ExprUnary {
            op: UnOp::Deref(_),
            expr: inner,
            ..
        }) = strip_parens(&expr.expr)
            && let Expr::Cast(ExprCast { ty, .. }) = strip_parens(inner)
            && matches!(ty.as_ref(), Type::Ptr(_))
        {
            self.flag(expr.and_token.span, Rule::RawPtrMmio);
        }
        visit::visit_expr_reference(self, expr);
    }
}

fn collect_fake_bitfield_spans(stream: TokenStream, out: &mut Vec<Span>) {
    for tt in stream {
        match tt {
            TokenTree::Ident(ident) => {
                if is_fake_bitfield_name(&ident.to_string()) {
                    out.push(ident.span());
                }
            }
            TokenTree::Group(group) => collect_fake_bitfield_spans(group.stream(), out),
            _ => {}
        }
    }
}

fn strip_parens(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            _ => return expr,
        }
    }
}

fn is_hex_literal(expr: &Expr) -> bool {
    let Expr::Lit(syn::ExprLit {
        lit: Lit::Int(lit), ..
    }) = strip_parens(expr)
    else {
        return false;
    };
    let token = lit.token().to_string();
    token.starts_with("0x") || token.starts_with("0X")
}

fn is_shift_expr(expr: &Expr) -> bool {
    matches!(
        strip_parens(expr),
        Expr::Binary(ExprBinary {
            op: BinOp::Shr(_) | BinOp::Shl(_),
            ..
        })
    )
}

fn is_clear_mask_expr(expr: &Expr) -> bool {
    matches!(
        strip_parens(expr),
        Expr::Binary(ExprBinary {
            op: BinOp::BitAnd(_),
            right,
            ..
        }) if matches!(
            strip_parens(right),
            Expr::Unary(ExprUnary { op: UnOp::Not(_), .. })
        )
    )
}

fn is_fake_bitfield_name(tok: &str) -> bool {
    tok == "UNNAMED"
        || tok
            .strip_prefix("BIT")
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(src: &str, rel: &str) -> Vec<(usize, Rule)> {
        let syntax = syn::parse_file(src).expect("valid Rust");
        let mut findings = Vec::new();
        let mut visitor = AstVisitor {
            rel,
            allow_raw_ptr: RAW_PTR_EXEMPT.contains(&rel),
            test_depth: 0,
            findings: &mut findings,
        };
        visitor.visit_file(&syntax);
        findings.into_iter().map(|f| (f.line, f.rule)).collect()
    }

    #[test]
    fn flags_rules_and_skips_test_scopes() {
        let src = r#"
#[allow(dead_code)]
use core::mem;

struct S {
    #[allow(dead_code)]
    field: u32,
    #[cfg(test)]
    #[allow(dead_code)]
    test_field: u32,
}

enum E {
    #[allow(dead_code)]
    Var,
    #[cfg(test)]
    #[allow(dead_code)]
    TestVar,
}

fn f(
    #[allow(unused_variables)] x: u32,
    r: Result<Option<u32>, ()>,
    base: usize,
) -> Result<u32, ()> {
    let a = (x >> 4) & 0xff;
    let _ = (x & !0xf) | 1;
    let _ = unsafe { &*(base as *const u32) };
    println!("{}", (x >> 2) & 0x3);
    assert_eq!(mmio_read32(base), 0);
    let _ = r.ok()??;
    #[cfg(test)]
    mmio_read32(0x10);
    #[cfg(test)]
    #[allow(dead_code)]
    foo();
    let _ = S {
        field: a,
        #[cfg(test)]
        test_field: r.read32(0x10),
    };
    Ok(a)
}

#[cfg(all(test, target_arch = "x86_64"))]
mod nested_cfg_tests {
    #[allow(dead_code)]
    fn helper() {
        let _ = (1u32 >> 1) & 0x1;
    }
}
"#;
        assert_eq!(
            scan(src, "src/lib.rs"),
            vec![
                (2, Rule::AllowAttr),
                (6, Rule::AllowAttr),
                (14, Rule::AllowAttr),
                (22, Rule::AllowAttr),
                (26, Rule::RawBitfield),
                (27, Rule::RawBitfield),
                (28, Rule::RawPtrMmio),
                (29, Rule::RawBitfield),
                (30, Rule::RawRegOffset),
                (31, Rule::DroppedErrorDoubleQ),
            ]
        );
    }

    #[test]
    fn exempts_mmio_boundary_for_raw_ptr_only() {
        let src = "fn r(p: *const u32) -> u32 { unsafe { &*(p as *const u32) } }\n#[allow(dead_code)]\nfn a() {}\n";
        assert_eq!(
            scan(src, "crabefi-drivers/src/drivers/mmio.rs"),
            vec![(2, Rule::AllowAttr)]
        );
    }
}
