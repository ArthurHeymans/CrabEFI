//! Keep `verus_only` out of executable control flow. This is a lint on Rust
//! source, not a proof of equivalence after arbitrary macro expansion.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use proc_macro2::{TokenStream, TokenTree};
use syn::visit::{self, Visit};
use syn::{Attribute, Meta, Token, punctuated::Punctuated, spanned::Spanned};

// A production verus! block may define ghost functions, never an alternate
// executable implementation. Inspect impl blocks as well as free functions.
fn contains_exec_fn(tokens: TokenStream) -> bool {
    let mut ghost = false;
    for token in tokens {
        match token {
            TokenTree::Group(g) if contains_exec_fn(g.stream()) => return true,
            TokenTree::Ident(i) if i == "fn" && !ghost => return true,
            TokenTree::Ident(i) => ghost = i == "spec" || i == "proof",
            _ => ghost = false,
        }
    }
    false
}

pub(super) fn check(dir: &Path) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            check(&path)?;
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let source = fs::read_to_string(&path)?;
            if source.contains("verus_only") || source.contains("verus_keep_ghost") {
                check_file(&source).with_context(|| path.display().to_string())?;
            }
        }
    }
    Ok(())
}

fn check_file(source: &str) -> Result<()> {
    let mut lint = ProofCfg::default();
    lint.visit_file(&syn::parse_file(source)?);
    ensure!(
        lint.invalid.is_empty(),
        "verification-only code must be a proof, specification or vstd import (lines {:?})",
        lint.invalid
    );
    Ok(())
}

fn mentions_verus(tokens: TokenStream) -> bool {
    tokens.into_iter().any(|token| match token {
        TokenTree::Group(g) => mentions_verus(g.stream()),
        TokenTree::Ident(i) => {
            i == "verus_only" || i == "verus_keep_ghost" || i == "verus_keep_ghost_body"
        }
        _ => false,
    })
}

fn annotation(meta: &Meta) -> bool {
    match meta {
        Meta::Path(p) => {
            p.is_ident("verus_verify")
                || p.segments
                    .iter()
                    .map(|s| &s.ident)
                    .eq(["verus", "untrusted"])
        }
        Meta::List(list) if list.path.is_ident("feature") => list
            .parse_args::<syn::Ident>()
            .is_ok_and(|feature| feature == "proc_macro_hygiene"),
        Meta::List(list) => list.path.is_ident("verus_spec"),
        _ => false,
    }
}

#[derive(Default)]
struct ProofCfg {
    invalid: Vec<usize>,
}

impl ProofCfg {
    // Only the positive, unconditional guard is allowed on proof-only items.
    fn proof_attrs(&mut self, attrs: &[Attribute]) {
        for attr in attrs {
            if !(attr.path().is_ident("cfg")
                && attr
                    .parse_args::<syn::Ident>()
                    .is_ok_and(|id| id == "verus_only"))
            {
                self.visit_attribute(attr);
            }
        }
    }
}

impl<'ast> Visit<'ast> for ProofCfg {
    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        let Meta::List(list) = &attr.meta else { return };
        if !mentions_verus(list.tokens.clone()) {
            return;
        }
        if attr.path().is_ident("cfg_attr")
            && let Ok(args) = attr.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            && args.len() == 2
            && matches!(&args[0], Meta::Path(p) if p.is_ident("verus_only"))
            && annotation(&args[1])
        {
            return;
        }
        self.invalid.push(attr.span().start().line);
    }

    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        if matches!(&item.tree, syn::UseTree::Path(p) if p.ident == "vstd") {
            self.proof_attrs(&item.attrs);
        } else {
            visit::visit_item_use(self, item);
        }
    }

    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        if item.ident == "contracts" && item.content.is_none() {
            self.proof_attrs(&item.attrs);
        } else {
            visit::visit_item_mod(self, item);
        }
    }

    fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
        if item.mac.path.is_ident("verus") {
            self.proof_attrs(&item.attrs);
            if !item.attrs.is_empty() && contains_exec_fn(item.mac.tokens.clone()) {
                self.invalid.push(item.span().start().line);
            }
            self.visit_macro(&item.mac);
        } else {
            visit::visit_item_macro(self, item);
        }
    }

    fn visit_stmt_macro(&mut self, stmt: &'ast syn::StmtMacro) {
        if stmt.mac.path.is_ident("proof") || stmt.mac.path.is_ident("proof_decl") {
            self.proof_attrs(&stmt.attrs);
            self.visit_macro(&stmt.mac);
        } else {
            visit::visit_stmt_macro(self, stmt);
        }
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if mentions_verus(mac.tokens.clone()) {
            self.invalid.push(mac.span().start().line);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_different_firmware_and_verification_bodies() {
        for source in [
            "#[cfg(not(verus_only))] fn run() {}",
            "fn run() { #[cfg(verus_only)] return; }",
            "fn run() { if cfg!(verus_only) { return; } }",
            "#[cfg(verus_only)] verus! { fn run() {} }",
            "#[cfg_attr(verus_only, verus_verify(external))] fn run() {}",
            "#[cfg_attr(verus_only, path = \"other.rs\")] mod run;",
        ] {
            assert!(check_file(source).is_err(), "allowed {source}");
        }
    }
}
