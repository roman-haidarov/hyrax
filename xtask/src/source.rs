use proc_macro2::{Delimiter, TokenStream, TokenTree};
use std::collections::BTreeSet;
use syn::{Attribute, Meta, spanned::Spanned, visit::Visit};

struct Item {
    path: String,
    first: usize,
    last: usize,
    test: bool,
    case: bool,
}

#[derive(Default)]
pub struct Items {
    items: Vec<Item>,
    path: Vec<String>,
    test: bool,
}

impl Items {
    pub fn parse(text: &str) -> Result<Self, syn::Error> {
        let mut items = Self::default();
        items.visit_file(&syn::parse_file(text)?);
        Ok(items)
    }

    fn innermost(&self, line: usize) -> Option<&Item> {
        let around = |item: &&Item| (item.first..=item.last).contains(&line);
        let found = self.items.iter().filter(around);
        found.min_by_key(|item| item.last - item.first)
    }

    pub fn around(&self, line: usize) -> &str {
        self.innermost(line).map_or("", |item| &item.path)
    }

    pub fn in_tests(&self, line: usize) -> bool {
        self.innermost(line).is_some_and(|item| item.test)
    }

    pub fn functions<'a>(&'a self, name: &'a str) -> impl Iterator<Item = (usize, usize)> + 'a {
        let named = move |item: &&Item| {
            item.path == name
                || item
                    .path
                    .strip_suffix(name)
                    .is_some_and(|p| p.ends_with("::"))
        };
        self.items.iter().filter(named).map(|i| (i.first, i.last))
    }

    pub fn test_cases(&self) -> impl Iterator<Item = (&str, usize, usize)> {
        self.items
            .iter()
            .filter(|item| item.case)
            .map(|item| (item.path.as_str(), item.first, item.last))
    }

    fn nested(
        &mut self,
        name: String,
        attributes: &[Attribute],
        node: &impl Spanned,
        inside: impl FnOnce(&mut Self),
    ) {
        let outer = self.test;
        self.test |= attributes.iter().any(is_test);
        self.path.push(name);
        let span = node.span();
        self.items.push(Item {
            path: self.path.join("::"),
            first: span.start().line,
            last: span.end().line,
            test: self.test,
            case: attributes.iter().any(test_attribute)
                && !attributes.iter().any(|attr| attr.path().is_ident("ignore")),
        });
        inside(self);
        self.path.pop();
        self.test = outer;
    }
}

/// `#[test]`, `#[tokio::test]` or `#[cfg(test)]`, but not `#[cfg(not(test))]`.
fn test_attribute(attribute: &Attribute) -> bool {
    attribute
        .path()
        .segments
        .last()
        .is_some_and(|segment| segment.ident == "test")
}

fn is_test(attribute: &Attribute) -> bool {
    if test_attribute(attribute) {
        return true;
    }
    let Meta::List(list) = &attribute.meta else {
        return false;
    };
    let words: Vec<_> = list.tokens.clone().into_iter().collect();
    let is = |token: &TokenTree, name: &str| matches!(token, TokenTree::Ident(i) if i == name);
    attribute.path().is_ident("cfg")
        && words.iter().any(|token| is(token, "test"))
        && !words.iter().any(|token| is(token, "not"))
}

fn type_name(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Path(path) => path_name(&path.path),
        syn::Type::Reference(reference) => type_name(&reference.elem),
        _ => "_".into(),
    }
}

fn path_name(path: &syn::Path) -> String {
    let last = path.segments.last();
    last.map_or_else(String::new, |segment| segment.ident.to_string())
}

impl<'ast> Visit<'ast> for Items {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        let inside = |s: &mut Self| syn::visit::visit_item_mod(s, node);
        self.nested(node.ident.to_string(), &node.attrs, node, inside);
    }
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        let inside = |s: &mut Self| syn::visit::visit_item_fn(s, node);
        self.nested(node.sig.ident.to_string(), &node.attrs, node, inside);
    }
    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        let inside = |s: &mut Self| syn::visit::visit_item_impl(s, node);
        let name = match &node.trait_ {
            Some((_, path, _)) => format!("{} for {}", path_name(path), type_name(&node.self_ty)),
            None => type_name(&node.self_ty),
        };
        self.nested(name, &node.attrs, node, inside);
    }
    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        let inside = |s: &mut Self| syn::visit::visit_impl_item_fn(s, node);
        self.nested(node.sig.ident.to_string(), &node.attrs, node, inside);
    }
    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        let inside = |s: &mut Self| syn::visit::visit_item_trait(s, node);
        self.nested(node.ident.to_string(), &node.attrs, node, inside);
    }
    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        let inside = |s: &mut Self| syn::visit::visit_trait_item_fn(s, node);
        self.nested(node.sig.ident.to_string(), &node.attrs, node, inside);
    }
}

#[derive(Default)]
pub struct Foreign {
    pub literal: BTreeSet<usize>,
    pub macros: BTreeSet<usize>,
}

impl Foreign {
    pub fn parse(text: &str) -> Result<Self, proc_macro2::LexError> {
        let mut lines = Self::default();
        lines.collect(text.parse()?);
        Ok(lines)
    }

    fn collect(&mut self, tokens: TokenStream) {
        let mut before = String::new();
        for token in tokens {
            let span = token.span();
            let inner = span.start().line + 1..=span.end().line;
            // `name! {` or `macro_rules! name {`, but not `if !ready {`.
            let word = |text: &str| text.ends_with(|c: char| c.is_alphanumeric() || c == '_');
            match &token {
                TokenTree::Literal(_) => self.literal.extend(inner),
                TokenTree::Group(group) if group.delimiter() != Delimiter::None => {
                    if before.strip_suffix('!').is_some_and(word) || before == "macro_rules!name" {
                        self.macros.extend(inner);
                    }
                    self.collect(group.stream());
                }
                _ => {}
            }
            before = match &token {
                TokenTree::Punct(punct) if punct.as_char() == '!' => before + "!",
                TokenTree::Ident(_) if before == "macro_rules!" => before + "name",
                TokenTree::Ident(word) if !["if", "while", "return"].iter().any(|k| word == k) => {
                    word.to_string()
                }
                _ => String::new(),
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCE: &str = r##"fn top() {
    let text = "one
  two";
}
impl Display for Thing {
    fn fmt(&self) {
        json!({
          "k": 1,
        });
    }
}
mod inner {
    fn deep() {}
}
#[cfg(test)]
mod tests {
    #[test]
    fn deep() {
    }
}
#[cfg(not(test))]
fn shipped() {}
"##;

    #[test]
    fn a_line_belongs_to_the_innermost_item() {
        let items = Items::parse(SOURCE).unwrap();
        assert_eq!(items.around(2), "top");
        assert_eq!(items.around(8), "Display for Thing::fmt");
        assert_eq!(items.around(13), "inner::deep");
        assert_eq!(items.around(14), "inner");
        assert_eq!(items.around(99), "");
        assert!(items.in_tests(18) && !items.in_tests(13) && !items.in_tests(22));
        assert_eq!(
            items.functions("inner::deep").collect::<Vec<_>>(),
            [(13, 13)]
        );
        assert_eq!(items.functions("deep").count(), 2);
        assert_eq!(items.functions("eep").count(), 0);
    }

    #[test]
    fn lines_inside_literals_and_macros_are_known() {
        let lines = Foreign::parse(SOURCE).unwrap();
        assert_eq!(lines.literal, [3].into());
        assert_eq!(lines.macros, [8, 9].into());
        let rules = Foreign::parse("macro_rules! m {\n () => {\n };\n}\nif !ready {\n}").unwrap();
        assert_eq!(rules.macros, [2, 3, 4].into());
    }
}
