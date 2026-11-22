//! Locate YAML syntax in the original UTF-8 input.

use std::ops::Range;

use astral_yaml::{Comment, Node, NodeId, NodeKind, ParseOptions, Span, Stream};
use line_index::LineIndex;
use thiserror::Error;

use crate::{Component, Route};

self_cell::self_cell! {
    struct Parsed {
        owner: String,
        #[covariant]
        dependent: Stream,
    }
    impl {Debug}
}

/// Possible errors when performing YAML path routes.
#[derive(Debug, Error)]
pub enum QueryError {
    /// A route needs a single document to start from.
    #[error("expected exactly one YAML document")]
    DocumentCount,
    /// A mapping key or sequence index was absent.
    #[error("no such YAML path component: {0:?}")]
    Missing(Component<'static>),
    /// The route does not select a mapping entry.
    #[error("route must end in a mapping key")]
    ExpectedKey,
}

/// Represents a queryable YAML document.
#[derive(Debug)]
pub struct Document {
    parsed: Parsed,
    lines: LineIndex,
}

impl Document {
    /// Construct a new `Document` from the given YAML.
    pub fn new(source: impl Into<String>) -> Result<Self, astral_yaml::Error> {
        let parsed = Parsed::try_new(source.into(), |source| {
            astral_yaml::parse_with_options(source, Self::parse_options())
        })?;
        let lines = LineIndex::new(parsed.borrow_owner());
        Ok(Self { parsed, lines })
    }

    /// Parser options for reading and editing YAML documents.
    pub fn parse_options() -> ParseOptions {
        ParseOptions {
            allow_under_indented_flow_nodes: true,
            ..ParseOptions::default()
        }
    }

    /// The same stream used for route queries can be deserialized with `astral-yaml-serde`.
    pub fn stream(&self) -> &Stream<'_> {
        self.parsed.borrow_dependent()
    }

    /// Return a view of the original YAML source that this document was
    /// loaded from.
    pub fn source(&self) -> &str {
        self.stream().source()
    }

    /// Returns a [`LineIndex`] for this document, which can be used
    /// to efficiently map between byte offsets and line coordinates.
    pub fn line_index(&self) -> &LineIndex {
        &self.lines
    }

    /// Returns whether this document contains any YAML anchors.
    pub fn has_anchors(&self) -> bool {
        self.stream()
            .nodes()
            .iter()
            .any(|node| node.anchor().is_some())
    }

    /// Whether an alias in this stream uses the given anchor name.
    pub fn references_anchor(&self, name: &str) -> bool {
        self.stream()
            .nodes()
            .iter()
            .any(|node| matches!(node.kind, NodeKind::Alias { name: alias, .. } if alias == name))
    }

    fn node(&self, id: NodeId) -> &Node<'_> {
        &self.stream().nodes()[id.index()]
    }

    fn resolved(&self, id: NodeId) -> &Node<'_> {
        let node = self.node(id);
        match node.kind {
            NodeKind::Alias { target, .. } => self.node(target),
            _ => node,
        }
    }

    fn lookup(&self, route: &Route) -> Result<Selection, QueryError> {
        let [doc] = self.stream().documents() else {
            return Err(QueryError::DocumentCount);
        };
        let mut selected = Selection {
            id: doc.root,
            key: None,
            span: self.node(doc.root).span,
        };
        for component in &route.route {
            selected = match (&self.resolved(selected.id).kind, component) {
                (NodeKind::Mapping { entries, .. }, Component::Key(name)) => {
                    entries.iter().find_map(|entry| {
                        let NodeKind::Scalar(key) = &self.resolved(entry.key).kind else {
                            return None;
                        };
                        (key.value == *name).then_some(Selection {
                            id: entry.value,
                            key: Some(entry.key),
                            span: entry.span,
                        })
                    })
                }
                (NodeKind::Sequence { items, .. }, Component::Index(index)) => {
                    items.get(*index).map(|&id| Selection {
                        id,
                        key: None,
                        span: self.node(id).span,
                    })
                }
                _ => None,
            }
            .ok_or_else(|| {
                QueryError::Missing(match component {
                    Component::Key(key) => Component::Key(key.to_string().into()),
                    Component::Index(i) => Component::Index(*i),
                })
            })?;
        }
        Ok(selected)
    }

    /// Original span of the mapping entry or sequence item, including a terminal alias use.
    pub fn entry_range(&self, route: &Route) -> Result<Range<usize>, QueryError> {
        Ok(range(self.lookup(route)?.span))
    }

    /// Original span of the selected mapping key.
    pub fn key_range(&self, route: &Route) -> Result<Range<usize>, QueryError> {
        let key = self.lookup(route)?.key.ok_or(QueryError::ExpectedKey)?;
        Ok(range(self.node(key).span))
    }

    /// Resolved value span. Scalar spans exclude tag and anchor properties.
    /// An omitted mapping value has no source text.
    pub fn value_range(&self, route: &Route) -> Result<Option<Range<usize>>, QueryError> {
        let node = self.resolved(self.lookup(route)?.id);
        let span = node.scalar_span().unwrap_or(node.span);
        Ok((!span.is_empty()).then(|| range(span)))
    }

    /// YAML comments on the lines occupied by a finding, in source order.
    pub fn comments(&self, range: Range<usize>) -> &[Comment<'_>] {
        // NOTE: We can't use LineIndex::lines() to extract the comment-eligible
        // lines, because it doesn't include full line spans if the input
        // span is a strict subset of a single line.
        let first = self.lines.line_col((range.start as u32).into());
        let last = self.lines.line_col((range.end as u32).into());
        let start = range.start - first.col as usize;
        let end = if last.col == 0 && !range.is_empty() {
            range.end
        } else {
            // NOTE: We don't really expect this to fail, since this
            // line range comes from the line index itself.
            self.lines
                .line(last.line)
                .expect("line containing the range end")
                .end()
                .into()
        };
        let comments = self.stream().comments();
        &comments[comments.partition_point(|c| c.span.start() < start)
            ..comments.partition_point(|c| c.span.start() < end)]
    }

    /// Returns whether the given offset is within a comment's span.
    pub fn offset_inside_comment(&self, offset: usize) -> bool {
        let comments = self.stream().comments();
        let i = comments.partition_point(|c| c.span.end() <= offset);
        comments.get(i).is_some_and(|c| c.span.start() <= offset)
    }
}

struct Selection {
    id: NodeId,
    key: Option<NodeId>,
    span: Span,
}

fn range(span: Span) -> Range<usize> {
    span.start()..span.end()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route;

    #[test]
    fn comments_exclude_next_line() {
        let doc = Document::new("a: |\n  text\nb: 2 # belongs to b\n").unwrap();
        let a = doc.entry_range(&route!("a")).unwrap();
        assert!(doc.comments(a).is_empty());
    }

    #[test]
    fn test_tagged_scalar() {
        let doc = Document::new("!!map\n!!str if: !!str |\n  true\n").unwrap();
        let range = doc.value_range(&route!("if")).unwrap().unwrap();
        assert_eq!(&doc.source()[range], "|\n  true\n");
    }
}
