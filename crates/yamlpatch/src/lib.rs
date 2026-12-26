//! Comment and format-preserving YAML patch operations.

use std::borrow::Cow;

use astral_yaml_serde::{
    EditableYaml, Value,
    edit::{CommentPlacement, Cursor, MappingMut, NodeKind},
};
use thiserror::Error;
use yamlpath::{Component, Document, Route};

/// Error types for YAML patch operations
#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Yaml(#[from] astral_yaml_serde::Error),
    #[error("{0}")]
    InvalidOperation(String),
}

/// Represents a single YAML patch.
///
/// A patch operation consists of a route to the feature to patch
/// and the operation to perform on that feature.
#[derive(Debug, Clone)]
pub struct Patch<'doc> {
    /// The route to the feature to patch.
    pub route: Route<'doc>,
    /// The operation to perform on the feature.
    pub operation: Op<'doc>,
}

/// Represents a YAML patch operation.
#[derive(Debug, Clone)]
pub enum Op<'doc> {
    /// Rewrites a fragment of a feature at the given path.
    ///
    /// This can be used to perform graceful rewrites of string values,
    /// regardless of their nested position or single/multi-line nature.
    ///
    /// For example, the following:
    ///
    /// ```yaml
    /// run: |
    ///   echo "foo: ${{ foo }}"
    /// ```
    ///
    /// can be rewritten to:
    ///
    /// ```yaml
    /// run: |
    ///   echo "foo: ${FOO}"
    /// ```
    ///
    /// via a `RewriteString` with:
    ///
    /// ```text
    /// route: "/run",
    /// from: "${{ foo }}",
    /// to: "${FOO}",
    /// ```
    ///
    /// This operation performs exactly one rewrite at a time, meaning
    /// that the first match of `from` in the decoded string will be replaced.
    ///
    /// This can be made more precise by passing a `after` index,
    /// which specifies that the rewrite should only occur on
    /// the first match of `from` that occurs after the given byte index.
    RewriteString {
        from: subfeature::Subfeature<'doc>,
        to: Cow<'doc, str>,
    },
    /// Set a comment at the given path.
    ///
    /// This operation replaces the entire comment associated with the feature
    /// at the given path with the new comment.
    ///
    /// The entire comment is replaced at once, and only one matching
    /// comment is permitted. Features that don't have an associated comment
    /// are handled according to `if_missing`, while features with multiple
    /// inline comments will be rejected.
    SetComment {
        /// Comment text without the leading `# `.
        text: String,
        if_missing: MissingComment,
    },
    /// Replace the value at the given path
    Replace(Value),
    /// Set a field in a child mapping, creating the mapping if it is missing or null.
    SetField {
        mapping: &'doc str,
        key: String,
        value: Value,
    },
    /// Remove a field from a child mapping, removing the mapping if it becomes empty.
    RemoveField { mapping: &'doc str, key: &'doc str },
}

/// What to do during an [`Op::SetComment`] when the selected node has no pre-existing comment.
#[derive(Debug, Clone, Copy)]
pub enum MissingComment {
    /// Don't set a comment if one does not already exist.
    Skip,
    /// Add a new comment if one does not already exist.
    Insert,
}

/// Apply a sequence of YAML patch operations to a YAML document.
/// Returns the rendered YAML with the patches applied.
///
/// Returns an error if the given YAML input is not valid, if a patch
/// operation fails, or if the resulting YAML is malformed.
///
/// Each patch is applied in the order given. The [`Patch`] APIs are
/// designed to operate symbolically without absolute byte positions,
/// so operations should not invalidate each other unless they actually
/// conflict in terms of proposed changes.
pub fn apply_yaml_patches(document: &Document, patches: &[Patch<'_>]) -> Result<String, Error> {
    let mut yaml = EditableYaml::parse_with_options(document.source(), Document::parse_options())?;

    yaml.try_edit(|mut root| -> Result<(), Error> {
        for patch in patches {
            let target = Target::new(root.reborrow(), document)?;
            target.at(&patch.route)?.apply(&patch.operation)?;
        }
        Ok(())
    })?;

    Ok(yaml.into_source())
}

struct Target<'edit, 'doc> {
    cursor: Cursor<'edit, 'doc>,
    document: &'edit Document,
}

impl<'edit, 'doc> Target<'edit, 'doc> {
    fn new(cursor: Cursor<'edit, 'doc>, document: &'edit Document) -> Result<Self, Error> {
        // Updating a definition could change an unrelated step that uses the same anchor.
        if let Some(name) = cursor.node()?.anchor()
            && document.references_anchor(name)
        {
            return Err(Error::InvalidOperation(format!(
                "cannot edit shared YAML anchor &{name}"
            )));
        }

        Ok(Self { cursor, document })
    }

    fn at(mut self, route: &Route<'_>) -> Result<Self, Error> {
        // Leave a final alias in place so we can replace it or edit its comment.
        // Only expand aliases we need to descend through.
        for component in route.components() {
            self.expand_alias()?;
            let child = match component {
                Component::Key(key) => self.cursor.field(key)?,
                Component::Index(index) => self.cursor.item(*index)?,
            };
            self = Self::new(child, self.document)?;
        }

        Ok(self)
    }

    // Editing through an alias changes that use site independently of other users.
    fn expand_alias(&mut self) -> Result<(), Error> {
        if matches!(self.cursor.node()?.kind(), NodeKind::Alias { .. }) {
            let value = self.cursor.read::<Value>()?;
            self.cursor.set(value)?;
        }
        Ok(())
    }

    fn into_mapping(mut self) -> Result<MappingMut<'edit, 'doc>, Error> {
        self.expand_alias()?;
        Ok(self.cursor.into_mapping()?)
    }

    fn into_mapping_or_default(mut self) -> Result<MappingMut<'edit, 'doc>, Error> {
        self.expand_alias()?;
        if matches!(self.cursor.node()?.kind(), NodeKind::Scalar { .. })
            && self.cursor.read::<Value>()? == Value::Null
        {
            self.cursor.set(Value::Mapping(Vec::new()))?;
        }
        Ok(self.cursor.into_mapping()?)
    }

    fn apply(mut self, operation: &Op<'_>) -> Result<(), Error> {
        match operation {
            Op::RewriteString { from, to } => self.rewrite_string(from, to)?,
            Op::SetComment { text, if_missing } => self.set_comment(text, *if_missing)?,
            Op::Replace(value) => self.cursor.set(value)?,
            Op::SetField {
                mapping,
                key,
                value,
            } => self.set_field(mapping, key, value)?,
            Op::RemoveField { mapping, key } => self.remove_field(mapping, key)?,
        }
        Ok(())
    }

    /// Rewrite part of a string field.
    ///
    /// See the semantics in [`Op::RewriteString`].
    fn rewrite_string(&mut self, from: &subfeature::Subfeature<'_>, to: &str) -> Result<(), Error> {
        let mut string = self.cursor.read::<String>()?;
        let Some(span) = from.locate_within(&string) else {
            return Err(Error::InvalidOperation(format!("no match for {from:?}")));
        };

        string.replace_range(span.as_range(), to);
        self.cursor.set(string)?;
        Ok(())
    }

    /// Set a comment.
    ///
    /// See the semantics in [`Op::SetComment`].
    fn set_comment(&mut self, text: &str, if_missing: MissingComment) -> Result<(), Error> {
        let mut inline_index = None;
        for (index, comment) in self.cursor.node()?.comments().iter().enumerate() {
            if comment.placement() != CommentPlacement::Inline {
                continue;
            }
            if inline_index.is_some() {
                return Err(Error::InvalidOperation(
                    "multiple inline comments on selected node".into(),
                ));
            }
            inline_index = Some(index);
        }

        let text = format!(" {text}");
        match (inline_index, if_missing) {
            (Some(index), _) => self.cursor.replace_comment(index, &text)?,
            (None, MissingComment::Insert) => {
                self.cursor
                    .append_comment(&text, CommentPlacement::Inline)?;
            }
            (None, MissingComment::Skip) => {}
        }
        Ok(())
    }

    /// Set a field in a mapping.
    ///
    /// See the semantics in [`Op::SetField`].
    fn set_field(self, name: &str, key: &str, value: &Value) -> Result<(), Error> {
        let document = self.document;
        let mut parent = self.into_mapping()?;

        // Treat a missing key and a bare key like `cooldown:` the same way.
        let entry = parent.entry(name)?.or_insert(Value::Mapping(Vec::new()))?;
        let child = Target::new(entry, document)?;
        let mut mapping = child.into_mapping_or_default()?;

        if let Some(existing) = mapping.get(key)? {
            let mut field = Target::new(existing, document)?;
            field.cursor.set(value)?;
        } else {
            mapping.set(key, value)?;
        }
        Ok(())
    }

    /// Remove a field from a mapping.
    ///
    /// See the semantics in [`Op::RemoveField`].
    fn remove_field(self, name: &str, key: &str) -> Result<(), Error> {
        let document = self.document;
        let mut parent = self.into_mapping()?;
        let child = Target::new(parent.field(name)?, document)?;
        let mut mapping = child.into_mapping()?;

        if !mapping.remove(key)? {
            return Err(Error::InvalidOperation(format!("no such key: {key}")));
        }

        // Drop an empty section like `env:` after removing its last entry.
        if mapping.is_empty() {
            parent.remove(name)?;
        }
        Ok(())
    }
}
