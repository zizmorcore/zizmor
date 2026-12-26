//! Deferred YAML fixes using the transactional editor in `astral-yaml-serde`.

use std::borrow::Cow;

use astral_yaml_serde::{
    EditableYaml, Value,
    edit::{CommentPlacement, Cursor, NodeKind},
};
use thiserror::Error;
use yamlpath::{Component, Document, Route};

#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Yaml(#[from] astral_yaml_serde::Error),
    #[error("{0}")]
    InvalidOperation(String),
}

/// A route and an operation to apply at that route.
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
    /// Replace the first matching fragment in the decoded string at this route.
    RewriteString {
        from: subfeature::Subfeature<'doc>,
        to: Cow<'doc, str>,
    },
    /// Update the inline comment on the selected node.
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

/// What to do when the selected node has no inline comment.
#[derive(Debug, Clone, Copy)]
pub enum MissingComment {
    Ignore,
    Insert,
}

/// Apply the edits in a single transaction and return the rendered YAML.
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

    fn rewrite_string(&mut self, from: &subfeature::Subfeature<'_>, to: &str) -> Result<(), Error> {
        let mut string = self.cursor.read::<String>()?;
        let Some(span) = from.locate_within(&string) else {
            return Err(Error::InvalidOperation(format!("no match for {from:?}")));
        };

        string.replace_range(span.as_range(), to);
        self.cursor.set(string)?;
        Ok(())
    }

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
            (None, MissingComment::Ignore) => {}
        }
        Ok(())
    }

    fn set_field(mut self, name: &str, key: &str, value: &Value) -> Result<(), Error> {
        self.expand_alias()?;
        let mut parent = self.cursor.into_mapping()?;

        // Treat a missing key and a bare key like `with:` the same way.
        let entry = parent.entry(name)?.or_insert(Value::Null)?;
        let mut child = Target::new(entry, self.document)?;
        child.expand_alias()?;
        if matches!(child.cursor.node()?.kind(), NodeKind::Scalar { .. })
            && child.cursor.read::<Value>()? == Value::Null
        {
            child.cursor.set(Value::Mapping(Vec::new()))?;
        }

        let mut mapping = child.cursor.into_mapping()?;
        if let Some(existing) = mapping.get(key)? {
            let mut field = Target::new(existing, self.document)?;
            field.cursor.set(value)?;
        } else {
            mapping.set(key, value)?;
        }
        Ok(())
    }

    fn remove_field(mut self, name: &str, key: &str) -> Result<(), Error> {
        self.expand_alias()?;
        let mut parent = self.cursor.into_mapping()?;
        let mut child = Target::new(parent.field(name)?, self.document)?;
        child.expand_alias()?;

        let mut mapping = child.cursor.into_mapping()?;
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
