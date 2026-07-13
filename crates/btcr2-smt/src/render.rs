//! Mermaid diagram rendering, for debugging and documentation.

use crate::tree::{Node, Smt};
use data_encoding::HEXLOWER;
use std::fmt::Write as _;

impl Smt {
    /// Render the stored (path-compressed) tree as a Mermaid `graph TD`
    /// diagram. Hashes are abbreviated to their first four bytes.
    ///
    /// Note this draws the *storage* shape: branches only where occupied
    /// subtrees diverge. The hash domain conceptually extends every leaf to
    /// depth 256 (see the [tree docs](crate::tree)).
    pub fn to_mermaid(&self) -> String {
        let mut mermaid = String::from("graph TD\n");

        let mut stack = Vec::new();
        if let Some(root) = self.root_node() {
            stack.push(root);
        }

        while let Some(id) = stack.pop() {
            match self.node(id) {
                Node::Leaf { key, value } => {
                    writeln!(
                        &mut mermaid,
                        r#"  n{id}["Leaf<br />key: {}<br />value: {}"]"#,
                        HEXLOWER.encode(&key.as_bytes()[..4]),
                        HEXLOWER.encode(&value.as_bytes()[..4]),
                    )
                    .expect("writing to a String cannot fail");
                }

                Node::Branch {
                    depth, left, right, ..
                } => {
                    writeln!(
                        &mut mermaid,
                        r#"  n{id}["Branch<br />depth: {depth}<br />value: {}"] --> n{left}"#,
                        HEXLOWER.encode(&self.node_value(id).as_bytes()[..4]),
                    )
                    .expect("writing to a String cannot fail");
                    writeln!(&mut mermaid, "  n{id} --> n{right}")
                        .expect("writing to a String cannot fail");
                    stack.push(*right);
                    stack.push(*left);
                }
            }
        }

        mermaid
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Hash;

    #[test]
    fn test_mermaid_shape() {
        let mut smt = Smt::new();
        for i in 0u32..3 {
            smt.insert(
                &Hash::digest(&i.to_le_bytes()),
                &Hash::digest(&u64::from(i + 1).to_le_bytes()),
            )
            .unwrap();
        }

        let mermaid = smt.to_mermaid();
        assert!(mermaid.starts_with("graph TD\n"));

        // Three leaves and two branches.
        assert_eq!(mermaid.matches("[\"Leaf").count(), 3);
        assert_eq!(mermaid.matches("[\"Branch").count(), 2);
        // Each branch has two edges.
        assert_eq!(mermaid.matches("-->").count(), 4);
    }

    #[test]
    fn test_mermaid_empty_tree() {
        assert_eq!(Smt::new().to_mermaid(), "graph TD\n");
    }
}
