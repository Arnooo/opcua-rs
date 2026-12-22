//! Typed well-known node ids. The constants themselves are generated from `NodeIds.csv` into
//! [`crate::generated::node_ids`].

/// Defines a `u32` newtype for a node class of `NodeIds.csv`, with name lookup backed by a
/// table sorted by id.
macro_rules! define_id_type {
    ($(#[$doc:meta])* $ty:ident, $table:ident, $class:literal) => {
        $(#[$doc])*
        ///
        /// Constants keep the names of the specification (`ObjectsFolder`,
        /// `Server_ServerStatus_CurrentTime`...). Convert with `NodeId::from` or
        #[doc = concat!("[`", stringify!($ty), "::node_id`].")]
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $ty(pub u32);

        impl $ty {
            /// The numeric identifier.
            pub const fn value(self) -> u32 {
                self.0
            }

            /// The namespace 0 NodeId.
            pub const fn node_id(self) -> $crate::NodeId {
                $crate::NodeId::numeric(0, self.0)
            }

            /// The symbolic name from `NodeIds.csv`.
            pub fn name(self) -> Option<&'static str> {
                $table.binary_search_by_key(&self.0, |e| e.0).ok().and_then(|i| $table.get(i)).map(|e| e.1)
            }

            /// Look up by symbolic name.
            pub fn from_name(name: &str) -> Option<Self> {
                $table.iter().find(|e| e.1 == name).map(|e| Self(e.0))
            }

            /// Look up a namespace 0 numeric NodeId of this node class.
            pub fn from_node_id(node_id: &$crate::NodeId) -> Option<Self> {
                let v = node_id.as_ns0_numeric()?;
                $table.binary_search_by_key(&v, |e| e.0).ok().map(|_| Self(v))
            }
        }

        impl ::std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                match self.name() {
                    Some(n) => write!(f, "{}::{}", stringify!($ty), n),
                    None => write!(f, "{}({})", stringify!($ty), self.0),
                }
            }
        }

        impl ::std::fmt::Display for $ty {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                match self.name() {
                    Some(n) => f.write_str(n),
                    None => write!(f, "i={}", self.0),
                }
            }
        }

        impl From<$ty> for $crate::NodeId {
            fn from(v: $ty) -> Self {
                v.node_id()
            }
        }

        impl From<$ty> for $crate::ExpandedNodeId {
            fn from(v: $ty) -> Self {
                $crate::ExpandedNodeId::new(v.node_id())
            }
        }

        impl From<$ty> for u32 {
            fn from(v: $ty) -> Self {
                v.0
            }
        }

        impl PartialEq<$ty> for $crate::NodeId {
            fn eq(&self, other: &$ty) -> bool {
                self.as_ns0_numeric() == Some(other.0)
            }
        }

        impl PartialEq<$crate::NodeId> for $ty {
            fn eq(&self, other: &$crate::NodeId) -> bool {
                other.as_ns0_numeric() == Some(self.0)
            }
        }
    };
}

pub(crate) use define_id_type;
