//! Field aliases used by the Pacmem construction.

use binius_field::{
	BinaryField1b, BinaryField32b, BinaryField128b, arch::OptimalUnderlier,
	as_packed_field::PackedType,
};

/// Small field used for bit-level checks.
pub type SmallField = BinaryField1b;

/// Medium field used for 32-bit addresses, values, and timestamps.
pub type MediumField = BinaryField32b;

/// Large field used for Fiat-Shamir challenges and packed tuple products.
pub type LargeField = BinaryField128b;

/// Default packed small-field type for the current target architecture.
pub type PackedSmallField = PackedType<OptimalUnderlier, SmallField>;

/// Default packed medium-field type for the current target architecture.
pub type PackedMediumField = PackedType<OptimalUnderlier, MediumField>;

/// Default packed large-field type for the current target architecture.
pub type PackedLargeField = PackedType<OptimalUnderlier, LargeField>;
