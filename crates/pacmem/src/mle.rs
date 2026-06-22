//! Multilinear-extension helpers for Pacmem.

use binius_field::{Field, PackedField, packed::pack_slice};
use binius_math::{Error, MultilinearExtension, MultilinearQuery};

/// Binius multilinear extension type used by Pacmem.
pub type Mle<P, Data = Vec<P>> = MultilinearExtension<P, Data>;

/// Binius multilinear query type used by Pacmem.
pub type MleQuery<P, Data = Vec<P>> = MultilinearQuery<P, Data>;

/// Builds an MLE from packed hypercube evaluations.
pub fn from_packed_evals<P: PackedField>(n_vars: usize, evals: Vec<P>) -> Result<Mle<P>, Error> {
	MultilinearExtension::new(n_vars, evals)
}

/// Builds an MLE from scalar hypercube evaluations by packing them with Binius' packed field API.
pub fn from_scalar_evals<P>(n_vars: usize, evals: &[P::Scalar]) -> Result<Mle<P>, Error>
where
	P: PackedField,
{
	MultilinearExtension::new(n_vars, pack_slice::<P>(evals))
}

/// Builds a multilinear query expansion for an evaluation point.
pub fn query<P: PackedField>(point: &[P::Scalar]) -> MleQuery<P> {
	MultilinearQuery::expand(point)
}

/// Evaluates an MLE at a point using Binius' multilinear query expansion.
pub fn evaluate<P, FE, PE>(mle: &Mle<P>, point: &[FE]) -> Result<FE, Error>
where
	P: PackedField,
	FE: Field + binius_field::ExtensionField<P::Scalar>,
	PE: PackedField<Scalar = FE>,
{
	let query = MultilinearQuery::<PE>::expand(point);
	mle.evaluate::<FE, PE>(query.to_ref())
}
