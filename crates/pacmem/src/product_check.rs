//! Product-check protocol from the Pacmem paper.
//!
//! The product check proves
//!
//! ```text
//! a_0 * prod_{x in H^{ell_0}} g_0(x) = a_1 * prod_{x in H^{ell_1}} g_1(x).
//! ```
//!
//! As in the paper, this module realizes the check through GKR. The concrete multiplication-tree
//! circuit and its layer sumcheck provers are supplied by the caller; this module records the
//! product-check relation and delegates the reduction to `crate::gkr`.

use binius_core::{
	fiat_shamir::Challenger,
	protocols::sumcheck::{self, SumcheckClaim},
	transcript::{ProverTranscript, VerifierTranscript},
};
use binius_field::TowerField;
use binius_math::{CompositionPoly, EvaluationOrder};

use crate::gkr::{self, BoxedLayerProver, GkrReduction};

/// Product-check relation statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductCheck<F, Oracle> {
	/// Public multiplier for the left product.
	pub left_factor: F,
	/// Public multiplier for the right product.
	pub right_factor: F,
	/// Oracle for `g_0`.
	pub left_oracle: Oracle,
	/// Oracle for `g_1`.
	pub right_oracle: Oracle,
	/// Number of variables in `g_0`.
	pub left_n_vars: usize,
	/// Number of variables in `g_1`.
	pub right_n_vars: usize,
}

impl<F, Oracle> ProductCheck<F, Oracle> {
	/// Number of variables in the equal-width product circuit after padding.
	pub fn padded_n_vars(&self) -> usize {
		self.left_n_vars.max(self.right_n_vars)
	}
}

/// The two polynomial-evaluation claims output by the product-check reduction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductEvaluationClaims<F> {
	/// Evaluation point for `g_0`.
	pub left_point: Vec<F>,
	/// Claimed value `g_0(left_point)`.
	pub left_value: F,
	/// Evaluation point for `g_1`.
	pub right_point: Vec<F>,
	/// Claimed value `g_1(right_point)`.
	pub right_value: F,
}

/// Product-check reduction output.
#[derive(Debug, PartialEq, Eq)]
pub struct ProductCheckReduction<F: TowerField> {
	/// GKR reduction of the product circuit output claim to input-layer claims.
	pub gkr: GkrReduction<F>,
	/// Final claims on `g_0` and `g_1`, when the caller has reduced the product-circuit input
	/// layer into those claims.
	pub eval_claims: Option<ProductEvaluationClaims<F>>,
}

/// Proves the product check by running the supplied GKR layer sumchecks.
pub fn prove<'a, F, Challenger_>(
	layers: Vec<Vec<BoxedLayerProver<'a, F>>>,
	eval_claims: Option<ProductEvaluationClaims<F>>,
	transcript: &mut ProverTranscript<Challenger_>,
) -> Result<ProductCheckReduction<F>, sumcheck::Error>
where
	F: TowerField,
	Challenger_: Challenger,
{
	let gkr = gkr::prove_iterated_sumcheck(layers, transcript)?;
	Ok(ProductCheckReduction { gkr, eval_claims })
}

/// Verifies the product check by verifying the supplied GKR layer sumcheck claims.
pub fn verify<F, Composition, Challenger_>(
	evaluation_order: EvaluationOrder,
	layers: &[Vec<SumcheckClaim<F, Composition>>],
	eval_claims: Option<ProductEvaluationClaims<F>>,
	transcript: &mut VerifierTranscript<Challenger_>,
) -> Result<ProductCheckReduction<F>, sumcheck::Error>
where
	F: TowerField,
	Composition: CompositionPoly<F>,
	Challenger_: Challenger,
{
	let gkr = gkr::verify_iterated_sumcheck(evaluation_order, layers, transcript)?;
	Ok(ProductCheckReduction { gkr, eval_claims })
}

/// Evaluates the padding indicator `prod_{r=n_vars}^{padded_n_vars - 1} (1 - u_r)`.
pub fn padding_indicator<F: TowerField>(point: &[F], n_vars: usize) -> F {
	point[n_vars..]
		.iter()
		.copied()
		.map(|coordinate| F::ONE - coordinate)
		.product()
}

/// Embeds `g(x)` into a padded product domain by returning `pi(x) * g(x) + 1 - pi(x)`.
pub fn padded_value<F: TowerField>(value: F, padding_indicator: F) -> F {
	padding_indicator * value + F::ONE - padding_indicator
}
