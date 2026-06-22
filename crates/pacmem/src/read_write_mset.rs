//! Read/write multiset equality protocols from Pacmem Section 4.1.

use binius_core::{
	fiat_shamir::Challenger,
	protocols::sumcheck::{self, SumcheckClaim},
	transcript::{ProverTranscript, VerifierTranscript},
};
use binius_field::{ExtensionField, Field};
use binius_math::{CompositionPoly, EvaluationOrder};

use crate::{
	fields::{LargeField, MediumField},
	gkr::BoxedLayerProver,
	product_check::{self, ProductCheck, ProductCheckReduction, ProductEvaluationClaims},
};

/// A memory tuple `(address, value, timestamp)` over the medium field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryTuple {
	pub address: MediumField,
	pub value: MediumField,
	pub timestamp: MediumField,
}

/// Packs `(address, value, timestamp)` into the large field using the `F_L / F_M` basis.
pub fn pack_tuple(tuple: MemoryTuple) -> Result<LargeField, binius_field::Error> {
	LargeField::from_bases([tuple.address, tuple.value, tuple.timestamp])
}

/// Computes `alpha - pack(address, value, timestamp)`.
pub fn tuple_factor(
	alpha: LargeField,
	tuple: MemoryTuple,
) -> Result<LargeField, binius_field::Error> {
	Ok(alpha - pack_tuple(tuple)?)
}

/// Execution-read factor `alpha - pack(h_ea(j), h_pv(j), h_pt(j))`.
pub fn execution_read_factor(
	alpha: LargeField,
	address: MediumField,
	previous_value: MediumField,
	previous_timestamp: MediumField,
) -> Result<LargeField, binius_field::Error> {
	tuple_factor(
		alpha,
		MemoryTuple {
			address,
			value: previous_value,
			timestamp: previous_timestamp,
		},
	)
}

/// Teardown-read factor `alpha - pack(h_aa(k), h_fv(k), h_ft(k))`.
pub fn teardown_read_factor(
	alpha: LargeField,
	address: MediumField,
	final_value: MediumField,
	final_timestamp: MediumField,
) -> Result<LargeField, binius_field::Error> {
	tuple_factor(
		alpha,
		MemoryTuple {
			address,
			value: final_value,
			timestamp: final_timestamp,
		},
	)
}

/// Setup-write factor `alpha - h_aa(k)`.
pub fn setup_write_factor(alpha: LargeField, address: MediumField) -> LargeField {
	alpha - LargeField::from(address)
}

/// Execution-write factor `alpha - pack(h_ea(j), h_nv(j), h_clk(j) + 1)`.
pub fn execution_write_factor(
	alpha: LargeField,
	address: MediumField,
	new_value: MediumField,
	clock: MediumField,
) -> Result<LargeField, binius_field::Error> {
	tuple_factor(
		alpha,
		MemoryTuple {
			address,
			value: new_value,
			timestamp: clock + MediumField::ONE,
		},
	)
}

/// Oracles used by the arbitrary accessed-address read/write multiset equality relation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArbitraryAddressOracles<Oracle> {
	pub h_ea: Oracle,
	pub h_pv: Oracle,
	pub h_pt: Oracle,
	pub h_nv: Oracle,
	pub h_aa: Oracle,
	pub h_fv: Oracle,
	pub h_ft: Oracle,
}

/// Oracles used by the subspace accessed-address read/write multiset equality relation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubspaceAddressOracles<Oracle> {
	pub h_ea: Oracle,
	pub h_pv: Oracle,
	pub h_pt: Oracle,
	pub h_nv: Oracle,
	pub h_fv: Oracle,
	pub h_ft: Oracle,
}

/// Section 4.1 arbitrary accessed-address relation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArbitraryAddressInstance<Oracle> {
	pub alpha: LargeField,
	pub execution_n_vars: usize,
	pub accessed_address_n_vars: usize,
	pub oracles: ArbitraryAddressOracles<Oracle>,
}

impl<Oracle> ArbitraryAddressInstance<Oracle> {
	pub fn joint_n_vars(&self) -> usize {
		self.execution_n_vars.max(self.accessed_address_n_vars) + 1
	}
}

/// Section 4.1 subspace accessed-address relation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubspaceAddressInstance<Oracle> {
	pub alpha: LargeField,
	pub vanishing_eval: LargeField,
	pub execution_n_vars: usize,
	pub accessed_address_n_vars: usize,
	pub oracles: SubspaceAddressOracles<Oracle>,
}

impl<Oracle> SubspaceAddressInstance<Oracle> {
	pub fn joint_n_vars(&self) -> usize {
		self.execution_n_vars.max(self.accessed_address_n_vars) + 1
	}
}

/// Labels for the product polynomials introduced by Section 4.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadWriteProductOracle {
	/// Read-side product polynomial `g_R`.
	Read,
	/// Write-side product polynomial `g_W`.
	Write,
	/// Execution-write product polynomial `g_xw` used by the subspace variant.
	ExecutionWrite,
}

/// Product-check statement for the arbitrary-address variant.
pub fn arbitrary_product_check(
	instance: &ArbitraryAddressInstance<impl Clone>,
) -> ProductCheck<LargeField, ReadWriteProductOracle> {
	ProductCheck {
		left_factor: LargeField::ONE,
		right_factor: LargeField::ONE,
		left_oracle: ReadWriteProductOracle::Read,
		right_oracle: ReadWriteProductOracle::Write,
		left_n_vars: instance.joint_n_vars(),
		right_n_vars: instance.joint_n_vars(),
	}
}

/// Product-check statement for the subspace-address variant.
pub fn subspace_product_check(
	instance: &SubspaceAddressInstance<impl Clone>,
) -> ProductCheck<LargeField, ReadWriteProductOracle> {
	ProductCheck {
		left_factor: LargeField::ONE,
		right_factor: instance.vanishing_eval,
		left_oracle: ReadWriteProductOracle::Read,
		right_oracle: ReadWriteProductOracle::ExecutionWrite,
		left_n_vars: instance.joint_n_vars(),
		right_n_vars: instance.execution_n_vars,
	}
}

/// Proves the Section 4.1 arbitrary-address read/write multiset equality check.
pub fn prove_arbitrary<'a, Challenger_>(
	layers: Vec<Vec<BoxedLayerProver<'a, LargeField>>>,
	eval_claims: Option<ProductEvaluationClaims<LargeField>>,
	transcript: &mut ProverTranscript<Challenger_>,
) -> Result<ProductCheckReduction<LargeField>, sumcheck::Error>
where
	Challenger_: Challenger,
{
	product_check::prove(layers, eval_claims, transcript)
}

/// Verifies the Section 4.1 arbitrary-address read/write multiset equality check.
pub fn verify_arbitrary<Composition, Challenger_>(
	evaluation_order: EvaluationOrder,
	layers: &[Vec<SumcheckClaim<LargeField, Composition>>],
	eval_claims: Option<ProductEvaluationClaims<LargeField>>,
	transcript: &mut VerifierTranscript<Challenger_>,
) -> Result<ProductCheckReduction<LargeField>, sumcheck::Error>
where
	Composition: CompositionPoly<LargeField>,
	Challenger_: Challenger,
{
	product_check::verify(evaluation_order, layers, eval_claims, transcript)
}

/// Proves the Section 4.1 subspace-address read/write multiset equality check.
pub fn prove_subspace<'a, Challenger_>(
	layers: Vec<Vec<BoxedLayerProver<'a, LargeField>>>,
	eval_claims: Option<ProductEvaluationClaims<LargeField>>,
	transcript: &mut ProverTranscript<Challenger_>,
) -> Result<ProductCheckReduction<LargeField>, sumcheck::Error>
where
	Challenger_: Challenger,
{
	product_check::prove(layers, eval_claims, transcript)
}

/// Verifies the Section 4.1 subspace-address read/write multiset equality check.
pub fn verify_subspace<Composition, Challenger_>(
	evaluation_order: EvaluationOrder,
	layers: &[Vec<SumcheckClaim<LargeField, Composition>>],
	eval_claims: Option<ProductEvaluationClaims<LargeField>>,
	transcript: &mut VerifierTranscript<Challenger_>,
) -> Result<ProductCheckReduction<LargeField>, sumcheck::Error>
where
	Composition: CompositionPoly<LargeField>,
	Challenger_: Challenger,
{
	product_check::verify(evaluation_order, layers, eval_claims, transcript)
}
